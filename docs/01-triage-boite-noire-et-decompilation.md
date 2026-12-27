# 01 — Triage en Boîte Noire, Cartographie Structurelle & Décompilation Automatisée

## Objectif Méthodologique

Pour garantir un audit rigoureux exempt de biais de confirmation, l'analyse débute en **boîte noire complète** : aucune documentation propriétaire, aucun code source constructeur et aucune hypothèse préalable sur la plateforme ou l'OS du *Trusted Execution Environment* (TEE) ne sont supposés acquis. Chaque assertion architecturale doit découler exclusivement des octets observés.

---

## Étape 1 — Triage Initial & Profilage d'Entropie (`Binwalk v3`)

Face à une image de partition TEE brute (~5 Mio), la première phase consiste à combiner :
1. **Un scan de signatures** afin d'identifier d'éventuelles constantes cryptographiques standards ou formats compressés en clair.
2. **Une analyse d'entropie de Shannon** pour délimiter visuellement les frontières entre en-têtes structurés, code exécutable non chiffré, flux compressés et bourrage (*padding*) de fin de partition.

### Observations Clés

- **Code initial en clair** : présence de tables de constantes cryptographiques (`SHA-256` little-endian) dans les premiers centaines de kilooctets, prouvant immédiatement que l'image n'est **pas chiffrée globalement**.
- **Archive compressée interne** : détection d'un flux `gzip` dense (~2,1 Mio compressés produisant ~4,7 Mio une fois décompressés), encadré par des zones d'entropie modérée.
- **Bourrage final** : l'écart entre la fin du flux compressé et la taille totale de la partition s'explique par des blocs de signatures et un remplissage nul jusqu'à la frontière de partition.

```mermaid
flowchart LR
    P0["Bloc A : EL3 Monitor + Certificats"] --> P1["Bloc B : Loader / Stub TEE (en clair)"]
    P1 --> P2["Mini-Header (taille flux compresse)"]
    P2 --> P3["Archive Gzip (~100 modules ELF micro-noyau)"]
    P3 --> P4["Bloc C : Certificats X.509 & Signatures"]
    P4 --> P5["Padding Fin de Partition"]
```

---

## Étape 2 — Cartographie Structurelle (`ImHex`)

L'import direct d'une partition brute de plusieurs mégaoctets dans un désassembleur produit un espace d'adressage incohérent. L'inspection hexadécimale permet d'abord de modéliser **deux niveaux d'encapsulation** à l'aide d'un schéma structurel (`.hexpat` abstrait) :

### 1. Enveloppe Externe de Boot (`<BOOT_WRAPPER>`)

L'image se compose d'une concaténation séquentielle d'en-têtes fixes de taille uniforme (alignés sur secteur `0x200`) suivis de leurs charges utiles et chaînes de certificats :
- Un binaire de **moniteur sécurisé (`EL3`)** et sa chaîne d'authentification.
- Un **chargeur préliminaire TEE (*TEE Loader*)** contenant les primitives de hachage détectées par `Binwalk`.
- L'archive compressée du **système d'exploitation TEE** et ses métadonnées de signature X.509.

### 2. Conteneur Interne du Micro-Noyau (`<TEE_BUNDLE>`)

Après décompression du flux `gzip`, la structure révèle un en-tête de table des matières suivi d'une série de **~100 modules individuels alignés sur des pages de 4 Kio (`0x1000`)** :

```cpp
// Modèle structurel abstrait (anonymisé) pour la table des modules internes
#pragma endian little

struct ModuleDescriptor {
    u32 start_offset;
    u32 end_offset;
    u32 name_table_offset;
    u32 flags_or_reserved;
    char module_name[] @ name_table_offset;
};

struct TeeBundleHeader {
    u8  magic_and_meta[<HEADER_META_SIZE>];
    u32 module_count;
    u32 descriptor_table_offset;
    u32 bundle_total_size;
    u32 first_module_page_offset;
};
```

La classification des ~100 modules extraits met en évidence une **architecture modulaire de type micro-noyau** :
- **Noyau et services systèmes de base** : micro-noyau `AArch64` (`S-EL1`), gestionnaire initial de mémoire physique, chargeur de configuration et serveur d'amorçage `ARM32` (système hybride multi-architectures).
- **Fichier de configuration déclaratif de boot** : un module texte/script définissant l'ordre exact de lancement des démons, les **canaux IPC** accordés entre processus et les droits d'accès mémoire.
- **Démons de sécurité et services critiques** : serveur racine de clés, agent REE/TEE, gestionnaire de sécurité et de vérification des *Trusted Applications* (TAs), chargeur dynamique de TAs, démon de stockage sécurisé (*Secure Storage* / RPMB).
- **Bibliothèques partagées (`.so`) et certificats embarqués** : primitives cryptographiques, abstraction système de fichiers/RPMB, certificats racines et tables statiques de partitionnement.

---

## Étape 3 — Exploitation du Graphe de Configuration avant Désassemblage

Plutôt que d'analyser arbitrairement un binaire complexe, la lecture du **fichier de configuration de démarrage** fournit la topologie exacte des privilèges avant même d'ouvrir Ghidra :

- Quel service détient le droit exclusif de mapper des pages physiques en provenance du bootloader.
- Quels canaux IPC relient le démon de stockage sécurisé, le service racine de clés et le chargeur de TAs.
- Quelles bibliothèques `.so` servent d'interfaces clientes IPC (car ces petits objets dynamiques conservent généralement leurs symboles exportés dans `.dynsym`, ce qui permet d'identifier immédiatement les opcodes IPC envoyés aux serveurs monolithiques privés de symboles).

---

## Étape 4 — Automatisation d'Analyse Statique (`Ghidra Headless`) & Stratégie *Bottom-Up*

### Pourquoi extraire module par module

Importer les modules ELF individuellement permet à `Ghidra` de détecter automatiquement :
- L'ISA exacte par binaire (`AArch64` vs `ARMv7 / Thumb-2` Little-Endian) ;
- Les adresses virtuelles de chargement et les segments (`.text`, `.rodata`, `.data`) ;
- Les tables d'import/export ELF (`.dynsym`) pour relier les appels inter-modules sans ambiguïté.

Un pipeline automatisé en ligne de commande (`analyzeHeadless`) couple l'analyse initiale au script générique [`tools/ExportPseudoC.java`](../tools/ExportPseudoC.java), générant un export complet en pseudo-C pour l'ensemble des composants clés (du plus petit client IPC au serveur de stockage complet).

### Méthode Fiable de Récupération de Symboles (*Bottom-Up*)

Pour éviter les erreurs d'interprétation liées à un renommage prématuré :

1. **Ancrage par preuves directes** : exploiter systématiquement les chaînes d'*assert* / *panic* / traces de débogage (XREFs) qui exposent souvent le nom du fichier source ou de la fonction d'origine.
2. **Identification des fonctions feuilles** : isoler `memcpy`, `memset`, wrappers d'instructions système (`smc #0`) et constantes algorithmiques (tables AES/SHA/CRC).
3. **Corrélation avec des références standards** : pour les composants dérivés de briques connues (couche `EL3`, runtime micro-noyau, primitives cryptographiques standards), aligner les signatures et chaînes de log sur les conventions standards.
4. **Typage prioritaire au renommage** : typer d'abord les arguments (`uint32_t`, pointeurs de structures reconstruites) ; la simplification automatique des expressions du décompilateur révèle ensuite la sémantique de la fonction avant de la nommer définitivement.

---

**Étape suivante :** [`02-chaine-boot-et-moteur-crypto-materiel.md`](02-chaine-boot-et-moteur-crypto-materiel.md) — traçage des transitions matérielles BootROM / Bootloader / EL3 et rétro-ingénierie du moteur cryptographique DMA.
