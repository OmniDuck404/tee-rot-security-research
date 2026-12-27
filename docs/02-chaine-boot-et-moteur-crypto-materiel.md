# 02 — Chaîne de Démarrage Bas Niveau & Moteur Cryptographique Matériel

## Architecture d'Exécution à Travers les Niveaux de Privilèges

Bien que la plateforme repose sur un processeur applicatif **ARMv8 64 bits**, l'audit du chemin d'amorçage révèle une séparation stricte des modes d'exécution entre l'initialisation à froid et l'environnement TEE :

```mermaid
flowchart TD
    S1["1. BootROM Silicium (AArch32 / Thumb-2, Mode Securise)"] --> S2["2. Stage-2 Bootloader en SRAM (AArch32, MMU inactive ou identite)"]
    S2 -->|"Appels Moteur Crypto DMA (eFuse)"| S2
    S2 -->|"Prepare BOOT_PARAM_PAGE en RAM"| WR["Warm Reset CPU (bascule AArch64)"]
    WR --> S3["3. EL3 Secure Monitor (AArch64)"]
    S3 -->|"Boot TEE (S-EL1) + Reponse SMC"| S4["4. Micro-noyau TEE & Agent d'Init (S-EL1)"]
```

### Conséquence directe sur le bas niveau

- Durant les phases BootROM et *Stage-2 Bootloader*, les cœurs opèrent en **32 bits (`AArch32`, jeux d'instructions ARM et Thumb-2)** dans la SRAM embarquée.
- Les pointeurs échangés dans les structures matérielles (tels que les descripteurs DMA du moteur cryptographique) sont encodés sur **32 bits (`uint32_t`)**, correspondant directement aux adresses physiques de SRAM ou DRAM sans traduction virtuelle complexe à ce stade.
- Le passage en **AArch64** n'intervient qu'au lancement du moniteur `EL3`.

---

## Transition `EL3 → S-EL1` : Contrat de Passage des Paramètres par `SMC`

L'analyse croisée entre le binaire `EL3` et l'agent d'initialisation du TEE montre le mécanisme exact de transmission de la configuration matérielle au démarrage :

1. Avant de quitter la phase 32 bits, le *Stage-2 Bootloader* construit une page mémoire dédiée de 4 Kio (`<BOOT_PARAM_PAGE>`) hébergeant plusieurs sous-structures identifiées par des *magic numbers* distincts :
   - `<BOOT_PARAM>` : paramètres plateforme, code matériel du SoC, métadonnées générales.
   - `<HYP_RPMB_PARAM>` : descripteur réservé à la couche hyperviseur/système.
   - `<KEY_PARAM>` : matériel cryptographique initial (clé d'authentification RPMB, graine matérielle `RawHUK`, identifiant matériel de puce et *Platform Serial Number* `PSN` dérivé par hachage SHA-256 des informations du stockage flash UFS/eMMC).
2. Le moniteur `EL3` mémorise le pointeur physique de cette page dans son contexte global TEE.
3. Au tout début du démarrage du micro-noyau, l'agent système TEE déclenche un appel rapide **`smc #0`** (`<SMC_GET_BOOT_KEY_CTX>`). Le gestionnaire `EL3` retourne les adresses physiques des blocs `<BOOT_PARAM>` et `<KEY_PARAM>`, que l'agent aligne sur page (`& ~0xFFF`) avant de les transmettre au démon racine de clés (`<KEY_DAEMON>`).

---

## Rétro-Ingénierie du Moteur Cryptographique Matériel (DMA)

En remontant l'origine des champs écrits dans `<KEY_PARAM>` par le *Stage-2 Bootloader*, l'analyse statique isole une routine maîtresse de dérivation matérielle (`<HW_KEY_DERIVE_FN>(profile_id, out_buf, out_len)`).

### 1. Double Profil de Dérivation & Obfuscation Superficielle

Une seule fonction pilote le moteur cryptographique matériel pour produire les deux secrets primordiaux :
- **Profil 0 (`out_len = 32` octets)** : génère la clé **RPMB** (utilisée pour l'authentification HMAC-SHA256 des trames de stockage).
- **Profil 1 (`out_len = 16` octets)** : génère la graine **`RawHUK`**.

Observation caractéristique de l'analyse binaire : les chaînes de *label* et de *contexte* du Profil 1 stockées en `.rodata` sont identiques à celles du Profil 0 après un simple décalage ASCII (`byte + 1` sur chaque caractère). Il s'agit d'une obfuscation légère destinée à compliquer une recherche naive de chaînes (*strings*), sans impact sur la sécurité cryptographique réelle.

### 2. Construction de l'Entrée Style NIST SP 800-108

La sous-fonction de formatage assemble un tampon d'entrée fixe de **15 octets** par itération de compteur, selon le schéma KDF en mode compteur :

$$\text{Input}_i = \text{counter}_i \;\|\; \text{Label}_{8\text{B}} \;\|\; \texttt{0x00} \;\|\; \text{Context}_{4\text{B}} \;\|\; L_{1\text{B}}$$

**Piège d'implémentation #1 — Troncature sur 8 bits (`strb`) :**  
En théorie, une sortie de 256 bits (`32 × 8 = 0x100`) nécessite plus d'un octet pour encoder `L`. Or, l'instruction d'assemblage utilisée pour écrire `(out_len << 3)` dans le 15e octet du tampon est un **`strb` (store byte)** :

```asm
; Extrait Thumb-2 anonymisé (routine de formatage SP 800-108 du Stage-2 Bootloader)
<KDF_FMT+0x66>: adds  r7, r4, #3            ; r7 = context_len (4) + 3 = 7
<KDF_FMT+0x68>: add   r7, fp                ; r7 = 7 + label_len (8) = 15 octets fixes
...
<KDF_FMT+0xA6>: lsls  r5, r5, #3            ; r5 = out_len * 8 (0x80 ou 0x100)
<KDF_FMT+0xB0>: strb  r5, [ip, #<LOCAL_L>]  ; Troncature uint8_t : 0x100 -> 0x00 !
```

- Pour 16 octets (`Profil 1`), `L = 0x80` est préservé intact.  
- Pour 32 octets (`Profil 0`), `0x100` est **tronqué à `0x00`** sur les deux itérations de 16 octets (`counter = 0x01`, puis `0x02`).  
Le moteur matériel détermine donc la taille de sortie réelle via le descripteur DMA de sortie (`DOUT`), et non via l'octet `L` du message CMAC — mais une ré-implémentation naïve respectant la norme sur 2 octets produirait silencieusement une clé erronée.

### 3. Protocole Bas Niveau & Séquence DMA à 5 Descripteurs

La conduite du moteur cryptographique exige une séquence stricte de registres MMIO et de barrières mémoire :

```mermaid
sequenceDiagram
    participant CPU as CPU Bootloader (AArch32)
    participant CLK as Controleur Horloge (MMIO)
    participant CCE as Moteur Crypto DMA (FIFO)
    participant RAM as SRAM / DRAM

    CPU->>CLK: Degel horloge peripherique (Write-1-to-Clear) + dsb/isb
    CPU->>CCE: Attente NVM_READY_BIT et verification LCS_HUK_STATUS
    CPU->>CCE: Lecture strap taille HUK (128 bits vs 256 bits)
    CPU->>RAM: dcache_clean_inval(in_buf) & dcache_clean_inval(out_buf)
    CPU->>CCE: Reset drapeau interruption (ICR)
    CPU->>CCE: Push Descripteur 1 (Init mode AES-CMAC + config HUK 128/256)
    CPU->>CCE: Push Descripteur 2 (Selection slot cle materielle interne HW_KEY_FLAG)
    CPU->>CCE: Push Descripteur 3 (DMA IN : phys_in_buf, 15 octets)
    CPU->>CCE: Push Descripteur 4 (DMA OUT : phys_out_buf, 16 octets)
    CPU->>CCE: Push Descripteur 5 Cache (COMPLETION_DESC -> synchro AXI)
    CCE-->>RAM: Ecriture MAC + mot de synchro AXI
    CPU->>CCE: Attente IRR + statut AXI + acquittement ICR
    CPU->>RAM: dcache_inval(out_buf) -> Lecture cle derivee
    CPU->>CLK: Gel horloge peripherique (Write-1-to-Set)
```

#### Trois Points Critiques Mis en Évidence par le Désassemblage

1. **Détection dynamique de la taille du HUK (`128` vs `256` bits)** : un bit d'un registre d'état matériel détermine un masque de configuration (`key_cfg`) injecté dans les descripteurs 1 et 2. Forcer une valeur fixe de 128 bits sur un SoC câblé en 256 bits ferait réussir l'exécution DMA sans code d'erreur, tout en produisant une clé silencieusement incompatible avec le TEE.
2. **Le 5e descripteur caché (`<COMPLETION_DESC>`)** : contrairement à l'hypothèse courante d'un simple bit `START` suivi d'un *polling*, la fonction de finalisation pousse elle-même un **5e descripteur de 24 octets** chargé de déclencher l'achèvement du bus AXI et l'interruption matérielle correspondante. Sans l'analyse complète des trois fonctions feuille (reset interruption, écriture FIFO de 6 mots 32 bits avec vérification de disponibilité, clôture AXI), l'attente matérielle bloque indéfiniment.
3. **Discipline de cohérence cache & alignement** : lorsque les caches CPU sont actifs, l'oubli d'un *clean/invalidate* avant soumission DMA (afin que le contrôleur lise les octets réels depuis la RAM) ou d'un *invalidate* après achèvement (afin que le CPU ne relise pas des lignes de cache périmées) entraîne des échecs silencieux ou des sorties corrompues.

---

## Leçon d'Ingénierie : Piège d'Alignement & Débogage d'Outillage Hôte

Durant la phase de vérification croisée, deux incidents techniques majeurs ont illustré la valeur de l'inspection directe des binaires face aux hypothèses :

1. **Désalignement dans le *literal pool*** : une lecture non alignée dans le *literal pool* ARM avait initialement fait confondre deux constantes adjacentes à 32 bits, pointant vers un contrôleur DMA générique voisin plutôt que vers la base réelle du moteur cryptographique. La vérification croisée sur l'ensemble des références du *Stage-2 Bootloader* a levé l'ambiguïté avant tout test matériel.
2. **Débogage d'un protocole hôte existant plutôt qu'injection bare-metal risquée** : au lieu de compiler et d'injecter un binaire ARM bare-metal sur mesure via protocole de récupération USB, l'audit d'un outil existant de diagnostic matériel côté hôte a révélé qu'il pilotait déjà les mêmes descripteurs matériels via primitives d'écriture mémoire USB — mais échouait à cause d'un bogue Python dans une primitive `writemem` passant directement le résultat tuple `(int,)` de `struct.unpack("<I", ...)` au lieu d'un entier dépaqueté `[0]`. Corriger ce défaut d'outillage a permis d'exécuter une vérification propre et déterministe des sorties matérielles en SRAM non cachée.

---

**Étape suivante :** [`03-architecture-tee-stockage-et-hierarchie-kdf.md`](03-architecture-tee-stockage-et-hierarchie-kdf.md) — comment le TEE reçoit cette graine au démarrage et construit toute l'isolation cryptographique du stockage RPMB et des Trusted Applications.
