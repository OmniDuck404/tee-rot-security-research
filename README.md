# Audit Architectural d'un TEE Mobile ARMv8 : Rétro-Ingénierie en Boîte Noire, Hiérarchie Cryptographique & Rupture de *Root of Trust*

![Domaine](https://img.shields.io/badge/Domaine-S%C3%A9curit%C3%A9%20Embarqu%C3%A9e%20%2F%20TEE-0f766e.svg)
![Approche](https://img.shields.io/badge/Approche-Recherche%20White--Hat%20(Non--PoC)-1d4ed8.svg)
![Cible](https://img.shields.io/badge/Cible-Anonymis%C3%A9e%20(ARMv8%20TrustZone)-475569.svg)

> **Avertissement White-Hat :** Ce dépôt présente une analyse architecturale et cryptographique **strictement anonymisée et non militarisée (*non-PoC*)**. Aucun modèle commercial d'appareil, aucune référence de SoC, aucune adresse mémoire/MMIO, aucune constante propriétaire ni aucun matériel cryptographique réel ne sont publiés. Voir [`DISCLAIMER.md`](DISCLAIMER.md).

---

## Résumé Exécutif

Ce projet documente un audit complet en **boîte noire** (*black-box*, sans SDK ni code source constructeur) conduit sur de **véritables images firmware et une capture RPMB extraites d'un appareil mobile ARMv8 personnel de test** : depuis le triage initial d'une partition TEE opaque jusqu'à l'analyse croisée du *Stage-2 Bootloader*, du moniteur `EL3`, du micro-noyau TEE (`S-EL1`), des pilotes DMA du moteur cryptographique matériel et du sous-système de stockage persistant **RPMB** (*Replay Protected Memory Block*).

En corrélant l'analyse statique multi-couches avec une vérification contrôlée des primitives matérielles, l'audit a permis de modéliser l'intégralité de l'arbre de dérivation de clés et de mettre en évidence un **défaut critique de propagation de la *Root of Trust*** (*HUK-in-Name-Only*) :

- Le matériel dérive bien une clé secrète unique liée aux eFuses (`RawHUK`) via un moteur cryptographique DMA dédié.
- Cependant, lors de l'assemblage de la page de paramètres partagés entre le *Stage-2 Bootloader*, le moniteur `EL3` et le service de clés du TEE, une erreur de pointeur/décalage provoque la copie d'un **identifiant matériel public non secret** à la place du secret matériel fraîchement dérivé.
- Par conséquent, alors que l'intégrité d'écriture RPMB (`HMAC-SHA256`) conserve sa protection matérielle, la **confidentialité des données au repos** de l'ensemble de la hiérarchie TEE (`AES-256-CTR`) s'effondre face à toute capture passive de la partition RPMB combinée aux métadonnées lisibles du SoC.

---

## Chaîne de Confiance Modélisée (Vue Globale)

```mermaid
flowchart LR
    BROM["BootROM (AArch32)"] --> BL2["Stage-2 Bootloader (SRAM / AArch32)"]
    BL2 -->|"Profil 0 : Cle RPMB (32 o)"| HW["Moteur Crypto DMA (eFuse)"]
    BL2 -->|"Profil 1 : RawHUK (16 o)"| HW
    BL2 -->|"Warm Reset -> EL3"| EL3["Secure Monitor (AArch64 / EL3)"]
    EL3 -->|"Appels SMC / Page Boot Param"| MK["Micro-noyau TEE (S-EL1)"]
    MK --> KEYSVC["Service Racine de Cles (KEY_DAEMON)"]
    MK --> SECMGR["Gestionnaire Securite TA (SEC_MANAGER)"]
    MK --> SST["Stockage Securise (SST_DAEMON)"]
    SST -->|"AES-256-CTR + HMAC-SHA256"| RPMB["Partition RPMB & VFS Chiffre"]
```

---

## Compétences & Méthodologies Démontrées

| Axe Technique | Travaux Réalisés dans l'Audit |
| :--- | :--- |
| **Triage Boîte Noire & Cartographie** | Analyse d'entropie et signatures (`Binwalk v3`), rétro-ingénierie de conteneurs imbriqués et modélisation structurelle (`ImHex` / `.hexpat` abstrait), séparation de ~100 modules ELF micro-noyau. |
| **Automatisation Analyse Statique** | Import ciblé sous `Ghidra` (`analyzeHeadless` + script Java générique `ExportPseudoC.java`), récupération de symboles *bottom-up* par ancres de logs, constantes crypto et tables d'importation `.dynsym`. |
| **Rétro-Ingénierie Bas Niveau ARM** | Désassemblage `AArch32 / Thumb-2` (Bootloader en SRAM) et `AArch64` (`EL3` / `S-EL1`), traçage des transitions `SMC`, discipline de cohérence cache (`dcache clean/inval`) autour des accès DMA. |
| **Cryptographie Matérielle & DMA** | Reconstruction d'une machine à états DMA à **5 descripteurs** (incluant un descripteur caché de clôture AXI), analyse de dérivation style **NIST SP 800-108 (AES-CMAC)**, identification de *quirks* d'implémentation (`strb` sur 8 bits, détection dynamique `128/256` bits). |
| **Architecture TEE & Stockage RPMB** | Cartographie des capacités IPC du micro-noyau, pipeline de validation des *Trusted Applications* en **9 étapes**, dépaquetage de conteneurs hybrides asymétriques, décodage du stockage dynamique `AES-256-CTR` / `HMAC-SHA256`. |
| **Audit de *Root of Trust* & Défense** | Corrélation croisée prouvant le désalignement de la graine transmise à `EL3`, évaluation rigoureuse d'impact selon le modèle JEDEC RPMB, validation PKI hors ligne (`OpenSSL`), plan de remédiation et tests CI/KAT. |

---

## Sommaire de la Documentation

1. [`docs/01-triage-boite-noire-et-decompilation.md`](docs/01-triage-boite-noire-et-decompilation.md)  
   *Approche sans hypothèse préalable : entropie, séparation de conteneurs propriétaires, extraction des modules du micro-noyau, analyse du graphe de démarrage et décompilation automatisée.*

2. [`docs/02-chaine-boot-et-moteur-crypto-materiel.md`](docs/02-chaine-boot-et-moteur-crypto-materiel.md)  
   *Bascules AArch32 → AArch64 (`EL3`), échange par appels `SMC`, anatomie du moteur cryptographique DMA à 5 descripteurs, pièges matériels découverts en assembleur et vérification contrôlée.*

3. [`docs/03-architecture-tee-stockage-et-hierarchie-kdf.md`](docs/03-architecture-tee-stockage-et-hierarchie-kdf.md)  
   *Isolation par capacités du micro-noyau, pipeline de validation TA en 9 phases, hiérarchie de dérivation SHA-256, partitionnement dynamique RPMB (`AES-256-CTR` + `HMAC-SHA256`) et stockage d'attestation.*

4. [`docs/04-faille-root-of-trust-et-remediations.md`](docs/04-faille-root-of-trust-et-remediations.md)  
   *Preuve du paradoxe cryptographique (`RawHUK` ignoré au profit d'un identifiant public), modèle de menace asymétrique (intégrité vs confidentialité), validation PKI/X.509, comparaison `Keybox` vs `RKP` et contre-mesures d'architecture.*

5. [`tools/`](tools/README.md)  
   *Outillage générique Ghidra ([`ExportPseudoC.java`](tools/ExportPseudoC.java)) et guide d'usage en mode headless.*

---

## Principes de Publication & Statut de Divulgation

Conformément à [`DISCLAIMER.md`](DISCLAIMER.md) et à [`.gitignore`](.gitignore) :

- **Artefacts exclus du dépôt (non committés)** : bien que l'audit repose sur des dumps firmware réels (`Stage-2 Bootloader`, `EL3`, `TEE`, `Trusted Applications`, capture `RPMB`) extraits d'un appareil personnel, aucune image binaire (`.bin`, `.img`, `.elf`, `.ta`), aucun export pseudo-C propriétaire et aucune donnée extraite ne sont publiés dans Git.
- **Anonymisation complète** : tous les identifiants spécifiques à la cible (adresses physiques/MMIO, offsets RPMB, UUIDs, *magic bytes*, chaînes KDF, identifiants matériels) sont remplacés par des jetons symboliques (`<...>`). Des extraits assembleur/pseudo-C et traces de validation cryptographique **assainis** sont fournis dans [`docs/02`](docs/02-chaine-boot-et-moteur-crypto-materiel.md) et [`docs/04`](docs/04-faille-root-of-trust-et-remediations.md).
- **Statut (hors CVE)** : il s'agit d'une étude de recherche indépendante menée sur un équipement grand public personnel d'ancienne génération, publiée sans demande de CVE ni divulgation de la marque afin de rester purement éducative et défensive (non-PoC).

## Licence

Sous licence [MIT](LICENSE) pour la documentation méthodologique et l'utilitaire générique [`tools/ExportPseudoC.java`](tools/ExportPseudoC.java), sous réserve du respect strict de [`DISCLAIMER.md`](DISCLAIMER.md).
