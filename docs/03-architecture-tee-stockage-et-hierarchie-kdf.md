# 03 — Architecture Interne du TEE, Stockage Sécurisé RPMB & Hiérarchie de Clés

## Isolation par Capacités dans le Micro-Noyau TEE

L'environnement d'exécution sécurisé (`S-EL1`) n'est pas un noyau monolithique unique : il s'appuie sur un **micro-noyau à isolation par capacités**. Chaque démon possède un espace d'adressage cloisonné et ne peut communiquer qu'à travers des **canaux IPC explicites** déclarés statiquement dans la configuration de démarrage (livrée avec le bundle TEE) puis octroyés dynamiquement lors du chargement des *Trusted Applications* (TAs).

```mermaid
flowchart TD
    BOOT["BOOT_PARAM_PAGE (RAM Physique)"] -->|"Mappage exclusif au boot"| KSVC["KEY_DAEMON (Serveur Racine de Cles)"]
    KSVC -->|"Canal IPC_KEY"| SST["SST_DAEMON (Secure Storage)"]
    KSVC -->|"Canal IPC_KEY (acces restreint)"| KM_TA["TA_KEYMASTER (Service Crypto / Attestation)"]
    KSVC -->|"Canal IPC_DEVINF"| LIBINFO["Bibliotheque Client Identite Materielle"]
    KSVC -->|"Canal IPC_CRYPTO"| LIBBTA["Client Chiffrement TA Locale"]
    KSVC -->|"Cle Logs chiffree RSA-2048"| PERSIST["Partition Persistante (Audit)"]

    LDR["TEE_TA_LOADER (Chargeur Dynamique)"] -->|"Requete verification"| SECMGR["SEC_MANAGER (Verificateur & Anti-Rollback)"]
    LDR -->|"Allocation stockage dynamique"| SST
    KM_TA -->|"Appel inter-TA (TEE_GetCallerInfo)"| KPM_TA["TA_KEY_PROVISION (Gestionnaire Keybox)"]
    KPM_TA --> SST
    SST -->|"AES-256-CTR + HMAC-SHA256"| RPMB["Partition Materielle RPMB"]
    SST -->|"AES-256-CTR"| VFS["VFS Chiffre (Stockage REE)"]
```

---

## Rôle des Quatre Démons Fondamentaux

### 1. `<KEY_DAEMON>` — Serveur Racine de Clés et d'Identité

Ce démon est le **point unique de vérité cryptographique** après le démarrage du TEE :
- Lors de l'opcode d'initialisation, il mappe la page `<BOOT_PARAM_PAGE>`, vérifie ses *magic markers*, en extrait la clé RPMB, la graine `<BOOT_SEED>`, l'identifiant matériel du SoC, le code matériel et le *Platform Serial Number* (`PSN`).
- **Toute dérivation ultérieure côté TEE devient 100 % logicielle** : `<KEY_DAEMON>` ne sollicite plus le moteur cryptographique matériel à la volée ; il pré-dérive ses sous-clés statiques en RAM une fois pour toutes.
- Il expose trois interfaces IPC isolées :
  1. **`<IPC_KEY>`** : lecture de clés/identifiants système par identifiant (`key_id`), lecture de la clé HMAC RPMB, et **dérivation dynamique de clés de partition** par *label*.
  2. **`<IPC_DEVINF>`** : exposition contrôlée des identifiants matériels (`Device ID`, code SoC, `PSN`) aux TAs autorisées lors de la génération de certificats d'attestation.
  3. **`<IPC_CRYPTO>`** : chiffrement local des fichiers `.ta` stockés sur la partition système REE (via un IV aléatoire de 16 octets stocké dans un fichier compagnon `.vec`) et protection asymétrique (`RSA-2048`) d'une clé de journaux d'audit TEE écrite dans la partition persistante.

### 2. `<SEC_MANAGER>` — Pipeline de Validation TA en 9 Étapes

Avant qu'une TA soit chargée en mémoire sécurisée, `<TEE_TA_LOADER>` délègue son contrôle sur le canal de vérification vers `<SEC_MANAGER>`. La fonction de validation exécute strictement **9 contrôles séquentiels** :

1. **Extraction UUID & métadonnées** depuis l'en-tête binaire.
2. **Validation du type d'image** binaire pris en charge par le TEE.
3. **Liste noire (*Deny-list*)** : rejet immédiat si l'UUID est révoqué.
4. **Liste blanche (*Allow-list*)** : vérification de l'appartenance aux services autorisés (Keymaster, Gatekeeper, gestionnaire de provisioning, biométrie, paiement).
5. **Validité de la chaîne de certificats X.509** par rapport aux autorités embarquées dans le bundle TEE.
6. **Vérification de signature cryptographique** du binaire de la TA.
7. **Licence d'activation matérielle** vérifiant un jeton cryptographique lié à l'identifiant unique `<SOC_ID>` via une clé publique embarquée.
8. **État RPMB & Compteur Anti-Rollback** : contrôle que la clé RPMB est initialisée et que la version de la TA n'est pas inférieure au compteur stocké de manière sécurisée dans la partition contrôle/binding RPMB.
9. **Dépaquetage vers l'ELF exécutable** : extraction en mémoire partagée sécurisée (`Dataspace`). Pour les TAs distribuées dans un conteneur chiffré (signature + bloc chiffré protégé par CRC32), le conteneur chiffre la clé de session `AES-128-CTR` en `RSA-1024` ; le vérificateur déchiffre cette enveloppe à l'aide d'une clé privée embarquée statiquement.

### 3. `<TEE_TA_LOADER>` — Attribution des Privilèges (Moindre Privilège)

À l'issue de la validation, `<TEE_TA_LOADER>` attribue les capacités IPC selon une table statique de privilèges :
- Seules **deux TAs critiques** (l'agent de provisioning usine et `<TA_KEYMASTER>`) obtiennent un accès direct à `<IPC_KEY>`.
- Une seule TA système reçoit une capacité statique pré-câblée ; **toutes les autres TAs** déclenchent l'allocation dynamique d'une capacité dédiée auprès de `<SST_DAEMON>`.

### 4. `<SST_DAEMON>` — Stockage Sécurisé & Abstraction RPMB/VFS

`<SST_DAEMON>` gère une table statique de partitions système (VFS chiffré côté REE, contrôle anti-rollback, partition statique de repli, gestionnaire d'index) et une grande région dynamique partagée entre les TAs.

---

## Architecture Cryptographique du Stockage RPMB

### Propriété Fondamentale du Standard JEDEC RPMB

Selon la spécification matérielle JEDEC (eMMC/UFS), le **RPMB** offre nativement deux asymétries critiques pour la modélisation des menaces :
- **Écriture authentifiée** : chaque trame d'écriture (bloc utile de 256 octets encadré dans une trame standard) doit porter un **HMAC-SHA256** calculé avec la clé RPMB matérielle (`Profil 0`, 32 octets) ainsi qu'un **compteur d'écriture monotone** bloquant tout rejeu ou retour arrière (*rollback*).
- **Lecture ouverte** : la lecture brute des blocs stockés dans la partition RPMB ne nécessite **aucune clé**.

Par conséquent, la **confidentialité des secrets stockés en RPMB repose exclusivement sur la couche de chiffrement logicielle implémentée par `<SST_DAEMON>`**.

### Table d'Index Dynamique & Partitionnement par Blocs

Pour isoler les différentes TAs partageant la partition dynamique RPMB, `<SST_DAEMON>` maintient une partition d'index en clair (`<SST_MGR_INDEX>`) dotée d'un en-tête versionné et d'une table d'un nombre fixe d'emplacements de 256 octets associant chaque `<TA_UUID>` à sa plage de blocs virtuels et à son quota.

Chaque bloc de **256 octets (`0x100`)** d'une partition dynamique est chiffré indépendamment en **AES-256-CTR** :
- **Taille de clé** : 256 bits (`32` octets).
- **Compteur initial / IV par bloc** : vecteur 16 octets construit à partir de l'indice logique du bloc encodé en *big-endian*, permettant un accès aléatoire rapide à n'importe quel bloc sans déchiffrer les précédents.

```
[ Bloc Virtuel N (256 o) ]
        │
        ├── IV (16 o)  = 0x00 * 12 || big_endian_u32(block_index)
        ├── Clé (32 o) = K_TA
        └── AES-256-CTR ──► Chiffré stocké en trames RPMB (authentifiées HMAC-SHA256)
```

---

## Hiérarchie Complète de Dérivation de Clés (KDF)

La rétro-ingénierie de `<KEY_DAEMON>` et de `<SST_DAEMON>` révèle une hiérarchie à deux étages fondée sur une primitive unique de hachage **SHA-256** avec séparation de domaine statique :

$$\text{KDF}(K,\; \text{Label}) = \text{SHA-256}\Big(K \;\|\; \langle\text{ZERO\_SEP\_4B}\rangle \;\|\; \langle\text{VENDOR\_TAG}\rangle \;\|\; \text{Label}\Big)$$

### Chaîne de Dérivation à Partir de `<BOOT_SEED>`

1. **Dérivation de la clé maîtresse (`MasterHUK`)** calculée une fois au démarrage :
   $$\text{MasterHUK} = \text{KDF}\big(\langle\text{BOOT\_SEED}\rangle,\; \langle\text{PLATFORM\_TAG}\rangle\big)$$
2. **Dérivation des clés statiques internes** (emplacements système prédéfinis, clé globale TEE, clé d'audit) :
   $$K_{\text{slot}} = \text{KDF}\big(\text{MasterHUK},\; \langle\text{STATIC\_SLOT\_TAG}\rangle\big)$$
3. **Dérivation d'isolation par Trusted Application** (lors du montage dynamique par `<SST_DAEMON>`) :
   $$K_{\text{TA}} = \text{KDF}\big(\text{MasterHUK},\; \langle\text{TA\_UUID\_HEX}\rangle \;\|\; \langle\text{DELIM\_1B}\rangle\big)$$

> **Observation technique critique (détail de formatage) :** Dans la fonction de construction du label de `<SST_DAEMON>`, l'UUID hexadécimal normalisé est systématiquement suffixé par **un octet délimiteur fixe supplémentaire (`<DELIM_1B>`)** avant l'appel IPC vers `<KEY_DAEMON>`. Omettre ce seul octet dans la reproduction de la hiérarchie modifie intégralement l'empreinte SHA-256 résultante et invalide le déchiffrement.

---

## Conception Bi-TA de l'Attestation & Format de Conteneur Provisionné

La rétro-ingénierie des *Trusted Applications* extraites montre une architecture à **deux étages** séparant le cycle de vie de l'approvisionnement usine et celui de l'utilisation cryptographique courante :

1. **`<TA_KEY_PROVISION>`** : propriétaire de son propre emplacement dynamique en RPMB. Lorsqu'elle reçoit une requête de lecture (`<CMD_READ_KEYBOX>`), elle interroge l'identité de l'appelant via l'API GlobalPlatform **`TEE_GetCallerInfo`** afin de s'assurer que **seule la TA `<TA_KEYMASTER>`** (correspondance exacte d'UUID et mode d'exécution TA) est autorisée à obtenir les octets déchiffrés.
2. **`<TA_KEYMASTER>`** : expose l'interface Android Keymaster/Keymint au système hôte et consomme les clés privées et certificats fournis par `<TA_KEY_PROVISION>`.

### Organisation du Stockage Persistant d'Attestation

L'analyse du binaire de `<TA_KEY_PROVISION>` établit deux constats majeurs :

- **Absence de sur-chiffrement au niveau applicatif** : la TA s'appuie intégralement sur le chiffrement **AES-256-CTR** de `<SST_DAEMON>`. Une fois cette couche unique retirée, les données de la partition sont directement lisibles. *(À l'inverse, d'autres slots observés dans la même table — tels qu'une TA d'authentification biométrique/device — conservent un format d'en-tête proche tout en appliquant un sur-chiffrement interne propre à leurs blocs utiles.)*
- **Redondance Primaire / Secours & Structure TLV/DER** :
  - **En-tête (256 octets)** : *magic number* applicatif, taille utile totale, empreinte d'intégrité **MD5** (16 octets), et identifiant du modèle.
  - **Copie miroir de secours** : dupliquée à un décalage fixe avec repli automatique en cas de corruption de la copie principale.
  - **Charge utile binaire** : sérialisation séquentielle par longueurs (`u32 len` + octets DER) contenant la paire de clés privées **ECDSA** puis **RSA**, accompagnée de leurs chaînes respectives de **3 certificats X.509** (feuille, intermédiaire, racine).

---

**Étape suivante :** [`04-faille-root-of-trust-et-remediations.md`](04-faille-root-of-trust-et-remediations.md) — comment l'audit croisé a révélé la rupture réelle de propagation de la *Root of Trust* dans cette chaîne pourtant cohérente en apparence, et comment y remédier architecturalement.
