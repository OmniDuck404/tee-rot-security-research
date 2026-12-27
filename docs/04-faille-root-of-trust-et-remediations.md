# 04 — Rupture de Propagation de la *Root of Trust* : Analyse, Validation & Remédiations

## Le Paradoxe Initial : Matériel Conforme, Déchiffrement Impossible

À l'issue des phases 2 et 3, toutes les briques de la chaîne cryptographique semblaient mathématiquement fermées :

1. La séquence DMA exacte du moteur cryptographique matériel avait été désassemblée depuis le *Stage-2 Bootloader* et validée sur le matériel réel (produisant de manière déterministe la clé RPMB sur 32 octets et la graine `RawHUK` sur 16 octets).
2. La formule exacte de dérivation de `<KEY_DAEMON>` (`MasterHUK` puis clé de partition par UUID avec délimiteur final `<DELIM_1B>`) et le schéma `AES-256-CTR` par bloc de 256 octets de `<SST_DAEMON>` avaient été extraits ligne par ligne.

Pourtant, **la `RawHUK` issue du moteur matériel échouait systématiquement à déchiffrer la moindre partition RPMB** (ni l'en-tête de contrôle de `<SEC_MANAGER>`, ni les en-têtes applicatifs de `<TA_KEY_PROVISION>`).

> **Principe méthodologique clé :** Lorsqu'une chaîne cryptographique entièrement rétro-ingénierée échoue silencieusement, l'erreur provient rarement du chiffrement symétrique lui-même, mais soit d'une **constante d'entrée divergente en amont**, soit d'un **label d'isolation méconnu en aval**. Tester systématiquement la zone contrôle la plus simple (un bloc connu contenant majoritairement des octets nuls, comme la structure de liaison `<SECMGR_BIND>`) permet de vérifier l'exactitude de `MasterHUK` indépendamment des labels par TA.

---

## Découverte de la Faille : *Root-of-Trust Propagation Desynchronization*

En remontant l'analyse statique dans le *Stage-2 Bootloader* exactement à l'endroit où `<KEY_PARAM>` est assemblée en RAM dans `<BOOT_PARAM_PAGE>`, la corrélation croisée des pointeurs dévoile la cause racine :

```mermaid
sequenceDiagram
    participant FUSE as Hardware eFuses / DevInfo
    participant CRYPTO as Moteur Crypto DMA
    participant BL2 as Stage-2 Bootloader
    participant PAGE as BOOT_PARAM_PAGE (RAM)
    participant TEE as KEY_DAEMON (TEE)

    BL2->>CRYPTO: Appel HW_KEY_DERIVE_FN (Profil 1)
    CRYPTO-->>BL2: Ecrit vraie RawHUK materielle dans BUF_HW_SECRET
    FUSE-->>BL2: Copie identifiant public puce (PUBLIC_HW_ID) dans BOOT_ARG
    Note over BL2,PAGE: BUG DE PROPAGATION - Source pointee sur BOOT_ARG + OFFSET_PUBLIC_ID au lieu de BUF_HW_SECRET
    BL2->>PAGE: Ecrit PUBLIC_HW_ID dans KEY_PARAM.seed
    PAGE->>TEE: Transmis via EL3 comme s'il s'agissait du RawHUK
    TEE->>TEE: MasterHUK = SHA-256(PUBLIC_HW_ID || ZERO_SEP || tag || platform)
```

### Vérification Cryptographique (Analyse Croisée)

La vérification sur la capture statique RPMB confirme le défaut :

1. **Test sur structure à motif connu (`<SECMGR_BIND>`)** : en injectant `<PUBLIC_HW_ID>` (et non le `RawHUK` généré par le moteur DMA) comme graine `<BOOT_SEED>` dans `MasterHUK`, le bloc statique de liaison se déchiffre en un mot d'en-tête cohérent suivi de **252 octets nuls (`0x00`) consécutifs exacts** (coïncidence aléatoire négligeable sur un bloc de 256 octets), confirmant l'identité effective de `MasterHUK`.
2. **Test sur la partition dynamique de `<TA_KEY_PROVISION>`** : avec cette même `MasterHUK` et le label formaté `<TA_UUID><DELIM_1B>`, les blocs déchiffrés en `AES-256-CTR` restaurent :
   - Les deux *magic numbers* d'en-tête attendus ;
   - Le champ taille exact et le tag de modèle ;
   - Un condensat **MD5** concordant rigoureusement sur l'intégralité de la charge utile déchiffrée ;
   - La séquence binaire complète des clés ASN.1 DER (`ECDSA` et `RSA`) et des certificats X.509, ainsi que les en-têtes équivalents d'un emplacement frère dédié à l'attestation biométrique.

*(Aucune donnée extraite ni aucune valeur brute issue de ces vérifications n'est reproduite dans ce dépôt, conformément à la politique de confidentialité et d'anonymisation.)*

---

## Preuves Techniques Anonymisées

### 1. Reconstitution Pseudo-C du Désalignement de Pointeur (`Stage-2 Bootloader`)

La comparaison statique entre la routine d'initialisation cryptographique et la routine de sérialisation de `<KEY_PARAM>` met en évidence la divergence exacte de source :

```c
/* Étape A — Dérivation matérielle effective dans un tampon dédié */
hw_key_derive(PROFILE_RPMB, buf_rpmb_key,  32);  // Profil 0 -> utilisé pour <KEY_PARAM.rpmb_key>
hw_key_derive(PROFILE_HUK,  buf_hw_secret, 16);  // Profil 1 -> écrit dans <BUF_HW_SECRET>

/* Étape B — Peuplement de <KEY_PARAM> transmis à EL3 puis <KEY_DAEMON> */
memcpy(key_param + OFF_RPMB_KEY, buf_rpmb_key, 32);                       // OK : secret matériel
memcpy(key_param + OFF_HUK_SEED, g_boot_arg + OFF_PUBLIC_HW_ID, 16);      // BUG : identifiant public !
/* Attendu : memcpy(key_param + OFF_HUK_SEED, buf_hw_secret, 16); */
```

### 2. Trace de Vérification Différentielle & Validation PKI (Assainie)

```text
[1] Test différentiel sur <SECMGR_BIND> (bloc RPMB de 256 octets)
    Candidate seed = <HW_RAW_HUK>    -> decrypt_block[0..255] : entropie uniforme (échec)
    Candidate seed = <PUBLIC_HW_ID>  -> decrypt_block[0..3]   : [REDACTED_4B_HDR]
                                        decrypt_block[4..255] : 252 x 0x00 (match exact, P = 2^-2016)

[2] Validation de la partition dynamique <TA_KEY_PROVISION>
    K_TA = SHA256(MasterHUK || <ZERO_SEP_4B> || <VENDOR_TAG> || "<TA_UUID><DELIM_1B>")
    Header magic1 / magic2 : MATCH
    Payload length         : MATCH (<PAYLOAD_LEN> bytes)
    Internal MD5 checksum  : MATCH ([REDACTED_MD5])

[3] Vérification cryptographique hors ligne (OpenSSL)
    ECDSA private key syntax        : OK
    ECDSA priv_key == leaf_cert pub : True
    ECDSA X.509 chain (3 certs)     : openssl verify -> OK (rc=0)
    RSA   private key (-check)      : RSA key ok
    RSA   priv_key == leaf_cert pub : True
    RSA   X.509 chain (3 certs)     : openssl verify -> OK (rc=0)
```

> **Note sur le statut de divulgation :** Cette recherche a été menée de manière indépendante sur un appareil personnel d'ancienne génération. Aucune demande de CVE n'a été déposée et aucun constructeur n'est nommé afin de privilégier une documentation architecturale défensive sans risque de réutilisation offensive.

---

## Évaluation d'Impact & Modèle de Menace

Cette vulnérabilité illustre un mode de défaillance classique dans les architectures complexes multi-étages : **la divergence silencieuse entre l'intention de sécurité (*Root of Trust* matérielle) et le câblage réel en mémoire (*HUK-in-Name-Only*)**.

| Propriété de Sécurité | Statut Constaté | Explication Technique |
| :--- | :---: | :--- |
| **Intégrité des écritures RPMB (`HMAC-SHA256`)** | **Maintenue** | Le `Profil 0` du moteur DMA alimente directement la clé HMAC RPMB : un attaquant ne disposant pas des secrets eFuses ne peut forger de trame d'écriture RPMB acceptée par la mémoire flash. |
| **Isolation d'exécution Runtime (`TrustZone / S-EL1`)** | **Maintenue** | Les contrôleurs mémoire (`TZASC`) et l'isolation des privilèges EL3/S-EL1 empêchent la lecture directe de la mémoire du TEE depuis le système d'exploitation non sécurisé (REE) en fonctionnement normal. |
| **Confidentialité au repos des partitions TEE (`AES-256-CTR`)** | **Compromise** | Comme la lecture brute RPMB est non authentifiée par le standard JEDEC et que `MasterHUK` dérive d'un identifiant matériel public (`<PUBLIC_HW_ID>`), toute acquisition bas niveau du stockage RPMB combinée aux métadonnées lisibles du SoC permet de déchiffrer hors ligne les partitions protégées uniquement par `<SST_DAEMON>`. |
| **Confidentialité du code des `.ta` chiffrées au repos** | **Réduite** | La clé asymétrique privée (`RSA-1024`) utilisée par `<SEC_MANAGER>` pour dépaqueter les TAs chiffrées est embarquée dans le binaire TEE lui-même : elle protège contre un survol superficiel mais pas contre l'analyse statique une fois le firmware extrait *(seule la signature X.509 garantit l'intégrité)*. |

### Observations Cryptographiques Secondaires

- **Primitive KDF non standard** : l'usage d'une concaténation `SHA-256(Key || <ZERO_SEP_4B> || tag || label)` au lieu d'un **HKDF-SHA256** (RFC 5869) ou d'un **NIST SP 800-108 HMAC-SHA256** n'offre pas les garanties formelles d'extraction/expansion modernes contre les collisions structurelles et *length-extension* (bien que la concaténation de fin limite partiellement ce dernier risque).
- **Absence d'AEAD à la couche TA** : `<TA_KEY_PROVISION>` vérifie un simple hash **MD5** non authentifié à l'intérieur du flux `AES-CTR`. Si la barrière d'écriture RPMB était compromise (ou dans un contexte d'attaque sur le VFS REE), `AES-CTR` sans MAC authentifié permettrait des modifications bit-à-bit prévisibles.

---

## Méthodologie de Validation PKI & Évolution vers `RKP`

Afin de vérifier en laboratoire isolé la cohérence complète des artefacts reconstruits sans recourir à aucune comparaison externe :

1. **Vérification structurelle ASN.1 / X.509 hors ligne (`OpenSSL`)** :
   - Validation syntaxique des clés privées **ECDSA** et **RSA** (intégrité des paramètres de courbe, modules et exposants).
   - Vérification de correspondance mathématique entre chaque clé privée et la clé publique (`SubjectPublicKeyInfo`) du certificat feuille associé.
   - Validation cryptographique complète des deux chaînes de 3 certificats (`feuille → intermédiaire → racine`).
   - Vérification du statut des numéros de série vis-à-vis des listes publiques de révocation (CRL).

2. **Perspective architecturale : Legacy Static Keybox vs Remote Key Provisioning (`RKP`)** :
   - L'étude met également en évidence pourquoi l'écosystème Android moderne abandonne progressivement les *keyboxes* statiques provisionnées en usine au profit de **Remote Key Provisioning (`RKP-only`)** couplé à un module matériel dédié (**StrongBox**, racines elliptiques `P-384`) : avec `RKP`, même si un stockage persistant hérité présente un défaut d'isolation, la portée temporelle et la révocation des clés d'attestation restent strictement maîtrisées côté serveur de provisioning.

---

## Recommandations d'Architecture & Liste de Contrôle (White-Hat)

Pour les concepteurs de SoC, d'intégrateurs Bootloader et d'architectes TEE, les leçons tirées de cet audit se traduisent en 5 mesures vérifiables dès l'intégration continue (CI) :

### 1. Contrat de Données Typé & Assertions Statiques Bootloader → EL3 → TEE
- Remplacer les tampons bruts indexés par décalages non typés (`<OFFSET_SEED>`, `<OFFSET_PUB_ID>`) par des structures C partagées uniques entre le Bootloader, l'`EL3 Monitor` et `<KEY_DAEMON>`, accompagnées d'assertions de compilation (`_Static_assert(sizeof(...))`, `offsetof`).
- Introduire un champ explicite `secret_provenance_flags` signé ou vérifié en `EL3` avant de transférer le contexte vers `S-EL1`.

### 2. Dérivation Post-Lockdown Exclusivement dans le Monde Sécurisé
- Dans la mesure où l'architecture matérielle le permet, éviter de calculer le `RawHUK` dès le *Stage-2 Bootloader* pour le stocker en clair dans une page DRAM physique partagée avant l'initialisation complète des pare-feu mémoire (`TZASC`).
- Dériver `MasterHUK` directement depuis l'`EL3` (ou un service `S-EL1` privilégié) **après** verrouillage des permissions bus DMA, puis nettoyer immédiatement la graine transitoire (`explicit_bzero` avec barrière compilateur).

### 3. Tests Différentiels Automatisés (*Boot-Boundary KAT*) en CI / Usine
Un simple test unitaire de moteur crypto ne détecte pas un bug de pointeur dans la couche d'assemblage supérieure. Il est indispensable d'implémenter un test d'intégration vérifiant l'**isolation de source** (voir l'implémentation exécutable de référence dans [`lab/test_rot_boundary.py`](../lab/test_rot_boundary.py)) :
- Exécuter le pipeline complet (`Bootloader → EL3 → TEE → Secure Storage`) sur deux configurations d'émulation ou puces de test où **seul** l'identifiant matériel public (`<PUBLIC_HW_ID>`) varie tandis que les eFuses secrètes restent identiques — et vérifier que la clé de chiffrement générée demeure **strictement invariante** (et inversement, qu'un changement d'eFuse secrète modifie toujours `MasterHUK`).

### 4. Modernisation des Primitives Cryptographiques du TEE
- Remplacer la KDF `SHA-256` artisanale par un **`HKDF-SHA256` (RFC 5869)** avec séparation explicite *salt / info*.
- Remplacer le couple `AES-256-CTR + MD5` des TAs sensibles par un chiffrement authentifié (**AEAD : `AES-256-GCM` ou `ChaCha20-Poly1305`**) incluant l'UUID de la TA, l'identifiant de partition et le numéro de bloc/version dans les données associées authentifiées (*AAD*).

### 5. Transition vers `RKP` (Remote Key Provisioning)
- Décommissionner le stockage statique de clés d'attestation partagées à vie sur RPMB au profit de clés éphémères renouvelées dynamiquement et isolées dans un enclave matérielle dédiée.

---

**Navigation :** [Retour au sommaire (`README.md`)](../README.md) · [`01` Triage & Décompilation](01-triage-boite-noire-et-decompilation.md) · [`02` Boot & Crypto DMA](02-chaine-boot-et-moteur-crypto-materiel.md) · [`03` Architecture TEE & KDF](03-architecture-tee-stockage-et-hierarchie-kdf.md)
