# Charte de Recherche Sécurité & Divulgation Responsable (White-Hat)

## Objectif et Périmètre

Ce dépôt documente une **étude architecturale indépendante en sécurité des systèmes embarqués** portant sur la chaîne de confiance matérielle (*Hardware Root of Trust*), l'isolation des environnements d'exécution de confiance (*Trusted Execution Environment* — TEE) et la cryptographie de stockage persistant (*RPMB*) sur une plateforme mobile ARMv8 commerciale.

L'ensemble des travaux présentés s'inscrit exclusivement dans une démarche :

- **Éducative et défensive** : illustrer la méthodologie d'audit d'un sous-système TEE en boîte noire et analyser comment une erreur d'implémentation à la frontière *Bootloader → EL3 Monitor → TEE* peut compromettre la confidentialité de toute une hiérarchie cryptographique.
- **Architecturalement abstraite** : modéliser les primitives, les contrats de confiance entre niveaux de privilèges (`EL3` / `S-EL1`), les séquences DMA et les mécanismes de vérification sans exposer d'outils d'attaque ni de procédures exploitables.

## Politique d'Anonymisation et d'Assainissement

Conformément aux principes de recherche responsable et afin d'empêcher l'identification d'un modèle d'équipement grand public ou toute réutilisation offensive :

1. **Aucune cible matérielle ou entité commerciale identifiable** : le modèle de téléphone, le nom de code du produit, le constructeur, la référence exacte du SoC et l'éditeur du TEE ne figurent nulle part dans ce dépôt.
2. **Aucun Proof-of-Concept (PoC) ni recette opérationnelle** : aucune charge utile (*payload*) bas niveau, aucun script de déchiffrement opérationnel, aucune commande d'extraction matérielle et aucun outil de contournement d'intégrité système ne sont publiés.
3. **Neutralisation des indicateurs binaires et cryptographiques** : les adresses physiques (`RAM` / `MMIO`), identifiants d'appels `SMC`, offsets de partitions, *magic numbers*, UUIDs de Trusted Applications, chaînes de domaine KDF, clés matérielles, certificats et empreintes sont systématiquement remplacés par des **identifiants symboliques** (ex. `<BOOT_SEED>`, `<CRYPTO_DMA_BASE>`, `<TA_UUID>`).
4. **Aucun binaire propriétaire ni pseudo-C décompilé** : seul un utilitaire générique et réutilisable d'automatisation d'export pour Ghidra (`tools/ExportPseudoC.java`) est fourni.

## Responsabilité

Les analyses décrites visent uniquement à renforcer la conception d'architectures embarquées sécurisées et à démontrer l'importance d'une vérification formelle du chemin de données de la *Root of Trust* de bout en bout. Les validations cryptographiques citées ont été conduites hors ligne ou en environnement isolé sur du matériel appartenant en propre au chercheur.
