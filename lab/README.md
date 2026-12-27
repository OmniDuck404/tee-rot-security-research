# Lab Synthétique — Test Différentiel de Frontière *Root of Trust*

[`test_rot_boundary.py`](test_rot_boundary.py) est un simulateur autonome (bibliothèque standard Python uniquement, zéro donnée réelle) qui reproduit la classe de bug documentée dans [`docs/04-faille-root-of-trust-et-remediations.md`](../docs/04-faille-root-of-trust-et-remediations.md) ainsi que le test différentiel CI/KAT proposé en remédiation.

## Exécution

```bash
python3 lab/test_rot_boundary.py
```

## Ce que démontrent les 5 tests

1. `test_1_crypto_engine_unit_test_passes_independently` : un test unitaire isolé du moteur cryptographique passe même lorsque l'assemblage `Bootloader → EL3` est défectueux.
2. `test_2_rpmb_write_integrity_still_holds_when_huk_is_buggy` : l'intégrité d'écriture RPMB (`HMAC-SHA256`, Profil 0) reste intacte malgré le bug sur le Profil 1.
3. `test_3_buggy_bootloader_allows_offline_decryption_from_public_id` : avec la copie erronée de `PUBLIC_HW_ID` à la place de `RawHUK`, la lecture brute RPMB + `PUBLIC_HW_ID` suffisent à déchiffrer le bloc hors ligne.
4. `test_4_ci_differential_kat_catches_buggy_bootloader` : le test différentiel CI/KAT (variation de `PUBLIC_HW_ID` à eFuse constante) détecte immédiatement la rupture de propagation.
5. `test_5_fixed_bootloader_passes_ci_kat_and_blocks_offline_recovery` : après correction du pointeur, le KAT CI passe et la tentative de déchiffrement hors ligne échoue.
