# Outillage Générique d'Analyse Statique

Ce répertoire contient uniquement l'utilitaire générique et agnostique de la cible utilisé lors de la phase de rétro-ingénierie statique. Aucun script d'extraction matériel, aucun parseur de format propriétaire et aucune constante spécifique à un équipement n'y sont inclus.

## [`ExportPseudoC.java`](ExportPseudoC.java)

Script Ghidra (`GhidraScript`) conçu pour l'exécution en mode *headless* (`analyzeHeadless`).

### Fonctionnement

- Parcourt l'ensemble des fonctions détectées dans un module ELF importé dans Ghidra.
- Ignore les fonctions externes (`func.isExternal()`) et les *thunks* (`func.isThunk()`) afin de concentrer l'export sur le code métier.
- Exécute le décompilateur (`DecompInterface`) avec un délai maximal de `30` secondes par fonction et exporte le pseudo-C dans `<program_name>.c` avec l'architecture et l'adresse d'entrée de chaque fonction.

### Exemple d'utilisation générique

```bash
analyzeHeadless /path/to/ghidra_workspace AuditProject \
    -import /path/to/extracted/module.elf \
    -scriptPath ./tools \
    -postScript ExportPseudoC.java /path/to/decompiled_output
```
