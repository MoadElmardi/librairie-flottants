# Description

Ce projet est une implémentation d'une librairie pour faire des calculs avec des données numériques flottantes. Il a comme objectif de définir un nouveau type pour la librairie _TFHE-rs_, à savoir **_FheFloat_**, et d'implémenter les opérations arithmétiques utilisant ce type de donnée.

Les fichiers _flottants_dev.rs_ et _flottants_dev_v2.rs_ sont les deux premières versions de cette librairie. Elles ne sont pas entièrement fonctionnelles. La première version est une tentative pour présenter FheFloat comme le type _binary64_ défini dans le standard IEEE 754 2008 mais avec une allocation dynamique pour les bits de la mantisse (ce qui a été fait pour minimiser l'usage mémoire). La deuxième version utilise le type _binary64_ avec une allocation statique comme indiqué dans le standard.

La version totalement fonctionnelle est celle du fichier _flottants_dev_fixed_point.rs_ où la représentation de FheFloat est faite en point fixe: 
- 1 bit pour le signe
- 8 bits pour la partie entière
- 55 bits pour la partie fractionnaire

# Usage

Il suffit de définir les flottants dans la fonction _main_ du fichier _flottants_dev_fixed_point.rs_ et choisir l'opération à exécuter. 
![alt text](image.png)