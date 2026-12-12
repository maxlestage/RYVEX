<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Infrastructure de compilation native en Rust</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center"><a href="README.md">English</a> · Français · <a href="README.es.md">Español</a></p>

---

Ce dépôt contient **RYVEX**, une infrastructure de compilation écrite entièrement en
Rust, conçue pour devenir une alternative sérieuse à LLVM, et **son site de
présentation**. La chaîne d'outils est uniquement en Rust, sans aucune dépendance
externe. Le site est écrit en **[Rythme](https://github.com/maxlestage/Rythme)**, servi
par **[Facile](https://github.com/maxlestage/Facile)** et publié sur GitHub Pages :
**https://maxlestage.github.io/RYVEX/**.

## La chaîne d'outils

| Crate | Rôle |
| --- | --- |
| `ryvex-ir` | la représentation intermédiaire SSA : constructeur, format texte (`.ry-ir`), vérificateur, interpréteur de référence, et l'empreinte de chaque fonction (RYVEX Build Predictor) |
| `ryvex-opt` | l'optimiseur : `-O1` (simplify_cfg, mem2reg, fold, dce), `-O2` (+ sccp, gvn, licm, déroulage, inlining, globaldce) |
| `ryvex-codegen` | ce que partagent les backends : allocation de registres, objets ELF et éditeur de liens statique pour Linux (avec son optimiseur binaire, `linkopt`), objets Mach-O pour macOS (`--target aarch64-macos`, `x86_64-macos` ; exécutables liés par `ld64.lld`, pas encore exécutés sur un Mac), objets COFF et exécutables PE32+ pour Windows (`--target x86_64-windows`, `aarch64-windows` ; RYVEX les lie lui-même contre `kernel32.dll`, et `bcrypt.dll` pour les octets aléatoires, avec les tables de déroulement, `.pdata` compacte ou `.xdata` sur ARM64 ; x86-64 s'exécute sous wine, ARM64 est lu par `llvm-readobj` et lié par `lld-link`, son code exécuté sous QEMU sur Linux ; ni l'un ni l'autre encore sur une machine Windows), runtime (`memcpy`, ...) |
| `ryvex-x64` | backend x86-64 (System V ; la convention Windows x64 pour `x86_64-windows`) |
| `ryvex-a64` | backend AArch64 (AAPCS64 ; les changements d'Apple pour macOS, ceux de Microsoft pour `aarch64-windows` : x18 laissé au système, tous les arguments d'une fonction variadique dans x0-x7 puis sur la pile, cadres de plus d'une page sondés) |
| `ryvex-rv64` | backend RISC-V 64 (LP64D) |
| `ryvex-la64` | backend LoongArch64 (LP64D) |
| `ryvex-ppc64` | backend PowerPC64 (ELFv2, instructions POWER8, sans TOC), pour les deux ordres d'octets : `ppc64le` et `ppc64`, gros-boutiste |
| `ryvex-mips64` | backend MIPS64 (n64, révision 2), pour les deux ordres d'octets : `mips64el` et `mips64`, gros-boutiste |
| `ryvex-s390x` | backend s390x (z/Architecture, instructions z196 ; gros-boutiste) |
| `ryvex-sparc64` | backend SPARC64 (SPARC V9, fenêtres de registres ; gros-boutiste) |
| `ryvex-x86` | backend i686, le premier de 32 bits (`--target i686` : P6 avec SSE2, la convention System V i386, objets et exécutables statiques ELF32) : un `ptr` occupe 4 octets en mémoire et se calcule modulo 2^32 (l'interpréteur et l'optimiseur suivent la disposition des données de la cible), un `i64` est une paire de registres ; vérifié contre les objets de clang sous QEMU. Pour l'instant, fichiers de l'IR RYVEX seulement : C, LLVM IR, WebAssembly, Java et Rust sont refusés pour lui |
| `ryvex-wasm` | backend WebAssembly (wasm32, multi-valeurs) |
| `ryvex-jit` | compile en mémoire et exécute aussitôt |
| `ryvex-sdk` | le point d'entrée stable vers tout ce qui précède, et des plugins de passes d'optimisation chargés à l'exécution |
| `ryvex-plugin-example` | un exemple de plugin (réduction de force par les puissances de deux) |
| `ryvex-debug` | un débogueur sur l'interpréteur (`ryvex ir debug`), et les informations DWARF pour gdb et LLDB (`ryvex ir build -g`) : les lignes sur chaque cible ELF Linux, les valeurs de l'IR sur x86-64 |
| `ryvex-llvm` | importe la LLVM IR textuelle (`.ll`) de clang, clang++, rustc ou de tout front-end LLVM, pour toutes les cibles qui ont un backend (Linux sur x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 et MIPS64 dans les deux ordres d'octets, s390x et SPARC64 ; Windows sur x86-64 et ARM64 ; macOS sur Apple Silicon et x86-64), et celle de swiftc (`-emit-ir`) pour x86-64 Linux : `ryvex ir build fichier.ll` compile pour la cible que nomme le triplet, un programme Windows lié par RYVEX avec `msvcrt.dll`, un programme macOS par `ld64.lld`. Les programmes C de clang tournent sur chaque architecture Linux sous QEMU et sur Windows sous wine, et appellent les objets de clang dans les deux sens ; les programmes Rust avec `std` tournent sur x86-64, AArch64, RISC-V, LoongArch64 et PowerPC64 LE. Pour macOS et Windows sur ARM64 les programmes sont liés, jamais exécutés (pour Windows sur ARM64 par RYVEX et par `lld-link`, sans symbole indéfini) : seules leurs conventions d'appel sont exécutées, sur Linux sous QEMU, face aux objets de clang. Les exceptions de C++ et les paniques de Rust déroulent la pile avec les tables que RYVEX écrit (`.eh_frame`, `.gcc_except_table`) : les programmes C++ à exceptions tournent sur x86-64 Linux ; sur AArch64 et RISC-V, les tables sont vérifiées par un programme Rust qui déroule la pile sous QEMU, le C++ n'y est pas encore exécuté |
| `ryvex-wasm-import` | compile à l'avance les modules WebAssembly (`.wasm`) en passant par l'IR de RYVEX, avec les pièges et contrôles de bornes de wasm et les appels WASI d'une commande ; les programmes Go compilés avec `GOOS=wasip1 GOARCH=wasm` deviennent des exécutables natifs : `ryvex ir build prog.wasm` |
| `ryvex-c` | le front-end C17 propre à RYVEX (préprocesseur, analyseur, types, conventions d'appel C de x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 et MIPS n64 dans les deux ordres d'octets, s390x et SPARC64 V9), qui lit les en-têtes glibc du système sous Linux : `ryvex cc fichier.c`, `--target s390x` (les sept dernières sont vérifiées face à clang sous QEMU, clang 18 pour SPARC64 ; `long double` y est le `double` de 64 bits, et un programme qui utilise la bibliothèque C a besoin de celle de la cible pour être lié). Pour Windows sur x64 et ARM64 (LLP64, disposition et conventions de Microsoft, exécutables liés par RYVEX avec `msvcrt.dll` ; sur ARM64 la convention est vérifiée face à clang sous QEMU) et pour macOS sur arm64 et x86-64 (conventions d'Apple, Mach-O, lié par `ld64.lld`) : `--target x86_64-windows`, `--target aarch64-windows`, `--target aarch64-macos`, avec les en-têtes de la bibliothèque standard C17 propres à RYVEX pour les deux systèmes (aucun SDK requis ; `--sysroot` en donne d'autres) |
| `ryvex-jvm` | le bytecode Java compilé à l'avance : les fichiers de classes et les archives jar de javac (Java 25 et antérieurs) deviennent des programmes natifs sans JVM, sur toutes les cibles : `ryvex ir build Main.class`. Objets, interfaces, lambdas, records, exceptions, une bibliothèque `java.lang` écrite en IR et un ramasse-miettes. Les collections et les tris de `java.util`, `String.format` et `printf`, les expressions régulières, les streams séquentiels, `StrictMath`, `java.util.Random`, les classes atomiques et concurrentes dans l'unique thread, `ThreadLocal` et `Double.parseDouble` sont compilés à la demande depuis le JDK de l'utilisateur (21 ou 25) ; `String.getBytes` connaît UTF-8, ISO-8859-1, US-ASCII et UTF-16, les formats les constantes de `Locale` ; les programmes Kotlin tournent avec `--classpath kotlin-stdlib.jar`. Refusés avec un message : lancer un thread, la réflexion, les références faibles, les streams parallèles, les autres charsets, et `Math.sin`, `exp`, `log`, `pow` (du code machine dans `java`, dont `StrictMath` ne donne pas toujours le dernier bit) |
| `rustc_codegen_ryvex` | un backend pour rustc : Rust compilé par RYVEX au lieu de LLVM (nightly ; x86-64, ainsi qu'AArch64, RISC-V, LoongArch et PowerPC avec musl, exécutés sous QEMU ; les paniques déroulent la pile sur les cinq ; voir son [README](rustc_codegen_ryvex/README.md)) |
| `ryvex-cache` | des targets et des caches qui s'autodétruisent : éphémères par défaut, le temps d'une session de terminal ou d'une durée de 7 jours au plus, dans un budget, balayés par chaque commande ; son magasin adressé par le contenu garde le travail de `ryvex ir build` fonction par fonction (RYVEX Cache Intelligence) |
| `ryvex-cli` | la commande `ryvex` |
| `ryvex-fuzz` | les tests différentiels : des programmes aléatoires tirés d'une graine (entiers de toutes les largeurs, flottants, mémoire, boucles, appels avec des arguments sur la pile), exécutés par l'interpréteur, après l'optimiseur en O1 et O2, et compilés par chaque backend Linux, en natif ou sous QEMU, et en WebAssembly, exécuté par Node.js ; un programme qui diffère est réduit et affiché avec sa graine (`RYVEX_FUZZ_SEEDS=5000 cargo test -p ryvex-fuzz` pour une longue série). Face à LLVM aussi : des programmes C aléatoires, définis par construction, construits par clang et par RYVEX pour la même cible doivent afficher la même chose (`ryvex fuzz --against llvm`) |

```sh
cargo run -p ryvex-cli -- ir run   crates/ryvex-ir/tests/sample.ry-ir     # l'interpréteur
cargo run -p ryvex-cli -- ir opt   crates/ryvex-ir/tests/sample.ry-ir     # le module en -O2
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --target aarch64
cargo run -p ryvex-cli -- ir jit   crates/ryvex-ir/tests/sample.ry-ir
cargo run -p ryvex-cli -- ir jit --watch FILE.ry-ir                       # modifier FILE pendant qu'il tourne : hot reload
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --cache session --explain
cargo run -p ryvex-cli -- ir predict crates/ryvex-ir/tests/sample.ry-ir # ce qu'un build recompilerait
cargo run -p ryvex-cli -- ir bench bench/loop.ry-ir                       # interpréteur, natif, JIT
cargo run -p ryvex-cli -- ir tune  bench/loop.ry-ir --budget 10           # chercher la suite de passes la plus rapide
cargo run -p ryvex-cli -- build    # n'importe quel projet Cargo, dans un target détruit à la fin
```

Chaque backend est testé contre l'interpréteur : x86-64 en natif, AArch64, RISC-V,
LoongArch64, PowerPC64 (les deux ordres d'octets), MIPS64, s390x, SPARC64 et i686
sous QEMU, WebAssembly dans Node. Chaque build de `ryvex` tourne dans un répertoire
target qui s'autodétruit à la fin, et les téléchargements de Cargo sont supprimés
ensuite.

| Phase | État |
| --- | --- |
| 1. Fondations : IR, CLI, tests | faite |
| 2. Premier compilateur : x86-64, exécutables natifs | faite |
| 3. Optimiseur | faite |
| 4. Multi-plateforme : ARM64, RISC-V, WebAssembly | faite |
| 5. Écosystème : JIT, éditeur de liens, serveur de langage, SDK, plugins, débogueur | faite |
| 6. Alternative à LLVM : backend rustc sur x86-64, AArch64, RISC-V, LoongArch64 et PowerPC64 LE avec des paniques qui déroulent la pile, les front-ends C, LLVM IR, Java, Kotlin et wasm, benchmarks contre LLVM, test différentiel, versions publiées, la première cible 32 bits, i686 (faits) ; ARM et RISC-V de 32 bits, la vitesse du code généré face à LLVM, l'exécution sur de vraies machines Windows et macOS | en cours |

## Après la phase 6 : RYVEX 2.0

On ne reconstruit pas les fondations : RYVEX 2.0 part de ce dépôt tel qu'il est. Il
renforce l'alternative à LLVM (stabilité, vitesse du code généré, compatibilité avec
les toolchains) et ajoute des outils que rend possibles une représentation propre à
RYVEX. Neuf axes sont livrés dans une première forme, Build Predictor, Cache
Intelligence, ABI Inspector, Auto-Tuning, Differential Testing, Binary Optimizer, Hot Reload, Distributed Compilation et Universal Debugger ; les autres sont des objectifs, pas des fonctions déjà livrées. La
deuxième colonne dit ce qui existe aujourd'hui, la troisième ce qui reste à faire.

| Axe | Point de départ dans le dépôt | Objectif |
| --- | --- | --- |
| RYVEX Cache Intelligence | **fait pour `ryvex ir build`** : le magasin adressé par le contenu de `ryvex-cache` garde le travail de l'optimiseur et le code machine de chaque fonction, sous une clé faite exactement de ce que ce travail lit, et sert tous les projets d'une même session. Éphémère par défaut (rien de gardé, rien de réutilisé) ; `RYVEX_CACHE=session` vit jusqu'à la fin de la session du terminal, `ttl=2h` après le dernier usage, jamais plus de 7 jours, dans un budget, balayé par chaque commande ; `ryvex clean` le détruit | le même cache pour les builds de Cargo (`ryvex build`), `ryvex cc` et le backend rustc ; un cache partagé entre machines |
| RYVEX Binary Optimizer | **fait pour les exécutables statiques que lie RYVEX (Linux, les 10 architectures 64 bits et i686)** : l'éditeur de liens reçoit chaque fonction et chaque donnée avec ses relocations ; avant de disposer l'exécutable, il peut laisser de côté ce que le point d'entrée n'atteint pas (`--gc-sections`), fusionner les fonctions dont les octets et les relocations sont les mêmes, en gardant à part celles dont l'adresse est prise (nommées par une donnée ou par du code autre qu'un appel), qu'un programme peut comparer (`--icf`, la forme sûre, classes affinées jusqu'à ce que deux fonctions récursives identiques fusionnent), et ordonner les fonctions selon le graphe d'appels statique (`--order callgraph`) ou un profil (`--order profile` : le programme exécuté d'abord dans l'interpréteur ; ou `--order-file`, des lignes `COMPTE NOM` ou des noms, comme le `--symbol-ordering-file` de lld). `--link-opt` fait les trois, sur `ryvex ir build`, `ryvex cc` et `ryvex ir bench`, aussi écrit `-Wl,--gc-sections,--icf=safe` ; sans elles l'exécutable est identique, octet pour octet. `--emit-relocs` garde le code et les relocations dans l'exécutable (section `.ryvex.link`, non chargée), et `ryvex link-opt IN -o OUT` l'optimise après l'édition de liens, octet pour octet comme le build avec les options. Les exécutables de RYVEX n'ont pas de tables de déroulement, et `-g` écrit ses lignes DWARF depuis les symboles une fois l'exécutable lié (avec `-g`, rien n'est fusionné). Exécuté ici, chaque programme lié sans option, avec `--link-opt`, avec l'ordre d'un profil et dans un ordre aléatoire, tous affichant la même chose avec le même statut : 300 programmes C aléatoires de `ryvex fuzz` (tels qu'écrits, et avec leurs fonctions exportées) en `-O0` et `-O2`, en natif sur x86-64 et sous QEMU sur AArch64 et RISC-V 64 (3 600 programmes), 60 de plus sur LoongArch64, POWER (deux ordres d'octets), MIPS64 (les deux), s390x et SPARC64 (1 680), 60 programmes aléatoires de l'IR sur ces 10 et i686 (1 320), et les programmes C du dépôt qui n'utilisent pas la bibliothèque C. Mesuré : les programmes C aléatoires tels qu'écrits perdent 8 % de leur taille (des fonctions exportées inlinées ou jamais appelées), 25 à 30 % avec toutes leurs fonctions exportées ; les tests C du dépôt et les programmes Java et Go (WebAssembly) essayés ne perdent rien (leurs front-ends et l'optimiseur de l'IR ont déjà retiré le code mort, et leurs tables de méthodes prennent l'adresse de chaque fonction) ; aucune fonction identique n'y a été trouvée ; temps d'exécution inchangé au-delà du bruit sur x86-64 (`bench/loop.ry-ir` 177,0 puis 177,6 ms, médiane de 21 exécutions alternées ; le crible, le produit de matrices et les tris des tests C à 0,01 ms près, dans l'ordre du graphe d'appels ou d'un profil) : ces programmes tiennent dans les caches quel que soit l'ordre. Vérifié aussi : 40 programmes aléatoires de l'IR dont chaque fonction est écrite deux fois et appelée par les deux, sur les 11 cibles (880 programmes, 561 fonctions fusionnées) | les objets que RYVEX n'a pas faits (ceux de clang, une section par fonction) dans l'édition de liens statique ; les programmes liés par le compilateur C du système (libc, C++, Rust), dont les tables de déroulement devraient suivre les fonctions : refusés ; Windows et macOS ; les branchements courts (rel8), qui changent la taille du code |
| RYVEX Universal Debugger | **lignes faites pour les exécutables Linux des 11 cibles ELF, valeurs sur x86-64** : `ryvex ir debug` débogue sur l'interpréteur ; `ryvex ir build -g` écrit du DWARF 5 (`.debug_info`, `.debug_line`, dans la classe et l'ordre des octets de l'exécutable) pour x86-64, AArch64, RISC-V 64, LoongArch64, POWER et MIPS64 dans les deux ordres des octets, s390x, SPARC64 et i686. Les backends donnent eux-mêmes la carte de leur code (`ryvex_codegen::srcmap` : la sélection d'instructions marque où commence le code de chaque instruction de l'IR, l'allocateur de registres déplace les marques avec ses rechargements et ses déversements, l'assembleur en fait des décalages), si bien que chaque instruction a sa propre adresse, pas seulement les blocs et les appels. Sur x86-64, chaque valeur de l'IR est aussi une variable nommée comme dans le texte (`v7`), dans son registre ou sa case de déversement sur le code où elle s'y trouve (listes de positions DWARF). Exécuté ici, sur chacune des 11 cibles : chaque relocation d'un appel ou d'une adresse du programme d'exemple tombe sur la ligne de l'instruction qui la nomme, d'après la table de RYVEX et d'après `llvm-addr2line` ; `llvm-dwarfdump --verify` et `readelf` lisent les sections sans se plaindre ; le programme tourne de même avec ses lignes (nativement ou sous QEMU). gdb (x86 seulement ici) s'arrête sur les lignes, avance pas à pas, remonte à la ligne de l'appel et affiche les valeurs sur x86-64 (`print v7`, `<optimized out>` là où une valeur n'est pas). LLDB par le stub de QEMU (`qemu-aarch64 -g PORT`) s'arrête sur la première ligne d'une fonction et avance pas à pas sur AArch64, RISC-V 64, POWER (les deux ordres des octets), s390x et i686, et montre la ligne de l'appel dans la pile d'appels sur AArch64, RISC-V 64, POWER petit-boutiste et i686 | les valeurs sur les 10 autres cibles (leurs backends ne les donnent pas encore) ; les informations de cadre d'appel (`.debug_frame`), sans lesquelles un débogueur perd l'appelant sur s390x, POWER gros-boutiste, et i686 sous gdb ; un débogueur exécuté sur LoongArch64, MIPS64 et SPARC64 (LLDB ne les débogue pas ici, gdb ici ne connaît que x86) : seules leurs tables sont vérifiées ; les lignes du code optimisé (`-g` compile en `-O0`) ; Windows, macOS et WebAssembly ; l'interpréteur et le code natif derrière une seule commande |
| RYVEX Distributed Compilation | **fait dans une première forme pour `ryvex ir build` sur les cibles ELF de 64 bits, essayé sur 127.0.0.1 seulement** : `ryvex worker --listen ADRESSE` compile pour `ryvex ir build FICHIER --workers ADRESSE,... [--jobs N]` (N workers de plus dans des threads du build). Le module est lu et optimisé là où tourne le build (l'inlining de `-O2` voit tout le module) ; le code machine de ses fonctions part vers les workers par lots équilibrés par taille. Un lot se suffit à lui-même : la forme binaire de ses fonctions, avec les signatures des fonctions et la taille des données qu'elles nomment, et une empreinte de la version, de l'exécutable, de la cible et du niveau, qu'un worker refuse quand ce n'est pas la sienne. Le code revient avec ses relocations sous la forme du cache incrémental, sous sa clé, et n'est utilisé que sous la clé que le build calcule lui-même : la sortie est la même, octet pour octet, qu'un build local (x86-64, AArch64 et RISC-V, `-O0` et `-O2`, exécutés en natif ou sous QEMU). Ce que le cache contient n'est pas envoyé ; ce qu'un worker ne rend pas (injoignable, mort au milieu de sa réponse, réponse illisible, trop lent) est compilé localement. Trames TCP avec un nombre magique, une version et une longueur (256 Mio au plus), un délai sur chaque lecture ; une trame abîmée est une erreur, jamais une panique (des requêtes abîmées au hasard ont trouvé deux paniques du vérificateur, corrigées). Sur 1 337 fonctions (300 programmes aléatoires), sur une machine partagée de 4 cœurs : pas de gain mesurable avec 2 ou 3 workers locaux (x86-64 `-O0` : 1,8 à 2,0 s seul, 1,6 à 2,1 s avec des workers, dans le bruit) ; la génération de code fait environ la moitié du build à `-O0` et un cinquième à `-O2`, et le reste (lecture, optimiseur, édition de liens) reste séquentiel | des machines séparées (seul 127.0.0.1 a été essayé) ; la lecture et l'optimiseur en parallèle aussi ; des workers qui gardent un cache ; authentification et chiffrement entre machines |
| RYVEX Build Predictor | **fait pour `ryvex ir build`** : une empreinte par fonction (son code sous une forme canonique, les fonctions appelées qui peuvent y être inlinées, les données qu'elle lit, la cible, le niveau, la version) ; `ryvex ir predict` et `ryvex ir build --explain` disent quelles fonctions sont recompilées et pourquoi. Les backends ELF (x86-64, AArch64, RISC-V, LoongArch64, PowerPC64, MIPS64, s390x, SPARC64) réutilisent le code machine des autres : l'exécutable est identique, octet pour octet, à celui d'un build propre (exécuté nativement sur x86-64, sous QEMU sur AArch64 et RISC-V). Sur un module de 1 337 fonctions, un build après une modification prend 1,2 s au lieu de 2,4 s, surtout pour lire le texte | le code machine de chaque fonction pour Windows, macOS et WebAssembly (des modules entiers là) ; ne pas relire le texte des fonctions inchangées ; une prédiction exacte à `-O2` aussi (l'inliner décide sur le module optimisé) |
| RYVEX Auto-Tuning | **fait pour les cibles Linux** : `ryvex ir tune FILE` cherche des suites de passes sur le programme lui-même, à partir de `-O1` et `-O2` puis par mutations (une passe retirée, insérée, déplacée, répétée ou remplacée, les tours changés), déterministe pour une graine, dans un budget de `--budget N` programmes ou de `--time S`. Chacune est compilée pour la cible et exécutée, en natif ou sous QEMU (les temps y sont alors relatifs) ; une suite dont la sortie ou le statut diffère de ceux de l'interpréteur est rejetée et écrite en reproduction réduite (un chercheur de bugs). Les autres sont chronométrées (médiane de `--runs`, bruit) ; la gagnante est chronométrée à nouveau face à `-O2`, les exécutions entrelacées, et gardée seulement au-delà du bruit ; `--size` vise le code le plus petit. `ryvex ir build --passes` et `ryvex ir opt --passes` reprennent le fichier qu'elle écrit. Sur trois programmes en x86-64 (`bench/loop.ry-ir`, un crible et un produit de matrices sortis de clang `-O0`), aucune suite n'a battu `-O2` au-delà du bruit : le gain mesuré est de 0 % | une suite par fonction plutôt qu'une par module ; les programmes qui lisent une entrée ou sont liés à la libc ; Windows, macOS et WebAssembly ; une mesure plus calme (compteurs de performance) pour des gains plus petits que le bruit d'une machine chargée |
| RYVEX ABI Inspector | fait : `ryvex abi FICHIER.c FONC` donne, pour chaque argument et le résultat, le type C, la taille, l'alignement et la place (registres par leur nom, positions sur la pile, par référence, sret, à cheval), arguments variables compris, sur les 14 cibles 64 bits de `ryvex-c`, une ou toutes à la fois (`--all-targets`) ; `--check` construit un appelant et un appelé avec RYVEX et clang, les mélange et les exécute sur les 10 cibles Linux (en natif ou sous QEMU) et sur Windows x86-64 (sous Wine) ; macOS et Windows sur ARM64 sont seulement comparés (l'abaissement de clang) et liés, jamais exécutés ; les deux écarts avec la convention C qu'il a trouvés sur AArch64 Linux sont corrigés dans `ryvex-c` (structures packées de 16 octets au plus dans des registres entiers, agrégat homogène sur la pile avec ses propres octets, 3 ou 4 flottants rendus dans des registres) et exécutés face à clang sous QEMU | exécuter sur de vraies machines macOS et Windows sur ARM64 ; `__int128` et le `long double` de 128 bits |
| RYVEX Differential Testing | **fait face à LLVM pour Linux, dans l'intégration continue** : `ryvex fuzz --against llvm` tire d'une graine des programmes C aléatoires, définis par construction (aucun dépassement signé ; division, décalages et conversions de flottants gardés ; rien de lu avant d'être écrit), et construit chacun avec clang `-O0` et `-O2` (les références) et avec RYVEX en `-O0` et `-O2`, par `ryvex cc` et par l'IR LLVM de clang importé par `ryvex-llvm` ; les programmes s'exécutent en natif sur x86-64 et sous QEMU pour les autres cibles Linux, et doivent afficher les mêmes sommes de contrôle. Ce qu'ils affichent ne dépend pas de la cible, si bien que clang `-fsanitize=undefined` sur x86-64 est une référence aussi : quand les références sont en désaccord, c'est le générateur ou LLVM qui est signalé, pas RYVEX. Un programme que RYVEX construit mal est réduit, l'interpréteur de RYVEX dit quelle partie se trompe (front-end ou import, optimiseur, backend), et le fichier C et le module réduit sont écrits. La CI exécute les graines 0..400, puis 150 qui changent à chaque exécution, sur x86-64 et AArch64, et dépose les reproductions quand l'une diffère. Exécuté ici : 600 graines sur x86-64 et AArch64, 160 graines sous QEMU sur RISC-V 64, LoongArch64, POWER (les deux ordres d'octets), MIPS64 (les deux ordres d'octets) et s390x, et 48 sur SPARC64, chacune avec `ryvex cc` et l'import en `-O0` et `-O2` ; il a trouvé un bug de `ryvex-c`, corrigé : un champ de bits `unsigned int` plus étroit qu'`int` n'était pas promu en `int` (`-1 < s.f` était faux). Sur SPARC64, seul clang 18 compile ici, et son `-O0` divise mal (`1 / -1` donne 0 sur 32 bits) : les références le détectent, dans 6 des 48 programmes, et RYVEX n'est pas mis en cause | les programmes aléatoires de l'IR écrits en IR LLVM pour `llc`, pour que le même module passe par les deux générateurs de code ; davantage de C (unions, chaînes, arguments variables, structures passées par valeur, récursion) ; les autres cibles QEMU dans la CI ; Windows, macOS et WebAssembly |
| RYVEX Hot Reload | **fait sur x86-64 Linux, pour l'IR RYVEX, le C et l'IR LLVM** : `ryvex ir jit --watch FICHIER` exécute `@main` dans le JIT et surveille FICHIER (sa date et sa taille, puis ses octets ; `--poll MS`) ; quand il change, les empreintes du Build Predictor disent quelles fonctions ont changé et pourquoi (`@step changed: its own code changed`), seules celles-là sont compilées, dans de la mémoire neuve, et remplacées pendant que le programme tourne. Chaque appel entre les fonctions du module passe par une table d'adresses (des stubs de 8 octets, `jmp [rip + ...]` ; `addr @f` et les données qui pointent vers une fonction nomment aussi le stub), dont les entrées sont remplacées chacune par une écriture atomique : une fonction change à son prochain appel, un cadre qui tourne déjà finit dans le code où il a commencé, et l'ancien code reste en mémoire. Les globales et le tas gardent leurs adresses et leurs valeurs : une globale modifiable dont la valeur initiale a changé garde sa valeur courante ; une dont la taille, l'alignement ou la modifiabilité a changé est refusée, ou reçoit de la mémoire neuve et sa nouvelle valeur initiale avec `--reinit` ; une donnée en lecture seule modifiée part dans de la mémoire neuve avec les données qui pointent vers elle, et les fonctions qui la lisent sont recompilées. Une fonction dont la signature change reçoit une nouvelle entrée et ses appelants sont recompilés, tandis que les cadres des anciens appelants appellent toujours l'ancienne version ; refusé quand son adresse est prise. Chaque fonction est optimisée seule (`-O2` sans inlining), pour qu'une modification reste dans les fonctions où elle est faite. Pour les intégrateurs, `ryvex_jit::HotJit` : charger un module, le recharger, obtenir un rapport (ou la raison d'un refus, après lequel rien n'a changé). Le C passe par `ryvex-c`, et les fonctions de la bibliothèque C sont trouvées par `dlsym`. Exécuté ici : les tests de `ryvex-jit` remplacent `@step` dans une boucle qui tourne dans le JIT, à une itération donnée (depuis un rappel de la boucle), et vérifient son compteur dans une globale et son mot du tas, les refus d'une disposition modifiée et d'une nouvelle signature dont l'adresse est prise, la nouvelle entrée d'une nouvelle signature, et une donnée en lecture seule déplacée ; le test de la CLI modifie un fichier sous un programme qui tourne ; à la main, un programme de l'IR et un programme C (`printf`, `calloc`), et l'IR LLVM qu'en écrit clang, modifiés pendant qu'ils tournent. Mesuré (build release), du changement vu au remplacement : 0,6 ms pour une fonction d'un programme de l'IR de 3 fonctions, 10 ms pour le programme C (ses en-têtes relus), 28 à 51 ms pour une fonction parmi 1 003 (tout le texte relu, vérifié et ses empreintes recalculées) | ne relire que ce qui a changé ; les autres architectures (le JIT est x86-64 seulement) et systèmes ; les données de la bibliothèque C (`stdout`, `errno` : trop loin pour des adresses de 32 bits) ; surveiller les en-têtes qu'inclut un fichier C ; WebAssembly et Java, lus de la même façon mais pas essayés ; le déroulement à travers le code du JIT ; modifier un cadre qui tourne (remplacement sur la pile) ; les programmes à plusieurs threads, rechargés chacun à un point sûr |
| RYVEX Universal Toolchain | `ryvex cc`, `ryvex build`, `ryvex ir lsp` | une installation simple, et l'intégration aux éditeurs, aux IDE et aux systèmes de build |

## Le site

- **Trois langues** : anglais, français et espagnol (`/en/`, `/fr/`, `/es/`) ; la racine
  envoie chaque visiteur vers la langue de son navigateur.
- **Mobile first**, sans aucun défilement horizontal dès 320 px.
- **Animations 2D** uniquement en CSS (liées au défilement quand le navigateur le
  permet), et aucune pour qui demande moins de mouvement à son système.
- **Deux îlots interactifs** écrits en Rythme et exécutés dans le navigateur :
  l'optimiseur, qui montre une fonction traverser les passes, et le terminal `ryvex`.
- **Une application installable (PWA)** qui fonctionne hors ligne, dans chaque langue.
- **Un footer complet** : projet, écosystème, cibles, famille, ressources, légal,
  langues.
- Aucun cookie, aucun traceur, aucune publicité.

## Organisation

```
app.ry            l'application : routes, redirection par langue, sitemap, PWA
accueil.ry        la page d'accueil, section par section
mise_en_page.ry   le document, l'en-tête, le menu mobile et le footer
pages.ry          mentions légales, confidentialité, pages hors ligne et 404
textes.ry         tous les textes, en anglais, français et espagnol
icones.ry         les icônes SVG et le logo RYVEX
client/           les îlots exécutés dans le navigateur (passes.ry, terminal.ry)
tests/            les tests du site (facile test)
public/           site.css, logo, favicon, image Open Graph, icônes de la PWA
app.json          l'ancienne application Heroku (buildpack RYFORGE), plus déployée
crates/           la chaîne d'outils RYVEX, en Rust (voir plus haut)
bench/            des programmes pour `ryvex ir bench` et `ryvex ir tune`
scripts/pages.sh  la copie statique du site pour GitHub Pages
.github/workflows/pages.yml   le site publié sur GitHub Pages
.github/workflows/ci.yml   vérification, tests, fusion automatique dans master, nettoyage des caches
```

## Le lancer

```sh
facile dev        # http://localhost:3000, avec rechargement à chaud
facile check .    # chaque route, page et îlot
facile test .     # les tests, en mémoire
```

## Publier

À chaque push sur `master`, le workflow Pages installe la dernière version de Facile
(vérifiée avec ses `SHA256SUMS`), sert le site, copie chaque page et chaque fichier avec
`scripts/pages.sh` (adresses placées sous `/RYVEX/`), et publie la copie sur GitHub
Pages. Les caches sont vidés ensuite.

## Intégration continue

Chaque push est vérifié : le site (`facile check`, `facile test`) et la chaîne d'outils
avec la dernière version stable de Rust (`cargo fmt --check`, `cargo clippy -D
warnings`, `cargo test`), puis fusionné automatiquement dans `master`. Ensuite, tous
les caches sont vidés : les caches Rust du runner (cargo, rustup, `target`) et les
caches GitHub Actions du dépôt.

## Licence

Propriétaire : tous droits réservés (voir [LICENSE](LICENSE)). Le code source peut être
lu ici, mais l'utiliser, le copier, le modifier ou le distribuer demande l'autorisation
écrite de l'auteur.

---

© Maxime Nathan Lestage — RYVEX fait partie de la famille Rythme, avec Facile et RYFORGE.
