<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Infraestructura de compilación nativa en Rust</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center"><a href="README.md">English</a> · <a href="README.fr.md">Français</a> · Español</p>

---

Este repositorio contiene **RYVEX**, una infraestructura de compilación escrita
completamente en Rust, diseñada para convertirse en una alternativa seria a LLVM, y
**su sitio de presentación**. La cadena de herramientas es solo Rust, sin ninguna
dependencia externa. El sitio está escrito en
**[Rythme](https://github.com/maxlestage/Rythme)**, servido por
**[Facile](https://github.com/maxlestage/Facile)** y publicado en GitHub Pages:
**https://maxlestage.github.io/RYVEX/**.

## La cadena de herramientas

| Crate | Qué es |
| --- | --- |
| `ryvex-ir` | la representación intermedia SSA: constructor, formato de texto (`.ry-ir`), verificador, intérprete de referencia, y la huella de cada función (RYVEX Build Predictor) |
| `ryvex-opt` | el optimizador: `-O1` (simplify_cfg, mem2reg, fold, dce), `-O2` (+ sccp, gvn, licm, desenrollado, inlining, globaldce) |
| `ryvex-codegen` | lo que comparten los backends: asignación de registros, objetos ELF y enlazador estático para Linux (con su optimizador binario, `linkopt`), objetos Mach-O para macOS (`--target aarch64-macos`, `x86_64-macos`; ejecutables enlazados por `ld64.lld`, aún no ejecutados en un Mac), objetos COFF y ejecutables PE32+ para Windows (`--target x86_64-windows`, `aarch64-windows`; RYVEX los enlaza él mismo contra `kernel32.dll`, y `bcrypt.dll` para los bytes aleatorios, con las tablas de desenrollado, `.pdata` compacta o `.xdata` en ARM64; x86-64 se ejecuta bajo wine, ARM64 lo lee `llvm-readobj` y lo enlaza `lld-link`, su código se ejecuta bajo QEMU en Linux; ninguno aún en una máquina Windows), runtime (`memcpy`, ...) |
| `ryvex-x64` | backend x86-64 (System V; la convención Windows x64 para `x86_64-windows`) |
| `ryvex-a64` | backend AArch64 (AAPCS64; los cambios de Apple para macOS, los de Microsoft para `aarch64-windows`: x18 reservado al sistema, todos los argumentos de una función variádica en x0-x7 y luego en la pila, marcos de más de una página sondeados) |
| `ryvex-rv64` | backend RISC-V 64 (LP64D) |
| `ryvex-la64` | backend LoongArch64 (LP64D) |
| `ryvex-ppc64` | backend PowerPC64 (ELFv2, instrucciones POWER8, sin TOC), para los dos órdenes de bytes: `ppc64le` y `ppc64`, big-endian |
| `ryvex-mips64` | backend MIPS64 (n64, revisión 2), para los dos órdenes de bytes: `mips64el` y `mips64`, big-endian |
| `ryvex-s390x` | backend s390x (z/Architecture, instrucciones z196; big-endian) |
| `ryvex-sparc64` | backend SPARC64 (SPARC V9, ventanas de registros; big-endian) |
| `ryvex-x86` | backend i686, el primero de 32 bits (`--target i686`: P6 con SSE2, la convención System V i386, objetos y ejecutables estáticos ELF32): un `ptr` ocupa 4 bytes en memoria y se calcula módulo 2^32 (el intérprete y el optimizador siguen la disposición de datos del destino), un `i64` es un par de registros; comprobado contra los objetos de clang con QEMU. Por ahora, solo archivos de la IR de RYVEX: C, LLVM IR, WebAssembly, Java y Rust se rechazan para él |
| `ryvex-rv32` | backend RISC-V 32, el segundo de 32 bits (`--target riscv32`: RV32IMAFD, la convención ILP32D, objetos ELF32 con reubicaciones `Elf32_Rela` y ejecutables estáticos): los codificadores de `ryvex-rv64` con registros de 32 bits, un `i64` en un par de registros (su división y sus conversiones desde y hacia los flotantes son funciones de la IR añadidas al módulo, compartidas con i686 en `ryvex-codegen`), un `f64` pasado entre registros enteros y flotantes por la pila (RV32 no tiene `fmv.d.x`); comprobado contra los objetos de clang (`-mabi=ilp32d`) y con los programas aleatorios de `ryvex-fuzz` con `qemu-riscv32`. Por ahora, solo archivos de la IR de RYVEX, como en i686; ni desenrollado de la pila, ni convención Swift, ni reutilización del código de cada función |
| `ryvex-wasm` | backend WebAssembly (wasm32, multivalor) |
| `ryvex-jit` | compila en memoria y ejecuta enseguida |
| `ryvex-sdk` | el punto de entrada estable a todo lo anterior, y plugins de pasadas de optimización cargados en tiempo de ejecución |
| `ryvex-plugin-example` | un plugin de ejemplo (reducción de fuerza por potencias de dos) |
| `ryvex-debug` | un depurador sobre el intérprete (`ryvex ir debug`), e información DWARF para gdb y LLDB (`ryvex ir build -g`): las líneas en cada objetivo ELF de Linux, los valores de la IR en x86-64 |
| `ryvex-llvm` | importa la LLVM IR textual (`.ll`) de clang, clang++, rustc o cualquier front-end LLVM, para todos los destinos que tienen backend (Linux en x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 y MIPS64 en los dos órdenes de bytes, s390x y SPARC64; Windows en x86-64 y ARM64; macOS en Apple Silicon y x86-64), y la de swiftc (`-emit-ir`) para x86-64 Linux: `ryvex ir build archivo.ll` compila para el destino que nombra el triple, un programa de Windows enlazado por RYVEX con `msvcrt.dll`, uno de macOS por `ld64.lld`. Los programas C de clang se ejecutan en cada arquitectura Linux bajo QEMU y en Windows bajo wine, y llaman a los objetos de clang en ambos sentidos; los programas Rust con `std` se ejecutan en x86-64, AArch64, RISC-V, LoongArch64 y PowerPC64 LE. Para macOS y Windows en ARM64 los programas se enlazan, nunca se ejecutan (para Windows en ARM64 por RYVEX y por `lld-link`, sin símbolos indefinidos): solo sus convenciones de llamada se ejecutan, en Linux bajo QEMU, frente a los objetos de clang. Las excepciones de C++ y los pánicos de Rust desenrollan la pila con las tablas que RYVEX escribe (`.eh_frame`, `.gcc_except_table`): los programas C++ con excepciones se ejecutan en x86-64 Linux; en AArch64 y RISC-V las tablas se comprueban con un programa Rust que desenrolla la pila bajo QEMU, C++ aún no se ejecuta allí |
| `ryvex-wasm-import` | compila por adelantado los módulos WebAssembly (`.wasm`) a través del IR de RYVEX, con las trampas y comprobaciones de límites de wasm y las llamadas WASI de un comando; los programas Go compilados con `GOOS=wasip1 GOARCH=wasm` se ejecutan como ejecutables nativos: `ryvex ir build prog.wasm` |
| `ryvex-c` | el front-end C17 propio de RYVEX (preprocesador, analizador, tipos, convenciones de llamada C de x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 y MIPS n64 en los dos órdenes de bytes, s390x y SPARC64 V9), que lee las cabeceras glibc del sistema en Linux: `ryvex cc archivo.c`, `--target s390x` (las siete últimas se comprueban frente a clang bajo QEMU, clang 18 para SPARC64; `long double` es allí el `double` de 64 bits, y un programa que usa la biblioteca C necesita la del destino para enlazarse). Para Windows en x64 y ARM64 (LLP64, disposición y convenciones de Microsoft, ejecutables enlazados por RYVEX con `msvcrt.dll`; en ARM64 la convención se comprueba frente a clang bajo QEMU) y para macOS en arm64 y x86-64 (convenciones de Apple, Mach-O, enlazado por `ld64.lld`): `--target x86_64-windows`, `--target aarch64-windows`, `--target aarch64-macos`, con las cabeceras de la biblioteca estándar C17 propias de RYVEX para ambos sistemas (sin SDK; `--sysroot` da otras) |
| `ryvex-jvm` | el bytecode de Java compilado por adelantado: los archivos de clases y los jar de javac (Java 25 y anteriores) se convierten en programas nativos sin JVM, en todos los destinos: `ryvex ir build Main.class`. Objetos, interfaces, lambdas, records, excepciones, una biblioteca `java.lang` escrita en IR y un recolector de basura. Las colecciones y las ordenaciones de `java.util`, `String.format` y `printf`, las expresiones regulares, los streams secuenciales, `StrictMath`, `java.util.Random`, las clases atómicas y concurrentes en el único hilo, `ThreadLocal` y `Double.parseDouble` se compilan bajo demanda desde el JDK del usuario (21 o 25); `String.getBytes` conoce UTF-8, ISO-8859-1, US-ASCII y UTF-16, los formatos las constantes de `Locale`; los programas en Kotlin funcionan con `--classpath kotlin-stdlib.jar`. Rechazados con un mensaje: lanzar un hilo, la reflexión, las referencias débiles, los streams paralelos, los demás charsets, y `Math.sin`, `exp`, `log`, `pow` (código máquina en `java`, cuyo último bit `StrictMath` no siempre da) |
| `rustc_codegen_ryvex` | un backend para rustc: Rust compilado por RYVEX en lugar de LLVM (nightly; x86-64, y AArch64, RISC-V, LoongArch y PowerPC con musl, ejecutados con QEMU; los pánicos desenrollan la pila en los cinco; ver su [README](rustc_codegen_ryvex/README.md)) |
| `ryvex-cache` | targets y cachés que se autodestruyen: efímeros por defecto, durante una sesión de terminal o un plazo de 7 días como máximo, dentro de un presupuesto, barridos por cada comando; su almacén direccionado por contenido guarda el trabajo de `ryvex ir build` función por función (RYVEX Cache Intelligence) |
| `ryvex-cli` | el comando `ryvex` |
| `ryvex-fuzz` | las pruebas diferenciales: programas aleatorios a partir de una semilla (enteros de todos los anchos, flotantes, memoria, bucles, llamadas con argumentos en la pila), ejecutados por el intérprete, tras el optimizador en O1 y O2, y compilados por cada backend de Linux, de forma nativa o con QEMU, y a WebAssembly, ejecutado por Node.js; un programa que difiere se reduce y se muestra con su semilla (`RYVEX_FUZZ_SEEDS=5000 cargo test -p ryvex-fuzz` para una serie larga). Frente a LLVM también: programas C aleatorios, definidos por construcción, construidos por clang y por RYVEX para el mismo objetivo deben imprimir lo mismo (`ryvex fuzz --against llvm`) |

```sh
cargo run -p ryvex-cli -- ir run   crates/ryvex-ir/tests/sample.ry-ir     # el intérprete
cargo run -p ryvex-cli -- ir opt   crates/ryvex-ir/tests/sample.ry-ir     # el módulo en -O2
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --target aarch64
cargo run -p ryvex-cli -- ir jit   crates/ryvex-ir/tests/sample.ry-ir
cargo run -p ryvex-cli -- ir jit --watch FILE.ry-ir                       # modificar FILE mientras se ejecuta: hot reload
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --cache session --explain
cargo run -p ryvex-cli -- ir predict crates/ryvex-ir/tests/sample.ry-ir # lo que un build recompilaría
cargo run -p ryvex-cli -- ir bench bench/loop.ry-ir                       # intérprete, nativo, JIT
cargo run -p ryvex-cli -- ir tune  bench/loop.ry-ir --budget 10           # buscar la secuencia de pasadas más rápida
cargo run -p ryvex-cli -- build    # cualquier proyecto Cargo, en un target destruido al final
```

Cada backend se prueba contra el intérprete: x86-64 de forma nativa, AArch64, RISC-V,
LoongArch64, PowerPC64 (los dos órdenes de bytes), MIPS64, s390x, SPARC64, i686 y
RISC-V 32 con QEMU, WebAssembly en Node. Cada build de `ryvex` se ejecuta en un directorio target
que se autodestruye al final, y las descargas de Cargo se eliminan después.

| Fase | Estado |
| --- | --- |
| 1. Fundamentos: IR, CLI, pruebas | hecha |
| 2. Primer compilador: x86-64, ejecutables nativos | hecha |
| 3. Optimizador | hecha |
| 4. Multiplataforma: ARM64, RISC-V, WebAssembly | hecha |
| 5. Ecosistema: JIT, enlazador, servidor de lenguaje, SDK, plugins, depurador | hecha |
| 6. Alternativa a LLVM: backend de rustc en x86-64, AArch64, RISC-V, LoongArch64 y PowerPC64 LE con pánicos que desenrollan la pila, los front-ends de C, LLVM IR, Java, Kotlin y wasm, benchmarks contra LLVM, pruebas diferenciales, versiones publicadas, los objetivos de 32 bits i686 y RISC-V 32 (hechos); ARM de 32 bits, la velocidad del código generado frente a LLVM, la ejecución en máquinas Windows y macOS reales | en curso |

## Después de la fase 6: RYVEX 2.0

No se reconstruyen los cimientos: RYVEX 2.0 parte de este repositorio tal como está.
Refuerza la alternativa a LLVM (estabilidad, velocidad del código generado,
compatibilidad con las toolchains) y añade herramientas que hace posibles una
representación propia. Nueve ejes están entregados en una primera forma, Build Predictor,
Cache Intelligence, ABI Inspector, Auto-Tuning, Differential Testing, Binary Optimizer, Hot Reload, Distributed Compilation y Universal Debugger; los demás son objetivos, no funciones ya entregadas. La segunda
columna dice lo que existe hoy, la tercera lo que queda por hacer.

| Eje | Punto de partida en el repositorio | Objetivo |
| --- | --- | --- |
| RYVEX Cache Intelligence | **hecho para `ryvex ir build`**: el almacén direccionado por contenido de `ryvex-cache` guarda el trabajo del optimizador y el código máquina de cada función, con una clave hecha exactamente de lo que ese trabajo lee, y sirve a todos los proyectos de una misma sesión. Efímero por defecto (nada se guarda, nada se reutiliza); `RYVEX_CACHE=session` vive hasta el final de la sesión del terminal, `ttl=2h` tras el último uso, nunca más de 7 días, dentro de un presupuesto, barrido por cada comando; `ryvex clean` lo destruye | la misma caché para los builds de Cargo (`ryvex build`), `ryvex cc` y el backend de rustc; una caché compartida entre máquinas |
| RYVEX Binary Optimizer | **hecho para los ejecutables estáticos que enlaza RYVEX (Linux, las 10 arquitecturas de 64 bits, i686 y RISC-V 32)**: el enlazador recibe cada función y cada dato con sus reubicaciones; antes de disponer el ejecutable, puede dejar fuera lo que el punto de entrada no alcanza (`--gc-sections`), fusionar las funciones cuyos bytes y reubicaciones son los mismos, manteniendo aparte aquellas cuya dirección se toma (nombradas por un dato o por código que no es una llamada), que un programa puede comparar (`--icf`, la forma segura, clases refinadas hasta que dos funciones recursivas idénticas se fusionan), y ordenar las funciones según el grafo de llamadas estático (`--order callgraph`) o un perfil (`--order profile`: el programa ejecutado antes en el intérprete; o `--order-file`, líneas `CUENTA NOMBRE` o nombres, como el `--symbol-ordering-file` de lld). `--link-opt` hace las tres, en `ryvex ir build`, `ryvex cc` y `ryvex ir bench`, también escrito `-Wl,--gc-sections,--icf=safe`; sin ellas el ejecutable es idéntico, byte a byte. `--emit-relocs` guarda el código y las reubicaciones en el ejecutable (sección `.ryvex.link`, no cargada), y `ryvex link-opt IN -o OUT` lo optimiza después del enlazado, byte a byte como el build con las opciones. Los ejecutables de RYVEX no tienen tablas de desenrollado, y `-g` escribe sus líneas DWARF desde los símbolos una vez enlazado el ejecutable (con `-g`, nada se fusiona). Ejecutado aquí, cada programa enlazado sin opciones, con `--link-opt`, con el orden de un perfil y en un orden aleatorio, todos imprimiendo lo mismo con el mismo estado: 300 programas C aleatorios de `ryvex fuzz` (tal como están escritos, y con sus funciones exportadas) en `-O0` y `-O2`, de forma nativa en x86-64 y bajo QEMU en AArch64 y RISC-V 64 (3 600 programas), 60 más en LoongArch64, POWER (los dos órdenes de bytes), MIPS64 (los dos), s390x y SPARC64 (1 680), 60 programas aleatorios de la IR en esos 10 e i686 (1 320), y los programas C del repositorio que no usan la biblioteca C. Medido: los programas C aleatorios tal como están escritos pierden un 8 % de su tamaño (funciones exportadas integradas o nunca llamadas), del 25 al 30 % con todas sus funciones exportadas; los tests C del repositorio y los programas Java y Go (WebAssembly) probados no pierden nada (sus front-ends y el optimizador de la IR ya quitaron el código muerto, y sus tablas de métodos toman la dirección de cada función); no se encontró ninguna función idéntica en ellos; tiempo de ejecución sin cambio más allá del ruido en x86-64 (`bench/loop.ry-ir` 177,0 y luego 177,6 ms, mediana de 21 ejecuciones alternadas; la criba, el producto de matrices y las ordenaciones de los tests C con 0,01 ms de diferencia, en el orden del grafo de llamadas o de un perfil): estos programas caben en las cachés sea cual sea el orden. Comprobado también: 40 programas aleatorios de la IR cuyas funciones están escritas dos veces y se llaman por ambas, en los 11 objetivos (880 programas, 561 funciones fusionadas) | los objetos que RYVEX no hizo (los de clang, una sección por función) en el enlazado estático; los programas enlazados por el compilador C del sistema (libc, C++, Rust), cuyas tablas de desenrollado tendrían que seguir a las funciones: rechazados; Windows y macOS; los saltos cortos (rel8), que cambian el tamaño del código |
| RYVEX Universal Debugger | **líneas hechas para los ejecutables Linux de los 12 objetivos ELF, valores en x86-64**: `ryvex ir debug` depura sobre el intérprete; `ryvex ir build -g` escribe DWARF 5 (`.debug_info`, `.debug_line`, en la clase y el orden de bytes del ejecutable) para x86-64, AArch64, RISC-V 64, LoongArch64, POWER y MIPS64 en los dos órdenes de bytes, s390x, SPARC64, i686 y RISC-V 32. Los backends dan ellos mismos el mapa de su código (`ryvex_codegen::srcmap`: la selección de instrucciones marca dónde empieza el código de cada instrucción de la IR, el asignador de registros mueve las marcas con sus recargas y derrames, el ensamblador las convierte en desplazamientos), así que cada instrucción tiene su propia dirección, no solo los bloques y las llamadas. En x86-64, cada valor de la IR es además una variable nombrada como en el texto (`v7`), en su registro o su ranura de derrame sobre el código donde está (listas de ubicaciones DWARF). Ejecutado aquí, en cada uno de los 12 objetivos: cada relocación de una llamada o de una dirección del programa de ejemplo cae en la línea de la instrucción que la nombra, según la tabla de RYVEX y según `llvm-addr2line`; `llvm-dwarfdump --verify` y `readelf` leen las secciones sin queja; el programa se ejecuta igual con sus líneas (de forma nativa o bajo QEMU). gdb (solo x86 aquí) se detiene en las líneas, avanza paso a paso, vuelve a la línea de la llamada y muestra los valores en x86-64 (`print v7`, `<optimized out>` donde un valor no está). LLDB a través del stub de QEMU (`qemu-aarch64 -g PORT`) se detiene en la primera línea de una función y avanza paso a paso en AArch64, RISC-V 64, POWER (los dos órdenes de bytes), s390x e i686, y muestra la línea de la llamada en la pila de llamadas en AArch64, RISC-V 64, POWER little-endian e i686 | los valores en los otros 10 objetivos (sus backends aún no los dan); la información de marcos de llamada (`.debug_frame`), sin la cual un depurador pierde al llamador en s390x, POWER big-endian, e i686 bajo gdb; un depurador ejecutado en LoongArch64, MIPS64, SPARC64 y RISC-V 32 (LLDB no los depura aquí, gdb aquí solo conoce x86): solo se comprueban sus tablas; las líneas del código optimizado (`-g` compila en `-O0`); Windows, macOS y WebAssembly; el intérprete y el código nativo detrás de una sola orden |
| RYVEX Distributed Compilation | **hecho en una primera forma para `ryvex ir build` en los objetivos ELF de 64 bits, probado solo en 127.0.0.1**: `ryvex worker --listen DIRECCIÓN` compila para `ryvex ir build ARCHIVO --workers DIRECCIÓN,... [--jobs N]` (N workers más en hilos del build). El módulo se lee y se optimiza donde corre el build (el inlining de `-O2` ve todo el módulo); el código máquina de sus funciones va a los workers en lotes equilibrados por tamaño. Un lote se basta a sí mismo: la forma binaria de sus funciones, con las firmas de las funciones y el tamaño de los datos que nombran, y una huella de la versión, del ejecutable, del objetivo y del nivel, que un worker rechaza cuando no es la suya. El código vuelve con sus reubicaciones en la forma de la caché incremental, con su clave, y solo se usa con la clave que el build calcula él mismo: la salida es la misma, byte a byte, que un build local (x86-64, AArch64 y RISC-V, `-O0` y `-O2`, ejecutados de forma nativa o bajo QEMU). Lo que la caché guarda no se envía; lo que un worker no devuelve (inalcanzable, muerto en medio de su respuesta, respuesta ilegible, demasiado lento) se compila localmente. Tramas TCP con un número mágico, una versión y una longitud (256 MiB como mucho), un plazo en cada lectura; una trama dañada es un error, nunca un pánico (peticiones dañadas al azar encontraron dos pánicos del verificador, corregidos). Con 1 337 funciones (300 programas aleatorios), en una máquina compartida de 4 núcleos: ninguna ganancia medible con 2 o 3 workers locales (x86-64 `-O0`: de 1,8 a 2,0 s solo, de 1,6 a 2,1 s con workers, dentro del ruido); la generación de código es cerca de la mitad del build en `-O0` y una quinta parte en `-O2`, y el resto (lectura, optimizador, enlazado) sigue siendo secuencial | máquinas separadas (solo se ha probado 127.0.0.1); la lectura y el optimizador también en paralelo; workers que guarden una caché; autenticación y cifrado entre máquinas |
| RYVEX Build Predictor | **hecho para `ryvex ir build`**: una huella por función (su código en forma canónica, las funciones llamadas que pueden insertarse en ella, los datos que lee, el objetivo, el nivel, la versión); `ryvex ir predict` y `ryvex ir build --explain` dicen qué funciones se recompilan y por qué. Los backends ELF (x86-64, AArch64, RISC-V, LoongArch64, PowerPC64, MIPS64, s390x, SPARC64) reutilizan el código máquina de las demás: el ejecutable es idéntico, byte a byte, al de un build limpio (ejecutado de forma nativa en x86-64, bajo QEMU en AArch64 y RISC-V). En un módulo de 1 337 funciones, un build tras una modificación tarda 1,2 s en lugar de 2,4 s, sobre todo en leer el texto | el código máquina de cada función para Windows, macOS y WebAssembly (módulos enteros allí); no volver a leer el texto de las funciones sin cambios; una predicción exacta también en `-O2` (el inliner decide sobre el módulo optimizado) |
| RYVEX Auto-Tuning | **hecho para los objetivos Linux**: `ryvex ir tune FILE` busca secuencias de pasadas en el propio programa, a partir de `-O1` y `-O2` y luego por mutaciones (una pasada quitada, insertada, movida, repetida o sustituida, las rondas cambiadas), determinista para una semilla, dentro de `--budget N` programas o de `--time S`. Cada una se compila para el objetivo y se ejecuta, en nativo o bajo QEMU (los tiempos son entonces relativos); una secuencia cuya salida o estado difiere de los del intérprete se rechaza y se escribe como reproducción reducida (un buscador de errores). Las demás se cronometran (mediana de `--runs`, ruido); la ganadora se cronometra de nuevo frente a `-O2`, las ejecuciones intercaladas, y solo se conserva más allá del ruido; `--size` busca el código más pequeño. `ryvex ir build --passes` y `ryvex ir opt --passes` reutilizan el archivo que escribe. En tres programas en x86-64 (`bench/loop.ry-ir`, una criba y un producto de matrices salidos de clang `-O0`), ninguna secuencia superó a `-O2` más allá del ruido: la ganancia medida es del 0 % | una secuencia por función en lugar de una por módulo; los programas que leen una entrada o se enlazan con la libc; Windows, macOS y WebAssembly; una medida más tranquila (contadores de rendimiento) para ganancias menores que el ruido de una máquina cargada |
| RYVEX ABI Inspector | hecho: `ryvex abi ARCHIVO.c FUNC` da, para cada argumento y el resultado, el tipo C, el tamaño, la alineación y el lugar (registros por su nombre, posiciones en la pila, por referencia, sret, repartido), argumentos variables incluidos, en los 14 objetivos de 64 bits de `ryvex-c`, uno o todos a la vez (`--all-targets`); `--check` construye un llamador y un llamado con RYVEX y clang, los mezcla y los ejecuta en los 10 objetivos Linux (de forma nativa o bajo QEMU) y en Windows x86-64 (bajo Wine); macOS y Windows en ARM64 solo se comparan (el descenso de clang) y se enlazan, nunca se ejecutan; las dos diferencias con la convención C que encontró en AArch64 Linux están corregidas en `ryvex-c` (estructuras empaquetadas de 16 bytes como máximo en registros enteros, un agregado homogéneo en la pila con sus propios bytes, 3 o 4 flotantes devueltos en registros) y se ejecutan frente a clang bajo QEMU | ejecutar en máquinas reales macOS y Windows en ARM64; `__int128` y el `long double` de 128 bits |
| RYVEX Differential Testing | **hecho frente a LLVM para Linux, en la integración continua**: `ryvex fuzz --against llvm` genera a partir de una semilla programas C aleatorios, definidos por construcción (ningún desbordamiento con signo; división, desplazamientos y conversiones de flotantes protegidos; nada se lee antes de escribirse), y construye cada uno con clang `-O0` y `-O2` (las referencias) y con RYVEX en `-O0` y `-O2`, mediante `ryvex cc` y mediante el IR LLVM de clang importado por `ryvex-llvm`; los programas se ejecutan de forma nativa en x86-64 y con QEMU para los demás objetivos Linux, y deben imprimir las mismas sumas de control. Lo que imprimen no depende del objetivo, así que clang `-fsanitize=undefined` en x86-64 también es una referencia: cuando las referencias discrepan, se señala al generador o a LLVM, no a RYVEX. Un programa que RYVEX construye mal se reduce, el intérprete de RYVEX dice qué parte falla (front-end o importación, optimizador, backend), y se escriben el archivo C y el módulo reducido. La CI ejecuta las semillas 0..400, luego 150 que cambian en cada ejecución, en x86-64 y AArch64, y sube las reproducciones cuando una difiere. Ejecutado aquí: 600 semillas en x86-64 y AArch64, 160 semillas con QEMU en RISC-V 64, LoongArch64, POWER (los dos órdenes de bytes), MIPS64 (los dos órdenes de bytes) y s390x, y 48 en SPARC64, cada una con `ryvex cc` y la importación en `-O0` y `-O2`; encontró un bug de `ryvex-c`, corregido: un campo de bits `unsigned int` más estrecho que `int` no se promovía a `int` (`-1 < s.f` era falso). En SPARC64 solo clang 18 compila aquí, y su `-O0` divide mal (`1 / -1` da 0 en 32 bits): las referencias lo detectan, en 6 de los 48 programas, y no se culpa a RYVEX | los programas aleatorios del IR escritos como IR LLVM para `llc`, para que el mismo módulo pase por los dos generadores de código; más C (uniones, cadenas, argumentos variables, estructuras pasadas por valor, recursión); los demás objetivos QEMU en la CI; Windows, macOS y WebAssembly |
| RYVEX Hot Reload | **hecho en x86-64 Linux, para el IR de RYVEX, C y el IR de LLVM**: `ryvex ir jit --watch ARCHIVO` ejecuta `@main` en el JIT y vigila ARCHIVO (su fecha y su tamaño, luego sus bytes; `--poll MS`); cuando cambia, las huellas del Build Predictor dicen qué funciones cambiaron y por qué (`@step changed: its own code changed`), solo esas se compilan, en memoria nueva, y se sustituyen mientras el programa se ejecuta. Cada llamada entre las funciones del módulo pasa por una tabla de direcciones (stubs de 8 bytes, `jmp [rip + ...]`; `addr @f` y los datos que apuntan a una función nombran también el stub), cuyas entradas se sustituyen cada una con una escritura atómica: una función cambia en su siguiente llamada, un marco que ya se ejecuta termina en el código en que empezó, y el código antiguo sigue en memoria. Las globales y el montón conservan sus direcciones y sus valores: una global modificable cuyo valor inicial cambió conserva su valor actual; una cuyo tamaño, alineación o modificabilidad cambió se rechaza, o recibe memoria nueva y su nuevo valor inicial con `--reinit`; un dato de solo lectura modificado pasa a memoria nueva con los datos que apuntan a él, y las funciones que lo leen se recompilan. Una función cuya firma cambia recibe una entrada nueva y sus llamadores se recompilan, mientras los marcos de los llamadores antiguos siguen llamando a la versión antigua; se rechaza cuando su dirección está tomada. Cada función se optimiza sola (`-O2` sin inlining), para que un cambio se quede en las funciones donde se hace. Para quien lo integra, `ryvex_jit::HotJit`: cargar un módulo, recargarlo, obtener un informe (o la razón de un rechazo, tras el cual nada cambió). C pasa por `ryvex-c`, y las funciones de la biblioteca C se encuentran con `dlsym`. Ejecutado aquí: los tests de `ryvex-jit` sustituyen `@step` en un bucle que se ejecuta en el JIT, en una iteración dada (desde una llamada de vuelta del bucle), y comprueban su contador en una global y su palabra del montón, los rechazos de una disposición modificada y de una firma nueva cuya dirección está tomada, la entrada nueva de una firma nueva, y un dato de solo lectura desplazado; el test de la CLI modifica un archivo bajo un programa en ejecución; a mano, un programa del IR y un programa C (`printf`, `calloc`), y el IR de LLVM que clang escribe de él, modificados mientras se ejecutan. Medido (build release), del cambio visto a la sustitución: 0,6 ms para una función de un programa del IR de 3 funciones, 10 ms para el programa C (sus cabeceras releídas), 28 a 51 ms para una función entre 1 003 (todo el texto releído, verificado y con sus huellas recalculadas) | releer solo lo que cambió; las demás arquitecturas (el JIT es solo x86-64) y sistemas; los datos de la biblioteca C (`stdout`, `errno`: demasiado lejos para direcciones de 32 bits); vigilar las cabeceras que incluye un archivo C; WebAssembly y Java, leídos igual pero no probados; el desenrollado a través del código del JIT; cambiar un marco en ejecución (sustitución en la pila); los programas de varios hilos, recargados cada uno en un punto seguro |
| RYVEX Universal Toolchain | `ryvex cc`, `ryvex build`, `ryvex ir lsp` | una instalación sencilla y la integración en editores, IDE y sistemas de build |

## El sitio

- **Tres idiomas**: inglés, francés y español (`/en/`, `/fr/`, `/es/`); la raíz envía a
  cada visitante al idioma de su navegador.
- **Mobile first**, sin ningún desplazamiento horizontal desde 320 px.
- **Animaciones 2D** solo en CSS (ligadas al desplazamiento cuando el navegador lo
  permite), y ninguna para quien pide menos movimiento a su sistema.
- **Dos islas interactivas** escritas en Rythme y ejecutadas en el navegador: el
  optimizador, que muestra una función atravesando las pasadas, y el terminal `ryvex`.
- **Una aplicación instalable (PWA)** que funciona sin conexión, en cada idioma.
- **Un pie de página completo**: proyecto, ecosistema, objetivos, familia, recursos,
  legal, idiomas.
- Sin cookies, sin rastreadores, sin publicidad.

## Estructura

```
app.ry            la aplicación: rutas, redirección por idioma, sitemap, PWA
accueil.ry        la página de inicio, sección por sección
mise_en_page.ry   el documento, la cabecera, el menú móvil y el pie de página
pages.ry          aviso legal, privacidad, páginas sin conexión y 404
textes.ry         todos los textos, en inglés, francés y español
icones.ry         los iconos SVG y el logotipo de RYVEX
client/           las islas ejecutadas en el navegador (passes.ry, terminal.ry)
tests/            las pruebas del sitio (facile test)
public/           site.css, logotipo, favicon, imagen Open Graph, iconos de la PWA
app.json          la antigua aplicación de Heroku (buildpack RYFORGE), ya no se despliega
crates/           la cadena de herramientas de RYVEX, en Rust (ver arriba)
bench/            programas para `ryvex ir bench` y `ryvex ir tune`
scripts/pages.sh  la copia estática del sitio para GitHub Pages
.github/workflows/pages.yml   el sitio publicado en GitHub Pages
.github/workflows/ci.yml   comprobación, pruebas, fusión automática en master, limpieza de cachés
```

## Ejecutarlo

```sh
facile dev        # http://localhost:3000, con recarga en vivo
facile check .    # cada ruta, página e isla
facile test .     # las pruebas, en memoria
```

## Publicar

En cada push a `master`, el workflow de Pages instala la última versión de Facile
(verificada con sus `SHA256SUMS`), sirve el sitio, copia cada página y cada archivo con
`scripts/pages.sh` (direcciones bajo `/RYVEX/`) y publica la copia en GitHub Pages.
Después se borran las cachés.

## Integración continua

Cada push se comprueba: el sitio (`facile check`, `facile test`) y la cadena de
herramientas con la última versión estable de Rust (`cargo fmt --check`, `cargo clippy
-D warnings`, `cargo test`), y luego se fusiona automáticamente en `master`. Después se
borran todas las cachés: las cachés de Rust del runner (cargo, rustup, `target`) y las
cachés de GitHub Actions del repositorio.

## Licencia

Propietaria: todos los derechos reservados (ver [LICENSE](LICENSE)). El código fuente
puede leerse aquí, pero usarlo, copiarlo, modificarlo o distribuirlo requiere la
autorización escrita del autor.

---

© Maxime Nathan Lestage — RYVEX forma parte de la familia Rythme, con Facile y RYFORGE.
