# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS hex logo" />

<div align="center">

[![Website](https://img.shields.io/badge/website-noqtis.dev-12706b)](https://noqtis.dev/)
[![ci](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml)
[![coverage](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml)
[![R-CMD-check](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml)
[![fuzz](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml)
[![docs](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16049/badge)](https://www.bestpractices.dev/projects/16049)
[![Release](https://img.shields.io/github/v/release/rootcoder007/noqtis?label=release&color=2ea44f)](https://github.com/rootcoder007/noqtis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/noqtis?label=PyPI&color=3775a9)](https://pypi.org/project/noqtis/)
[![npm](https://img.shields.io/npm/v/noqtis?label=npm&color=cb3837)](https://www.npmjs.com/package/noqtis)
[![crates.io](https://img.shields.io/crates/v/noqtis?label=crates.io&color=f0b400)](https://crates.io/crates/noqtis)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.rootcoder007/noqtis?label=Maven%20Central&color=6f42c1)](https://central.sonatype.com/artifact/io.github.rootcoder007/noqtis)
[![Go Reference](https://pkg.go.dev/badge/github.com/rootcoder007/noqtis/bindings/go.svg)](https://pkg.go.dev/github.com/rootcoder007/noqtis/bindings/go)
[![r-universe](https://rootcoder007.r-universe.dev/badges/noqtis)](https://rootcoder007.r-universe.dev/noqtis)
[![COPR](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%2F%3Fownername%3Drootcoder007%26projectname%3Dnoqtis%26packagename%3Dnoqtis%26with_latest_build%3Dtrue&query=%24.builds.latest.state&label=COPR%20build&color=2ea44f)](https://copr.fedorainfracloud.org/coprs/rootcoder007/noqtis/)
[![OBS](https://build.opensuse.org/projects/home:rootcoder007/packages/noqtis/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rootcoder007/noqtis)

<div align="center">

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · **Español** · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Esta traducción puede ir por detrás del README en inglés; la versión en inglés es la que prevalece.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) sella los archivos exactos que hay detrás de un resultado con una firma poscuántica, para que cualquiera pueda comprobar más tarde, sin conexión, que nada ha cambiado, o ver exactamente qué cambió.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS en un minuto y medio: crear una clave, fijar el esquema de una tabla, sellar una carpeta, comprobarla, cambiar un archivo, la comprobación falla, luego una tabla que ya no se ajusta a su esquema; después el informe sellado para dos personas y firmado, una clave guardada en el almacén de claves, correo firmado y una firma OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Una carpeta sellada (una cápsula, «capsule») lleva un manifiesto de todos los archivos y una firma sobre él, de modo que una comprobación detecta cualquier archivo que haya cambiado, se haya añadido o se haya eliminado, y muestra qué clave la selló. NOQTIS es una biblioteca en C11 sin dependencias y una herramienta de línea de órdenes. Implementa ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 y SHA-3, idénticos byte a byte a los vectores de prueba del NIST, y HQC (experimental, coincidente con sus archivos de respuestas conocidas de referencia). Para el encapsulamiento de claves sobre retículos simples y no estructurados incluye FrodoKEM (ISO/IEC 18033-2 Amd 2, los doce conjuntos de parámetros, todas las respuestas conocidas de referencia) y los híbridos X-Wing (X25519 con ML-KEM-768) y X25519 o X448 con FrodoKEM. La [guía de KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) explica cuál elegir. Tiene bindings para Python, JavaScript, R, Rust, Go y Java.

## Qué se afirma, qué se prueba y qué se audita

La criptografía de NOQTIS es código C propio, escrito para este proyecto. No delega el trabajo en OpenSSL, liboqs ni ninguna otra biblioteca.

Cada push ejecuta los vectores ACVP del NIST y los de Project Wycheproof contra cada algoritmo; las cifras están en la [página de seguridad](https://noqtis.dev/security/#test-vectors), y `ctest --test-dir build` ejecuta las mismas pruebas en su máquina (véase [Compilación](#build)). Coincidir con los vectores no es una validación FIPS: NOQTIS no tiene certificado CAVP ni CMVP. La misma CI compara NOQTIS con OpenSSL 3.5 sobre las mismas entradas, ejecuta los propios apt y dnf contra repositorios firmados por NOQTIS (Ubuntu 24.04, Debian 12, 13 y sid, y el rpm de Fedora sobre rpm-sequoia; los resultados están en [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), firma y verifica commits y etiquetas de git mediante `noqtis gpg`, y compila los archivos de publicación para Linux una segunda vez en un runner limpio, y falla si las dos compilaciones difieren en un solo byte.

Dos tipos de prueba formal cubren partes del código. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) demuestra que los analizadores de bytes no fiables (DER, base64, JSON) se mantienen dentro de sus límites y nunca desbordan, para toda entrada de hasta un tamaño indicado. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) demuestra la aritmética en la que se apoya el C: las reducciones, los redondeos, la NTT y las codificaciones. Ninguna de las dos es una demostración del programa C completo, y cada README indica dónde terminan sus demostraciones.

Nadie ajeno al proyecto ha auditado todavía el código. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) fija un primer alcance, acotado, para una auditoría independiente: el análisis de archivos de claves y de registros sellados, la identidad de los algoritmos y las entradas malformadas, con un método publicado y un caso reproducible para cada hallazgo.

Para informar de una vulnerabilidad de forma privada, consulte [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Protecciones

Lo que NOQTIS hace por defecto y OpenSSL 4.1.1, wolfSSL 5.9.4 y liboqs 0.16.0 no, comprobado en cada caso contra su código fuente ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) contiene la tabla completa y de dónde sale cada celda; nadie ajeno al proyecto la ha revisado):

| Por defecto | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Desencapsulado ML-KEM y firma ML-DSA enmascarados (de primer orden) | sí | no | no | no |
| Cada firma verificada antes de devolverla (comprobación de fallos) | sí | no | opcional, parcial | no |
| Comprobación de tiempo constante (valgrind) y dudect en la CI | en cada push | valgrind a diario | no encontrado | valgrind semanal |
| KEM y firmas híbridos y de perfil en tres partes | sí | KEM híbridos para TLS | KEM híbridos para TLS | no |

Las protecciones cuestan tiempo: en una máquina x86-64, antes del enmascaramiento más rápido y del código vectorial de 0.3.0, el desencapsulado ML-KEM-768 enmascarado era unas 18 veces más lento que sin enmascarar, y la firma ML-DSA-44 enmascarada y comprobada, unas 10 veces más lenta que sin ninguna de las dos. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) explica por qué, qué ha cambiado desde entonces y cómo obtener la tabla junto a otras bibliotecas, y `noqtis speed` mide noqtis en su máquina. El código ML-KEM y ML-DSA que distribuye liboqs tiene demostraciones verificadas por máquina (CBMC sobre todo su C, HOL Light para su ensamblador) que NOQTIS no tiene.

## Estabilidad de la API y la ABI

0.3.0 es la primera versión cuya interfaz C está pensada para perdurar. A partir de ella, las funciones, tipos y constantes de `include/noqtis.h` e `include/nqd.h` conservan su significado, y la biblioteca compartida conserva el soname `libnoqtis.so.0` y la versión de símbolos `NOQTIS_0`. Un programa compilado contra 0.3.0 funciona con todas las versiones 0.x posteriores: las versiones posteriores amplían la interfaz y no eliminan ni cambian lo que ya existe. La CI compara la ABI de cada compilación con la última versión (abidiff de libabigail, `packaging/abi.sh`) y falla ante un cambio incompatible. Los archivos que escribe 0.3.0 (cápsulas, archivos de claves, firmas) siguen siendo legibles por versiones posteriores.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Garantías de seguridad

- Todo archivo que enumera el sello está en la carpeta, byte a byte: mismo tamaño, mismo SHA-256 y mismo SHA3-256 (cambiar un archivo sin cambiar ambos resúmenes requeriría una colisión en SHA-256 y en SHA3-256).
- No se ha añadido, eliminado ni renombrado ningún archivo, y no se ha colado ningún enlace ni archivo especial.
- La propia lista es exactamente lo que firmó el titular de la clave secreta, con una firma (ML-DSA o SLH-DSA) diseñada para resistir ataques de ordenadores cuánticos, que romperían las firmas RSA y de curvas elípticas.
- Con `-p key.pub`, fue esa clave la que la selló; sin `-p`, solo que *alguien* lo hizo (cualquiera puede crear una cápsula que pase la comprobación sin `-p`), y el informe lo dice.
- Todo lo que NOQTIS no puede comprobar es una comprobación fallida, nunca un aprobado silencioso.

**No** demuestra que un resultado sea correcto, cuándo se selló (salvo que lleve una marca de tiempo) ni quién es el dueño de una clave: véase [qué demuestra una comprobación](https://noqtis.dev/guides/others/) y el [modelo de amenazas](https://noqtis.dev/security/).

## Principios de diseño

- **Pruebas que sobreviven a sus certificados**: `noqtis ers` guarda junto al sello un registro de evidencias según RFC 4998, renovado antes de que caduque el certificado de una autoridad de sellado de tiempo o se debilite un hash, para que el momento en que se selló una carpeta siga siendo demostrable durante décadas.
- **Enmascaramiento de primer orden**: la firma ML-DSA, el desencapsulado ML-KEM y HQC (el de FrodoKEM es de tiempo constante, no enmascarado), el hash con clave secreta de SLH-DSA y la firma Ed25519 trabajan sobre dos partes aleatorias de la clave, comprobados mediante un análisis de potencia simulado de primer orden (TVLA) en la CI; no se ha hecho ninguna medición en hardware.
- **Firmas comprobadas antes de entregarlas**: con un archivo de clave de versión 2 (`noqtis keygen` y `noqtis passwd` lo escriben desde 0.3.0), un único fallo en cualquier byte almacenado de una clave de firma, o una única comprobación omitida mientras firma, termina en NQEFLT y no se entrega ninguna firma. Quedan fuera de esta comprobación dos fallos coordinados, las claves en un token, las claves KEM y las claves de versión 1, cuyos campos formados solo por aleatoriedad aún pueden dar una firma válida.
- **Una autoprueba**: `noqtis selftest` (y `nqselftest()` en cada binding) ejecuta respuestas conocidas para cada familia de algoritmos (SLH-DSA solo mediante su generación de claves; `nqselftest(3)` enumera las pruebas) en aproximadamente una décima de segundo.
- **HTTPS sin nada más**: `noqtis get` y `nqhreq` (en todos los bindings salvo JavaScript) descargan por TLS 1.3, o TLS 1.2 con un servidor que no lo tenga, con el cliente TLS propio de la biblioteca y los anclajes de confianza del sistema (en macOS, la configuración de confianza del Llavero): sin OpenSSL, sin libcurl, un único plazo para toda la petición y un proxy http:// cuando se pide ([qué comprueba](https://noqtis.dev/security/)).
- **Cifrados y hashes para otros protocolos**: AES-SIV (RFC 5297) y AES-GCM-SIV (RFC 8452), que siguen siendo seguros cuando se repite un nonce, el cifrado en flujo ChaCha20 (RFC 8439, sin autenticación) y KangarooTwelve (RFC 9861), todos en cada binding y comprobados contra su RFC.
- **Código vectorial elegido en tiempo de ejecución**: en x86-64, las rutas AVX2 (transformadas de ML-KEM y ML-DSA, Keccak, SHA-256, FrodoKEM, el enmascaramiento) y las extensiones SHA están en todas las compilaciones y se usan cuando el procesador las tiene; en arm64, las instrucciones SHA-256. Producen los mismos bytes que el C portable, lo que las pruebas comprueban en ambos sentidos; `NOQTIS_NOSIMD=1` las desactiva.
- **Embebido**: `-DNQFREE=ON` compila solo los algoritmos, para firmware y núcleos: sin sistema operativo, con la aleatoriedad aportada por quien llama y sin asignador de memoria salvo para Argon2id, que toma uno de quien llama (`nqsetal`).

## Correo, gestión de claves y tokens de hardware

Las mismas claves también firman y cifran para personas, en los formatos que ya leen las herramientas de correo y de claves:

- **Varios destinatarios, y firmado**: `noqtis box -p ann.pub -p bob.pub -s me` sella un archivo para varias personas a la vez, firmado por su remitente; cualquiera de ellas puede abrirlo.
- **Un almacén de claves**: `noqtis keys` guarda las claves públicas de otras personas bajo sus nombres, las certifica y encuentra una clave por su dirección de correo.
- **S/MIME y CMS**: `noqtis cert` escribe certificados X.509 para claves de noqtis, y `noqtis smime` firma y cifra correo con ML-DSA, SLH-DSA y ML-KEM.
- **OpenPGP**: `noqtis pgp` crea claves de versión 6 (RFC 9580) con los algoritmos poscuánticos de RFC 9980, y firma, verifica, cifra y descifra con ellas.
- **Repositorios, commits y versiones firmados**: `noqtis gpg` y `noqtis gpgv` aceptan las líneas de órdenes que git, apt y rpm pasan a gpg, con esas claves; `noqtis apt sign` y `noqtis rpm sign` firman un repositorio con dos claves de familias distintas (ML-DSA-87+Ed448 y SLH-DSA), y `noqtis apt hook install` hace que apt las compruebe ([guía](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Claves en un token**: `noqtis token` firma y desencapsula con claves que permanecen en un token PKCS #11 (una tarjeta inteligente o un módulo de seguridad hardware), y `noqtis seal --token` sella una carpeta con una de ellas.
- **Discos y bóvedas sin contador de hardware que restablecer**: `noqtis vault` guarda carpetas en un único archivo cifrado que cualquier sistema abre sin controlador, y `noqtis luks` desbloquea volúmenes LUKS2 mediante un plugin de token de cryptsetup. Ambos se abren con una frase de contraseña a través de Argon2id con 1 GiB y con cada factor registrado (FIDO2 hmac-secret, una clave PKCS #11, un archivo de clave), nunca solo mediante un contador de bloqueo, con una clave de recuperación poscuántica (`noqtis recovery`); las frases de contraseña nuevas se evalúan y las débiles se rechazan ([guía](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Claves protegidas por frase de contraseña**: Argon2id por defecto, o PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) donde las normas lo exijan; `noqtis passwd` cambia la frase de contraseña.
- **Armadura de texto**: `sign -a` y `box -a` escriben una firma o un archivo sellado como texto (RFC 7468), para pegarlo en un mensaje.

## Procedencia de los datos

Una cápsula también puede indicar de dónde vienen sus datos y qué forma tienen, en un registro de datos (`noqtis.data.json`) que el sello cubre como cualquier otro archivo:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

La capa de datos (`nqd.h`, `-lnqd`) es una biblioteca aparte sobre la API pública, fuera del núcleo; véase `noqtis-data(1)` y `noqtis-data(5)`.

`noqtis seal --env` también registra la máquina en la que se obtuvieron los resultados (versión del sistema operativo, paquetes, ajustes del kernel, hashes de archivos elegidos) como `noqtis.env.json`, y `noqtis check --env-diff` enumera en qué difiere la máquina que comprueba; véase `noqtis-env(1)` y [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

El repositorio también es una GitHub Action (`action.yml`): compila `noqtis` desde su propio código fuente (con caché), lo pone en el `PATH` y sella, comprueba o informa sobre una carpeta de cápsula, o comprueba la deriva de sus datos y los cambios en sus fuentes, en runners de Linux, macOS y Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Todas las entradas y salidas (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) están en la [guía de CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Instalación

Desde un paquete:

```sh
brew install rootcoder007/noqtis/noqtis          # macOS and Linux
scoop bucket add noqtis https://github.com/rootcoder007/scoop-noqtis
scoop install noqtis/noqtis                      # Windows
docker pull ghcr.io/rootcoder007/noqtis          # container
pip install noqtis                               # Python
npm install noqtis                               # Node, Deno, Bun, browsers
cargo add noqtis                                 # Rust
go get github.com/rootcoder007/noqtis/bindings/go@latest   # Go (cgo)
```

```r
install.packages("noqtis", repos = c("https://rootcoder007.r-universe.dev",
                                     "https://cloud.r-project.org"))
```

Java (JDK 22 o posterior) obtiene `io.github.rootcoder007:noqtis` de Maven Central; la biblioteca va dentro del jar. Cada versión tiene además archivos para Linux, macOS y Windows, con `install.sh` e `install.ps1` como archivos separados a su lado: los scripts descargan el archivo adecuado, lo comprueban y lo instalan. Para instalar desde un archivo que ya tenga, copie sus `bin/`, `include/`, `lib/` y `share/` en un prefijo como `/usr/local`. Hay RPM y deb en Fedora COPR y en el openSUSE Build Service.

Para actualizar la orden más adelante, ejecute `noqtis update`: actualiza una copia de Homebrew con brew, nombra el gestor de paquetes al que pertenece cualquier otra copia empaquetada y sustituye una copia instalada por los scripts de instalación por la versión más reciente, comprobada contra sus `SHA256SUMS` firmados. Cuando no se puede acceder a GitHub, los archivos de la versión también se sirven en `https://noqtis.dev/rel` (una copia diaria de la última versión); `NOQTIS_BASE=https://noqtis.dev/rel` dirige allí los scripts de instalación.

Desde este repositorio:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Las recetas para Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void y Wolfi están en `packaging/`, y las de otras colecciones (Nixpkgs, conda-forge, Conan, vcpkg, winget y más) en `packaging/community/`. El AUR tiene el paquete. La [página de instalación](https://noqtis.dev/start/install/) enumera cada canal con su estado.

<a id="build"></a>
## Compilación

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` omite las pruebas; `-DNQFREE=ON` compila la biblioteca autónoma (freestanding), solo con los algoritmos (necesita como mucho `memcpy`, `memmove`, `memset` y `strcmp`, en cualquier nivel de optimización, lo que la CI comprueba con GCC y clang en x86-64 y arm64; el clang de Apple añade `bzero` para una kext de macOS; proporciónele una fuente aleatoria con `nqsetrng` y, para Argon2id, un asignador con `nqsetal`). La instalación proporciona la herramienta `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, un paquete de CMake y las páginas de manual (`-DNQMAN=OFF` las omite), y la capa de datos `libnqd` y `nqd.h` (`-DNQDATA=OFF` las omite). Otros proyectos compilan contra ella con `pkg-config --cflags --libs noqtis` o `find_package(noqtis CONFIG)` y `target_link_libraries(... noqtis::noqtis)`.

El mismo sellado y la misma comprobación desde C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

```c
#include <noqtis.h>
static uint8_t pk[1952], sk[4032];   /* ML-DSA-65 key sizes, see nqssize() */
nqrep *rep = NULL;
int rc = nqskg(NQMLDSA65, pk, sizeof pk, sk, sizeof sk);
if (rc == NQOK)
  rc = nqseal3("results", NQMLDSA65, sk, sizeof sk, pk, sizeof pk, NULL,
               NULL, 0, NULL, 0);   /* format 3, as noqtis seal writes */
nqwipe(sk, sizeof sk);
if (rc == NQOK)
  rc = nqchk("results", pk, sizeof pk, &rep);   /* NQOK, or NQEVRFY + report */
nqrepfree(rep);
```

## Documentación

- El sitio: <https://noqtis.dev/>: primeros pasos, guías, un tutorial para [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) y [Java](https://noqtis.dev/guides/java/), el formato de cápsula, las referencias de la API de C, Python, JavaScript, R, Rust, Go y Java, la línea de órdenes y [por qué la procedencia poscuántica ahora](https://noqtis.dev/explain/why/).
- Páginas de manual, instaladas con la biblioteca: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (fuentes en [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- La especificación del formato de cápsula: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); el formato del registro de datos: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Qué encapsulamiento de claves elegir (retículos estructurados o no estructurados, códigos, híbridos) y cómo cambiarlo más adelante: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Repositorios apt y rpm con firma poscuántica, para mantenedores y usuarios, con lo que hace con ellos cada versión de apt, rpm y dnf: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Cifrado de discos y bóvedas, el modelo de amenazas (evil maid, bootkits, reversión) y en qué se diferencia de un BitLocker solo con TPM: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Ejemplos ejecutables: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compilados y ejecutados en la CI.

## Contribuir, seguridad, citar

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): compilación, pruebas, estilo de los commits y las reglas para el código. Todo el mundo sigue el [Código de conducta](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): informar de una vulnerabilidad de forma privada.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): cómo citar NOQTIS.

## Agradecimientos

NOQTIS implementa estándares publicados y se comprueba contra el trabajo de otras personas.

- Los algoritmos son los de FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA) del NIST, que estandarizan los diseños de los equipos de CRYSTALS-Kyber, CRYSTALS-Dilithium y SPHINCS+; HQC, de sus proponentes en el proceso del NIST; FrodoKEM, del equipo de FrodoKEM, con cuyas respuestas conocidas de la implementación de referencia coincide noqtis; X-Wing, de Connolly, Schwabe y Westerbaan; SHA-2 y SHA-3 (FIPS 180-4, FIPS 202); y Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe y Yang).
- Los vectores de prueba son los del NIST, del Automated Cryptographic Validation Protocol, y los de Project Wycheproof.
- Las comprobaciones se ejecutan con CBMC (demostraciones acotadas), Lean 4 y Mathlib (demostraciones de la aritmética), dudect y Valgrind (tiempos), libFuzzer y ClusterFuzzLite (fuzzing) y OpenSSL 3.5 (coincidencia sobre las mismas entradas).
- Las marcas de tiempo y los registros de evidencias siguen RFC 3161 y RFC 4998.

Gracias también a las personas que dedicaron su tiempo: a Uwe Ligges y sus colegas de CRAN; a Jeroen Ooms, por R-universe; a Mark Padgham y Mauro Lepore, en la revisión de rOpenSci, cuyas revisiones y herramientas dieron forma a las comprobaciones de aquí; a la comunidad de Fedora, y en especial a sus administradores de sistemas, por su ayuda con COPR; a los mantenedores de las CRAN Task Views y de las colecciones de paquetes de las distribuciones que respondieron y revisaron las solicitudes; y a todas las personas que revisaron este trabajo.

<a id="licence"></a>
## Licencia

Con licencia bajo cualquiera de estas:

- la Apache License, Version 2.0, con la LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), o
- la MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) o <https://opensource.org/licenses/MIT>),

a su elección (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

La opción MIT hace que noqtis se pueda usar donde la Apache License sola no lo permite: el kernel de Linux acepta código bajo licencias compatibles con la GPL versión 2, entre ellas MIT, y no bajo Apache-2.0 sola. Los productos cerrados, otros núcleos y los controladores pueden usar cualquiera de las dos licencias. La compilación para kernel (`-DNQKERN=ON`) mantiene cada marco de pila dentro de 1 KiB y toma su memoria de trabajo del asignador de quien llama; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) contiene un módulo de Linux, una biblioteca para controladores de Windows y una kext de macOS construida sobre ella. El módulo de Linux registra sus firmas (ML-DSA, SLH-DSA, Ed25519) y X25519/X448 en la API criptográfica del kernel.

Salvo que usted indique expresamente lo contrario, cualquier contribución que envíe intencionadamente para su inclusión en la obra, tal como se define en la licencia Apache-2.0, tendrá doble licencia como se indica arriba, sin términos ni condiciones adicionales.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
