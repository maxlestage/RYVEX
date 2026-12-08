<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Infraestructura de compilación nativa en Rust</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center"><a href="README.md">English</a> · <a href="README.fr.md">Français</a> · Español</p>

---

Este repositorio contiene **el sitio de presentación de RYVEX**, una infraestructura de
compilación escrita íntegramente en Rust, diseñada para convertirse en una alternativa
seria a LLVM. El sitio está escrito solo en **[Rythme](https://github.com/maxlestage/Rythme)**,
servido por **[Facile](https://github.com/maxlestage/Facile)** y desplegado en Heroku por
**[RYFORGE](https://github.com/maxlestage/RYFORGE)**.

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
app.json          la aplicación de Heroku: pila heroku-26, buildpack RYFORGE
.github/workflows/ci.yml   comprobación, pruebas, fusión automática en master, limpieza de cachés
```

## Ejecutarlo

```sh
facile dev        # http://localhost:3000, con recarga en vivo
facile check .    # cada ruta, página e isla
facile test .     # las pruebas, en memoria
```

## Desplegar

Heroku construye el sitio con RYFORGE, que instala la última versión de Facile
(verificada con sus `SHA256SUMS`), ejecuta `facile check` y arranca `web: facile serve`.
La config var opcional `SITE_URL` indica la dirección pública usada por los enlaces y
el sitemap.

## Integración continua

Cada push se comprueba (`facile check`, `facile test`) y luego se fusiona
automáticamente en `master`. Después se borran todas las cachés: las cachés de Rust del
runner (cargo, rustup, `target`) y las cachés de GitHub Actions del repositorio.

## Aún por decidir

- La licencia de RYVEX.

---

© Maxime Nathan Lestage — RYVEX forma parte de la familia Rythme, con Facile y RYFORGE.
