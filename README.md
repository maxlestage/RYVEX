<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Native Rust Compiler Infrastructure</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center">English · <a href="README.fr.md">Français</a> · <a href="README.es.md">Español</a></p>

---

This repository holds **the presentation website of RYVEX**, a compilation
infrastructure written entirely in Rust, designed to become a serious alternative to
LLVM. The site is written in **[Rythme](https://github.com/maxlestage/Rythme)** only,
served by **[Facile](https://github.com/maxlestage/Facile)** and deployed on Heroku by
**[RYFORGE](https://github.com/maxlestage/RYFORGE)**.

## The site

- **Three languages**: English, French and Spanish (`/en/`, `/fr/`, `/es/`); the root
  sends each visitor to the language of their browser.
- **Mobile first**, without any horizontal scroll from 320 px up.
- **2D animations** in CSS only (scroll-driven where the browser allows it), and none
  for those who ask their system for less motion.
- **Two interactive islands** written in Rythme and run in the browser: the optimizer
  that shows a function going through the passes, and the `ryvex` terminal.
- **An installable app (PWA)** that works offline, in each language.
- **A complete footer**: project, ecosystem, targets, family, resources, legal,
  languages.
- No cookie, no tracker, no advertising.

## Layout

```
app.ry            the application: routes, redirection by language, sitemap, PWA
accueil.ry        the home page, section by section
mise_en_page.ry   the document, header, mobile menu and footer
pages.ry          legal notice, privacy, offline and 404 pages
textes.ry         every text, in English, French and Spanish
icones.ry         the inline SVG icons and the RYVEX wordmark
client/           the islands run in the browser (passes.ry, terminal.ry)
tests/            the tests of the site (facile test)
public/           site.css, logo, favicon, Open Graph image, PWA icons
app.json          the Heroku app: heroku-26 stack, RYFORGE buildpack
.github/workflows/ci.yml   check, tests, auto-merge into master, cache cleanup
```

## Run it

```sh
facile dev        # http://localhost:3000, with live reload
facile check .    # every route, page and island
facile test .     # the tests, in memory
```

## Deploy

Heroku builds the site with RYFORGE, which installs the latest Facile (verified against
its `SHA256SUMS`), runs `facile check`, and starts `web: facile serve`. The optional
`SITE_URL` config var sets the public address used by links and the sitemap.

## Continuous integration

Every push is checked (`facile check`, `facile test`), then merged into `master`
automatically. Afterwards, every cache is cleared: the Rust caches of the runner
(cargo, rustup, `target`) and the GitHub Actions caches of the repository.

## Still to be decided

- The license of RYVEX.

---

© Maxime Nathan Lestage — RYVEX is part of the Rythme family, with Facile and RYFORGE.
