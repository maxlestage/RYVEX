<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Infrastructure de compilation native en Rust</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center"><a href="README.md">English</a> · Français · <a href="README.es.md">Español</a></p>

---

Ce dépôt contient **le site de présentation de RYVEX**, une infrastructure de
compilation écrite entièrement en Rust, conçue pour devenir une alternative sérieuse à
LLVM. Le site est écrit uniquement en **[Rythme](https://github.com/maxlestage/Rythme)**,
servi par **[Facile](https://github.com/maxlestage/Facile)** et déployé sur Heroku par
**[RYFORGE](https://github.com/maxlestage/RYFORGE)**.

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
app.json          l'application Heroku : pile heroku-26, buildpack RYFORGE
.github/workflows/ci.yml   vérification, tests, fusion automatique dans master, nettoyage des caches
```

## Le lancer

```sh
facile dev        # http://localhost:3000, avec rechargement à chaud
facile check .    # chaque route, page et îlot
facile test .     # les tests, en mémoire
```

## Déployer

Heroku construit le site avec RYFORGE, qui installe la dernière version de Facile
(vérifiée avec ses `SHA256SUMS`), lance `facile check` et démarre `web: facile serve`.
La config var facultative `SITE_URL` donne l'adresse publique utilisée par les liens et
le sitemap.

## Intégration continue

Chaque push est vérifié (`facile check`, `facile test`), puis fusionné automatiquement
dans `master`. Ensuite, tous les caches sont effacés : les caches Rust du runner (cargo,
rustup, `target`) et les caches GitHub Actions du dépôt.

## Encore à décider

- La licence de RYVEX.

---

© Maxime Nathan Lestage — RYVEX fait partie de la famille Rythme, avec Facile et RYFORGE.
