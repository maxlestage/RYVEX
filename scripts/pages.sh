#!/bin/sh
# Builds the static copy of the site for GitHub Pages.
#
# Facile serves the site; every page and file is fetched from it, then the
# addresses are moved under the path of the Pages site (/RYVEX/ by default).
#
#   scripts/pages.sh OUT_DIR [BASE_PATH]
#
# Needs `facile` and `curl` on the PATH. SITE_URL gives the public address
# (canonical links, sitemap), e.g. https://maxlestage.github.io/RYVEX
set -eu

out=${1:?usage: scripts/pages.sh OUT_DIR [BASE_PATH]}
base=${2:-/RYVEX}
port=${PAGES_PORT:-8137}
app=$(cd "$(dirname "$0")/.." && pwd)

rm -rf "$out"
mkdir -p "$out"
log=$(mktemp)
PORT=$port facile serve "$app" >"$log" 2>&1 &
server=$!
trap 'kill $server 2>/dev/null || true; rm -f "$log"' EXIT INT TERM

i=0
until curl -fs "http://127.0.0.1:$port/health" >/dev/null; do
  i=$((i + 1))
  if [ $i -gt 100 ]; then
    cat "$log"
    echo "pages: the server did not start" >&2
    exit 1
  fi
  sleep 0.2
done

# fetch URL_PATH FILE
fetch() {
  mkdir -p "$(dirname "$out/$2")"
  curl -fsS "http://127.0.0.1:$port$1" -o "$out/$2"
}

for lang in en fr es; do
  fetch "/$lang/" "$lang/index.html"
  fetch "/$lang/roadmap" "$lang/roadmap.html"
  fetch "/$lang/legal" "$lang/legal.html"
  fetch "/$lang/privacy" "$lang/privacy.html"
  fetch "/$lang/offline" "$lang/offline.html"
  fetch "/$lang/manifest.webmanifest" "$lang/manifest.webmanifest"
done
# The page of an unknown address, in each language. GitHub Pages shows one only,
# 404.html, whatever the address: the English one, which sends the visitors of
# /fr/ and /es/ to theirs.
for lang in en fr es; do
  status=$(curl -sS "http://127.0.0.1:$port/$lang/__unknown__" -o "$out/$lang/404.html" -w '%{http_code}')
  [ "$status" = 404 ] || { echo "pages: an unknown address answers $status, not 404" >&2; exit 1; }
done
fetch /manifest.webmanifest manifest.webmanifest
fetch /sw.js sw.js
fetch /robots.txt robots.txt
fetch /sitemap.xml sitemap.xml

# Every file the pages and the service worker name.
files=$(cat "$out"/*/*.html "$out/sw.js" "$out"/*.webmanifest "$out"/*/*.webmanifest |
  grep -oE '/(_facile|static)/[A-Za-z0-9._/-]+' | sort -u)
for f in $files; do
  fetch "$f" "${f#/}"
done
# Files the Facile runtime loads itself.
for f in $(grep -ohE '/_facile/[A-Za-z0-9._/-]+' "$out"/_facile/*.js | sort -u); do
  [ -f "$out/${f#/}" ] || fetch "$f" "${f#/}" || true
done

# Addresses from the root of the site move under the base path.
find "$out" -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' -o -name '*.webmanifest' -o -name '*.ry' \) |
  while read -r file; do
    sed -i \
      -e "s#\([\"'\`(]\)/\(_facile/\|static/\|en/\|fr/\|es/\|:lang/\|sw\.js\|sitemap\.xml\|robots\.txt\|manifest\.webmanifest\)#\1$base/\2#g" \
      "$file"
  done

# Facile's service worker names the offline page with its route pattern.
sed -i "s#$base/:lang/#$base/en/#g" "$out/sw.js"

# The root of the site, below, is not a page of the server: the service worker
# keeps it too, so that the short address opens without network.
sed -i "s#^const PRECACHE = \[#&\"$base/\",#" "$out/sw.js"

{
  sed '/<head>/q' "$out/en/404.html"
  cat <<EOF
<script>
  ["fr", "es"].forEach(function (lang) {
    if (location.pathname.indexOf("$base/" + lang + "/") === 0) location.replace("$base/" + lang + "/404.html");
  });
</script>
EOF
  sed '1,/<head>/d' "$out/en/404.html"
} >"$out/404.html"

# The root chooses a language, as the server does.
cat >"$out/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RYVEX</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="canonical" href="$base/en/">
<script>
  var langs = (navigator.languages || [navigator.language || "en"]).map(function (l) { return l.slice(0, 2); });
  var lang = langs.filter(function (l) { return l === "fr" || l === "es" || l === "en"; })[0] || "en";
  location.replace("$base/" + lang + "/" + location.hash);
</script>
<meta http-equiv="refresh" content="1; url=$base/en/">
</head>
<body><a href="$base/en/">RYVEX</a></body>
</html>
EOF
touch "$out/.nojekyll"
echo "pages: $(find "$out" -type f | wc -l) files in $out"
