#!/bin/sh
# Builds the website into a folder, as GitHub Pages serves it below /Panoptes/: build.sh OUT [DEMO]. It needs web/node_modules.
# DEMO is a demo that has been built already, with the command below. Without it, this builds one.
# To look at it: node tools/website/serve.mjs OUT
set -eu
here=$(cd "$(dirname "$0")" && pwd)
web=$here/../../web
mkdir -p "${1:?where to? build.sh OUT}"
out=$(cd "$1" && pwd)
[ -z "$(ls -A "$out")" ] || [ -f "$out/404.js" ] || { echo "$out has something else in it" >&2; exit 2; }
rm -rf "${out:?}"/*

cp -R "$here/page/." "$out/"
cp "$web/public/icon.svg" "$out/"
mkdir "$out/fonts"
for font in archivo martian-mono; do
	cp "$web/node_modules/@fontsource-variable/$font/files/$font-latin-wdth-normal.woff2" "$out/fonts/"
	cp "$web/node_modules/@fontsource-variable/$font/LICENSE" "$out/fonts/$font-license.txt"
done

# The demo is the real web UI with the sample's devices. It starts signed in, so that a link leads to what it says.
if [ -n "${2:-}" ]; then cp -R "$2" "$out/demo"; else (cd "$web" && VITE_SAMPLE=true VITE_SAMPLE_USER=sam pnpm exec vite build --base /Panoptes/demo/ --outDir "$out/demo" --emptyOutDir --logLevel error); fi

# The pages that index.html links to are files of their own, so that they aren't answered with "404". Any other goes through 404.html.
grep -o 'href="demo/[^"?]*' "$out/index.html" | sed 's/^href="demo\///' | sort -u | while read -r page; do
	[ -n "$page" ] || continue
	mkdir -p "$out/demo/$(dirname "$page")"
	cp "$out/demo/index.html" "$out/demo/$page.html"
done
sed 's#<head>#<head>\n    <script src="/Panoptes/404.js"></script>#' "$out/demo/index.html" > "$out/404.html"
grep -q '404.js' "$out/404.html"
