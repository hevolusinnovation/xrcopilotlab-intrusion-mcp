#!/usr/bin/env bash
# Builds the website (GitHub Pages) from README.md and the guides in docs/: one HTML page each, into _site/.
# Run from anywhere: .github/pages/build.sh. Uses pandoc if it is installed, else the pandoc container (Docker), so the
# page built on a laptop is the page built by the workflow.
set -euo pipefail

cd "$(dirname "$0")/../.."
REPO_URL=https://github.com/hevolusinnovation/xrcopilotlab-intrusion-mcp
PANDOC_IMAGE=pandoc/core:3.5
OUT=_site
TEMPLATE=.github/pages/template.html

run_pandoc() {
  if command -v pandoc >/dev/null 2>&1; then pandoc "$@"; else docker run --rm -v "$PWD:/data" -w /data "$PANDOC_IMAGE" "$@"; fi
}

# A link to a file that is not a page of the site (code, examples, the licence) goes to the repository; a link to a
# guide or to the README goes to its page. $1: the Markdown file, $2: where the site's root is from it ("" or "../").
links() {
  sed -E \
    -e "s#\]\((\.\./)?(lab|deploy|src|tests|infra)/#](${REPO_URL}/blob/main/\2/#g" \
    -e "s#\]\((\.\./)?LICENSE\.md#](${REPO_URL}/blob/main/LICENSE.md#g" \
    -e "s#\]\(\.\./README\.md#](../index.html#g" \
    -e "s#\]\(((docs/)?[a-z0-9-]+)\.md#](\1.html#g" \
    "$1"
}

# $1: source, $2: page, $3: the site's root from the page, $4: the page's language, $5: its title in the browser tab.
page() {
  mkdir -p "$(dirname "$OUT/$2")"
  links "$1" > "$OUT/.page.md"
  run_pandoc "$OUT/.page.md" --from gfm --to html5 --standalone --template "$TEMPLATE" \
    --toc --toc-depth=2 --metadata pagetitle="$5" --variable root="$3" --variable lang="$4" \
    --variable repo="$REPO_URL" --output "$OUT/$2"
  rm -f "$OUT/.page.md"
}

rm -rf "$OUT"
mkdir -p "$OUT/docs"
cp -R docs/images "$OUT/docs/images"
touch "$OUT/.nojekyll"

page README.md              index.html               ""    en "XRCopilotLab Intrusion toolkit"
page docs/security-tools.md docs/security-tools.html "../" en "Which security tools to read next"
page docs/guida-vpn.md      docs/guida-vpn.html      "../" it "La VPN dell'azienda"
page docs/vps-aruba.md      docs/vps-aruba.html      "../" it "Un VPS Aruba per casa e ufficio"

echo "Built $OUT/: $(find "$OUT" -name '*.html' | wc -l | tr -d ' ') pages"
