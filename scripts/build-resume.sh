#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INPUT="${1:-$ROOT_DIR/content/resume.md}"
OUTPUT="${2:-$ROOT_DIR/static/resume.pdf}"
CSS_FILE="$ROOT_DIR/scripts/resume.css"

if ! command -v pandoc >/dev/null 2>&1; then
  echo "error: pandoc is required (install via 'sudo apt install pandoc')" >&2
  exit 1
fi

CHROME="${CHROME:-}"
if [ -z "$CHROME" ]; then
  for candidate in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$candidate" >/dev/null 2>&1; then
      CHROME="$candidate"
      break
    fi
  done
fi

if [ -z "$CHROME" ]; then
  echo "error: google-chrome or chromium is required" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
tmp_html="$tmp_dir/resume.html"

{
  cat <<'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Mazdak Nasab - Resume</title>
  <style>
EOF
  cat "$CSS_FILE"
  cat <<'EOF'
  </style>
</head>
<body>
EOF
  pandoc -f commonmark+yaml_metadata_block -t html5 "$INPUT"
  cat <<'EOF'
</body>
</html>
EOF
} > "$tmp_html"

mkdir -p "$(dirname "$OUTPUT")"

CHROME_ARGS=(
  --headless
  --disable-gpu
  --no-pdf-header-footer
  --print-to-pdf="$OUTPUT"
)

if [ -n "${CI:-}" ] || [ "$(id -u)" -eq 0 ]; then
  CHROME_ARGS+=(--no-sandbox)
fi

"$CHROME" "${CHROME_ARGS[@]}" "file://$tmp_html"
if [ ! -s "$OUTPUT" ]; then
  echo "error: failed to generate $OUTPUT" >&2
  exit 1
fi
echo "Generated $OUTPUT"
