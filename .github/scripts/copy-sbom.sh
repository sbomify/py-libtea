#!/usr/bin/env bash
# Usage: copy-sbom.sh FOLDER
# Copies libtea.cdx.json from the unpacked artifact in FOLDER into the current folder, over the committed placeholder.
# The job that makes the artifact runs a container image by tag, so it is refused unless it is that one JSON file.
set -euo pipefail

sbom="$1/libtea.cdx.json"
if [ "$(ls -A "$1")" != libtea.cdx.json ] || [ -L "$sbom" ] || [ ! -f "$sbom" ]; then
  echo "::error::The SBOM artifact must hold one regular file, libtea.cdx.json, and nothing else"
  exit 1
fi
if ! python3 -I -m json.tool "$sbom" > /dev/null; then
  echo "::error::The SBOM is not valid JSON"
  exit 1
fi
cp "$sbom" libtea.cdx.json
