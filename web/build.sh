#!/usr/bin/env bash
# Builds docs/index.html: compiles the C++ engine to WebAssembly (Emscripten) and inlines it
# into web/template.html, then copies the sample captures next to it for GitHub Pages.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build docs/samples
emcc -O2 -std=c++17 src/wasm_api.cpp src/analyzer.cpp -o build/nta.js \
  -sMODULARIZE=1 -sEXPORT_NAME=createNTA -sSINGLE_FILE=1 -sALLOW_MEMORY_GROWTH=1 \
  -sENVIRONMENT=web,node -sEXPORTED_FUNCTIONS=_nta_alloc,_nta_free,_nta_analyze \
  -sEXPORTED_RUNTIME_METHODS=UTF8ToString,HEAPU8
python3 - <<'PY'
js = open("build/nta.js").read()
assert "</script" not in js.lower()
page = open("web/template.html").read()
assert page.count("/*NTA_WASM*/") == 1
open("docs/index.html", "w").write(page.replace("/*NTA_WASM*/", js))
PY
cp samples/*.pcap docs/samples/
touch docs/.nojekyll
echo "Built docs/index.html ($(du -k docs/index.html | cut -f1) KB)"
