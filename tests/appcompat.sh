#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p worker
work=$(mktemp -d "$PWD/worker/appcompat-test.XXXXXXXX")
trap 'rm -f "$work/runtime" "$work/early" "$work/reexport" "$work/test.plist"; rmdir "$work"' EXIT
xcrun clang -Wall -Wextra -Werror -std=c11 tests/appcompat-early.c -o "$work/early"
"$work/early"
xcrun clang -Wall -Wextra -Werror -std=c11 -pthread tests/appcompat-reexport.c -o "$work/reexport"
"$work/reexport"
xcrun clang -Wall -Werror -Wno-deprecated-declarations -fblocks -framework Foundation \
    -IBaseBin/appcompat -IBaseBin/libroothider/src tests/appcompat-runtime.m \
    BaseBin/libroothider/src/_configuration.c -o "$work/runtime"
"$work/runtime" "$work/test.plist"
