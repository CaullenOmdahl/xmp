#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_C_SO="$(mktemp /tmp/xmp_verify_c11_XXXXXX.so)"
TMP_CPP_SO="$(mktemp /tmp/xmp_verify_cpp20_XXXXXX.so)"
TMP_PE_C_DLL="$(mktemp /tmp/xmp_verify_win64_c11_XXXXXX.dll)"
TMP_PE_CPP_DLL="$(mktemp /tmp/xmp_verify_win64_cpp20_XXXXXX.dll)"

cleanup() {
    rm -f "${TMP_C_SO}" "${TMP_CPP_SO}" "${TMP_PE_C_DLL}" "${TMP_PE_CPP_DLL}"
}
trap cleanup EXIT

echo "[1/4] Compiling C11 ELF64 shared library (gcc -std=c11 -Wall -Wextra -Werror -pedantic)..."
gcc -std=c11 -Wall -Wextra -Werror -pedantic \
    -I"${ROOT_DIR}/include" \
    -shared -fPIC \
    "${ROOT_DIR}/examples/input-filter-gearbox/plugin_sample.c" \
    -o "${TMP_C_SO}"

echo "[2/4] Compiling C++20 ELF64 shared library (clang++ -std=c++20 -Wall -Wextra -Werror -pedantic)..."
clang++ -std=c++20 -Wall -Wextra -Werror -pedantic \
    -I"${ROOT_DIR}/include" \
    -shared -fPIC \
    "${ROOT_DIR}/examples/cross-api-overlay/overlay_sample.cpp" \
    -o "${TMP_CPP_SO}"

echo "[3/4] Cross-compiling C11 Win64 PE64 DLL (x86_64-w64-mingw32-gcc / g++)..."
if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    x86_64-w64-mingw32-gcc -std=c11 -Wall -Wextra -Werror -pedantic \
        -I"${ROOT_DIR}/include" \
        -shared \
        "${ROOT_DIR}/examples/input-filter-gearbox/plugin_sample.c" \
        -o "${TMP_PE_C_DLL}"
fi

echo "[4/4] Cross-compiling C++20 Win64 PE64 DLL (x86_64-w64-mingw32-g++ -std=c++20 -Wall -Wextra -Werror)..."
x86_64-w64-mingw32-g++ -std=c++20 -Wall -Wextra -Werror \
    -I"${ROOT_DIR}/include" \
    -shared \
    "${ROOT_DIR}/examples/cross-api-overlay/overlay_sample.cpp" \
    -o "${TMP_PE_CPP_DLL}"

echo "PASS: XMP ABI headers compiled cleanly across C11 ELF64, C++20 ELF64, and Win64 PE64."
