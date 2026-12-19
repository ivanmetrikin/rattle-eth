#!/bin/bash
# Build rattle-eth with a bootstrapped Rattle compiler.
# Usage: scripts/build-rattle-eth.sh [dev|o3] [output]
set -euo pipefail

mode=${1:-o3}
out=${2:-build/rattle-eth}
rattle=${RATTLE:-/opt/rattle-src/rattle/build/rattle}
library=${RATTLE_LIBRARY:-/opt/rattle-src/rattle/library}
root=$(cd "$(dirname "$0")/.." && pwd)

if [ ! -x "$rattle" ]; then
  echo "Rattle compiler not found at $rattle" >&2
  exit 1
fi

mkdir -p "$(dirname "$out")"
flags=(--unproved --threads "$(nproc)" --library-crates core,os,access,heap,global,alloc,std --edition rattle_eth/2021 --crate-name rattle_eth --output "$out")
if [ "$mode" = o3 ]; then
  flags+=(-O3 --whole-program)
elif [ "$mode" != dev ]; then
  echo "mode must be dev or o3" >&2
  exit 1
fi

"$rattle" build "${flags[@]}" \
  core="$library/core/src/lib.rt" \
  os="$library/os/src/lib.rt,core" \
  access="$library/access/src/lib.rt,core,os" \
  heap="$library/heap/src/lib.rt,core,access,os" \
  global="$library/global/src/lib.rt,core" \
  alloc="$library/alloc/src/lib.rt,core,global" \
  std="$library/std/src/lib.rt,core,os,access,heap,global,alloc" \
  rattle_eth="$root/src/main.rs,core,std"
