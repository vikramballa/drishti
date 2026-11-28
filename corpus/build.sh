#!/bin/sh
# Build the benign test corpus (spec §9.2). Outputs go to corpus/out (not committed).
set -e
cd "$(dirname "$0")"
mkdir -p out
for src in src/*.c; do
  n=$(basename "$src" .c)
  for opt in O0 O1 O2 O3 Os; do
    for arch in arm64 x86_64; do
      clang -$opt -g -arch $arch -o "out/$n-$arch-$opt" "$src" 2>/dev/null || continue
      cp "out/$n-$arch-$opt" "out/$n-$arch-$opt.stripped" && strip "out/$n-$arch-$opt.stripped"
    done
  done
done
# Objective-C samples (ROADMAP B8): macOS only (need Foundation).
if [ "$(uname)" = Darwin ]; then
  for src in src/objc/*.m; do
    n=$(basename "$src" .m)
    for opt in O0 O2; do
      for arch in arm64 x86_64; do
        clang -$opt -g -fobjc-arc -framework Foundation -arch $arch \
          -o "out/$n-$arch-$opt" "$src" 2>/dev/null || continue
        cp "out/$n-$arch-$opt" "out/$n-$arch-$opt.stripped" && strip "out/$n-$arch-$opt.stripped"
      done
    done
  done
fi
ls out | wc -l
