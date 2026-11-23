# Hermes bytecode fixtures (React Native)

Small hand-written JavaScript programs, compiled to **Hermes bytecode (HBC)** by
the real Hermes compiler, used to pin the reader in
`crates/drishti-loader/src/hermes.rs` against genuine files from two different
bytecode versions. They are ours, contain no third-party code, and are 0.6–1.5 KB
each.

| File | Compiled by | Bytecode version |
|---|---|---|
| `engagement-v84.hbc` | `hermesc` from `hermes-engine` 0.11.0 (Hermes for React Native 0.70) | 84 |
| `engagement-v99.hbc` | `hermesc` from `hermes-compiler` (React Native 0.88) | 99 |
| `strings-v99.hbc` | the same modern `hermesc` | 99 |

The expected strings, function names, parameter counts and bytecode sizes are
exactly what `hermesc -dump-bytecode <file>` prints, which is how the tests were
written (ground truth, not a self-made encoder).

## Regenerating

```sh
npm pack hermes-engine@0.11.0          # or hermes-compiler@<version>
tar xzf hermes-engine-0.11.0.tgz package/osx-bin/hermesc && chmod +x package/osx-bin/hermesc
./package/osx-bin/hermesc -emit-binary -out engagement-v84.hbc engagement.js
./package/osx-bin/hermesc -emit-binary -O -out engagement-v99.hbc engagement.js
./package/osx-bin/hermesc -emit-binary -out strings-v99.hbc strings.js
```

`strings.js` exists to cover the UTF-16 half of the string table: one string
with a Latin-1 accent, one with an emoji (a surrogate pair) and one in Japanese.

## A bigger bundle (overflow string table)

The committed fixtures are deliberately tiny, so no string in them overflows the
8-bit length field (`0xFF` marks an entry whose offset/length live in the second
table). To exercise that path with real compiler output, compile ~600 functions
and two 300+ byte strings:

```sh
python3 - <<'PY'
parts = []
for i in range(600):
    parts.append(f'var track_{i}_watch_time_ms = {i};')
parts.append('var longLiteral = "' + 'L' * 400 + '";')
parts.append('var endpoint = "https://graph.example.com/v1/events?session=' + 'x' * 300 + '";')
open('big.js', 'w').write("\n".join(parts) + "\n")
PY
./package/hermesc/osx-bin/hermesc -emit-binary -out big.hbc big.js
./package/hermesc/osx-bin/hermesc -dump-bytecode big.hbc | grep -E "Function count|String count|String Kind"
drishti hermes big.hbc --json     # must report the same counts, overflow_string_count > 0
```

Checked 2026-11-23 on a 113 KB bundle: 602 functions, 1212 strings (1206
identifiers), 3 string-kind runs, 2 overflow entries — all matching `hermesc`.

