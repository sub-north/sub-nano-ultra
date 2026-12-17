# Sub Nano Ultra
![Sub Nano: black, deep purple, and metallic silver](docs/sub-nano-banner.svg)

**Beyond language. Driven by evidence.**

> There is nothing new under the sun.

Ecclesiastes 1:9 (attributed to Qoheleth, the Teacher).

Part of the Sub Nano family: [Rust](https://github.com/sub-north/sub-nano-rust) | [CPP](https://github.com/sub-north/sub-nano-cpp) | [Ultra](https://github.com/sub-north/sub-nano-ultra). Each repository can be used independently.

The Hybrid, Unrestricted, and Recursive workflows below were checked against the six-function Windows x86-64 PE fixture, not general binaries. Hybrid uses an evidence-derived dispatch table, not a runtime performance predictor. This is an independent experiment inspired by NVIDIA Nanolize, not an NVIDIA product.

**Experimental branch: no external runtime fallback. Not a full Zword port.**
The imported Zword archive at `040294e8375aab4d4be514089206d5dd5930eb51`
contains 3,004 files, 551 Rust sources under src/ and 154 source-level Command
variants (including conditional variants). The CLI partly implements two:
`decompile` for named AMD64 PE exports, emitting C-like text with line offsets
and whole-line byte budgets; `inspect` for read-only ZIP32, static ar and ELF metadata pages.
The latter does not extract files or implement full upstream format support.
Option handling, whole-line paging and ZIP listing adapt the Apache-2.0
[Sub Nano C++ implementation](https://github.com/sub-north/sub-nano-cpp/tree/bcb9b8867a52c7860dbb3fbd4bf154f837631c0e).
`--store`, `--no-pdb` and `--budget-ms` are accepted only for benchmark
compatibility. There is no persistent index, PDB handling or enforced time
budget. JSON decompilation and evidence output remain unavailable. No full command
or execution-path parity is verified. The source pin is an imported archive,
not proof that the historical benchmark binary was built from that revision.
Run `python tests/inventory.py ARCHIVE.zip --out inventory.json` to check the pin.

`pe-export-names PATH` reports named exports in the name-table order on AMD64
PE32+, without inferring function boundaries or loading the image. It is a
local-file diagnostic, not a drop-in version of upstream `pe-exports`: the
latter resolves digests via a verified store and pages structured named,
ordinal-only and forwarded export records. That command remains unavailable.

The production-style hybrid build uses two native decoders. Unmeasured exports
try C++ then Rust; measured exports prefer the selected backend. Native errors
can try the other backend but never run an original executable. If no backend
succeeds, the CLI exits nonzero. This is a compatibility gap for inputs that
previously relied on Zword. A native success on an unfamiliar export is not
evidence of equivalence. Timing and selection tables below are **historical**.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE)); this work is derived
from and attributes the Zword project.

Run python subnano/build.py --only rust-core and then python subnano/build.py --only hybrid --branded to build sub-nano-ultra.exe. Pass --ultra-name subnv-ultra.exe to rebuild the previous branded name, or omit both options to build the legacy subnano-ultra.exe used by the benchmark and rollback scripts.

## Modes and verification scope

- [x] **Selective hybrid mode** ✓
- [x] **Unrestricted reconstruction mode** ✓
- [x] **Recursive optimisation mode** ✓

### Hybrid

- Two independent decoder/decompiler implementations for x86-64 PE exports:
  - **Rust** — `subnano/rust-core/` (`iced-x86`), exposed through the C ABI
    static library function `subnano_rust_decompile(path, function, out, cap)`.
  - **C++** — `subnano/cpp/decompiler.cpp` / `decompiler.hpp`, exposing
    `subnano_cpp_decompile(path, function, out, cap)` and the `subnano-cpp` CLI.
- **Per-function evidence selection** — `subnano/select.py` reads the gate
  result (`results/gate-rust-cpp/result.json`), requires a passing behaviour
  row for the candidate, rejects any wall/CPU/memory regression beyond the
  configured threshold (default **10%** vs original Zword), requires at least
  one verified improvement of **5%** over original Zword, ranks surviving
  candidates by wall time, then CPU, then peak job memory, then binary size,
  and refuses to replace the current table when neither qualifies. It writes
  `subnano/selection.json` and generates `subnano/cpp/selection_table.inc`,
  backing up the previous table (`.inc.bak`) and selection (`.json.bak`).
- **C ABI static library into the C++ Ultra executable** —
  `subnano/cpp/subnano-ultra.cpp` is one MSVC `/O2 /MT` executable linking the
  C++ decompiler object with `subnano_rust_core.lib` through the C ABI. A
  generated `SELECTION[]` table selects the preferred native decoder.
  Legacy original-only rows explicitly fail rather than launching a subprocess.
- **Rollback:** the pipeline saves the prior executable, selection JSON and
  table as a unit, restores them on failure and reruns the four-way gate after
  a failed comparison. Restoring a working build is still a failed proposal.

Current selection (from `results/gate-ultra/result.json`, 0 original / 2 Rust /
4 C++):

| Function | Selected |
| --- | --- |
| `zAdd` | Rust |
| `zMix` | C++ |
| `zSumTo` | Rust |
| `zLoop` | C++ |
| `zSwitch` | C++ |
| `zStore` | C++ |

### Unrestricted

- A combined Rust + C++ source tree lives in
  `subnano/experiments/unrestricted-nanolize/tree/` (`cpp/` and `rust/`,
  4 source files, 1,060 lines). The Nanolize scan of the tree
  (`subnano/experiments/unrestricted-nanolize/nanolize-scan.json`) is a
  read-only static inventory (0 static candidates) and the draft plan
  (`nanolize-plan.json`, goal: *file-based draft, review selected paths and add
  behaviour checks before any rewrite*) maps only the observed `cpp` and
  `rust` paths without prescribing an architecture.
- From that tree and draft plan, the standalone reconstruction
  `subnano/experiments/unrestricted-nanolize/reconstructed/unrestricted.cpp`
  combines the same C++ candidate and CLI into a standalone source (no
  selection table, no fallback dispatch).
- Gate result (`results/gate-experiments/result.json`): **6/6 behaviour pass**
  with zero mismatches; `results/experiments-summary.json` records
  **~0.091 s wall / ~0.047 s CPU / ~3.18 MiB peak / 328 KB** binary
  (328,192 bytes) versus original Zword (~0.591 s wall / ~0.344 s CPU /
  5.125 MiB / 39.6 MB), i.e. about 0.154× wall, 0.136× CPU, 0.620× memory,
  0.0083× size.

### Recursive

- `subnano/recursive.py` feeds the Ultra + Rust + C++ evidence back through the
  selector: the incumbent map comes from `subnano/selection.json`; a challenger
  must pass behaviour, not regress against original Zword or the incumbent by
  more than 10%, and improve wall time over the incumbent by at least 5%.
  Ultra is the dispatcher over the current incumbent, so it cannot displace an
  underlying implementation and is recorded as equivalent to the incumbent.
- Result (`results/recursive.json`): **fixed point reached after 1 pass, no
  changes** (`"fixed_point": true`, `"changed": false`, `"rounds": 1`).
  `zAdd` and `zSumTo` retained Rust and rejected C++ for a ~16–17% memory
  regression versus the incumbent; `zMix`, `zLoop`, `zSwitch`, and `zStore`
  retained C++ because Rust showed no verified wall-time improvement. The
  selection map is unchanged.

## Repository layout

```text
LICENSE                                   Apache-2.0 (verbatim from Zword)
README.md                                 This file
.gitignore
benchmarks/windows-x64-pe/                Six-function PE fixture + gate harness
  fixture.c  gate.py  README.md
subnano/
  build.py                                Builds Rust core, C++ CLI, hybrid Ultra
  select.py                               Evidence selector -> selection.json + selection_table.inc
  pipeline.py                             Full reproducible pipeline with rollback
  recursive.py                            Recursive fixed-point selection check
  README.md                               Original SubNano component notes
  selection.json                          Selection evidence snapshot
  draw-benchmark.ps1                      Renders the Ultra benchmark chart
  draw-experiments.ps1                    Renders the experiments chart
  cpp/
    decompiler.cpp  decompiler.hpp        C++ PE decoder/decompiler
    subnano-cpp.cpp                       Standalone C++ CLI candidate
    subnano-ultra.cpp                     Hybrid CLI (C++ + Rust C ABI + dispatch table)
    selection_table.inc                   Generated selection table
  rust-core/
    Cargo.toml  Cargo.lock  src/lib.rs    Rust decoder/decompiler + C ABI staticlib
  experiments/unrestricted-nanolize/
    tree/{cpp,rust}/                      Combined Rust+C++ source tree
    reconstructed/unrestricted.cpp        Standalone reconstruction
    nanolize-scan.json                    Read-only static scan of tree/
    nanolize-plan.json                    Draft plan (inventory only, 808 KB)
results/                                  Raw evidence copied from subnano/results/
  gate-ultra/result.json                  Four-way gate (Original/Rust/C++/Ultra)
  gate-experiments/result.json            Five-way gate (+ Unrestricted Nanolize)
  gate-rust-cpp/result.json               Baseline three-way evidence used by select.py
  recursive.json                          Recursive pass result
  experiments-summary.json                Unrestricted + recursive summary
  summary.json                            Pipeline summary (selection, totals, ratios)
  nanolize-scan.json                      Read-only scan of subnano/ (3 candidates)
docs/
  subnano-ultra-benchmark.png             Ultra chart
  subnano-experiments-benchmark.png       Experiments chart
```

## Architecture

1. **Decoders.** Rust (`subnano/rust-core/src/lib.rs`) decodes PE exports and
   disassembles with `iced-x86`; C++ (`subnano/cpp/decompiler.cpp`) does the
   same independently with its own PE parser and instruction decoder. Both
   emit C-like pseudocode for one exported function.
2. **ABI.** The Rust crate builds as `staticlib` + `rlib`; its C ABI entry
   `subnano_rust_decompile` and the C++ entry `subnano_cpp_decompile` share the
   signature `int (const char* path, const char* function, char* out, size_t cap)`.
3. **Gate.** `benchmarks/windows-x64-pe/gate.py` compiles `fixture.c` to a PE
   DLL, decompiles each exported function with a binary, recompiles the
   pseudocode with MSVC (`/Od`), calls original vs recompiled code on fixed
   deterministic input vectors, compares return values and memory writes, and
   measures binaries with Windows Job Objects on pinned CPU core 0 (median of 5
   measured runs after 1 warmup; wall time, CPU time including children, peak
   committed memory).
4. **Selector.** `select.py` applies the verification/regression/improvement
   thresholds and writes `selection.json` plus the generated
   `selection_table.inc`.
5. **Hybrid.** `subnano-ultra.exe` links C++ and Rust objects and dispatches
   per function via `SELECTION[]`, without a donor subprocess.
6. **Pipeline.** `pipeline.py` chains build → three-way evidence gate →
   select → hybrid build → four-way gate → automatic rollback on failure →
   optional Nanolize read-only scan → `summary.json`.
7. **Experiments.** The standalone C++ mode combines the decoder and CLI; `recursive.py` re-runs selection over the Ultra gate evidence
   until a fixed point.

## Build and run

Requirements:

- Windows x64 with MSVC (Visual Studio C++ build tools; `build.py` and
  `gate.py` locate `vcvars64.bat` via `vswhere.exe`) and `cl` on PATH after
  `vcvars`.
- Rust toolchain with Cargo (crates: `anyhow`, `iced-x86` as locked in
  `Cargo.lock`).
- Python 3 with `pywin32` installed (Windows Job Objects for accounting) and
  PowerShell for the chart scripts.
- To run a fresh upstream comparison only, provide the reference executable
  explicitly. The Rust baseline CLI builds from this checkout's rust-core.

Windows reference comparison (requires a separately verified reference):

```powershell
python subnano/pipeline.py --zword PATH_TO_REFERENCE_EXE
```

Linux native subset (Rust + C++, GNU binutils, GCC and Python):

```sh
python3 subnano/build.py --branded
python3 tests/test_selection.py
python3 tests/test_rollback.py
python3 tests/test_native_cli.py
python3 tests/archive.py subnano/bin/sub-nano-ultra
```

`--only cpp-only --branded` builds a C++-only diagnostic instead of the hybrid.
The generated PE test exercises arithmetic, malformed input and incomplete
output, not equivalence to a donor. Recursive mode re-ranks the same measurements;
a changed proposal must be rebuilt and measured before use.
The Windows pipeline stages proposals, rebuilds and runs another four-way gate
on each new native map. Repeated maps and the eight-round default ceiling
(`--max-rounds`) abort and restore the previous table, selection and binary.
The standalone recursive command is read-only unless `--stage-proposal` is passed.
Archived-evidence tests exercise the control flow, not new performance results.

The historical unrestricted source was the C++ decoder plus its CLI concatenated,
not an independent language search. Rebuild this standalone translation unit
with `python subnano/build.py --only unrestricted`; it shares the current C++
decoder and cannot serve as independent verification.

The pipeline builds the Rust baseline and static core, the C++ candidate, and
the Ultra hybrid, then writes its gate evidence to `subnano/results/` (the
published copy of that evidence is in [`results/`](results/) and the charts are
in [`docs/`](docs/)).

Individual steps:

```powershell
python subnano/build.py                       # rust baseline + rust-core + cpp + hybrid
python subnano/build.py --only hybrid         # rebuild subnano-ultra.exe only
python benchmarks/windows-x64-pe/gate.py --zword PATH_TO_REFERENCE_EXE --out .tmp/gate-baseline
python subnano/select.py --gate subnano/results/gate-rust-cpp/result.json
python subnano/recursive.py --gate subnano/results/gate-ultra/result.json `
  --selection subnano/selection.json --out subnano/results/recursive.json
```

## Benchmark snapshot (raw evidence)

All numbers are medians of 5 measured runs after 1 warmup on one pinned CPU
core (affinity 1), six verified fixture functions, Windows Job Objects
accounting children. Every build passed 6/6 recompile-and-compare behaviour
checks with zero mismatches (`zAdd` 5 vectors, `zMix` 5, `zSumTo` 6, `zLoop` 5,
`zSwitch` 7, `zStore` 5). `texts_identical` is `false` for all candidates:
each implementation emits its own pseudocode text, so equivalence is verified
on recompiled behaviour, not text.

**Four-way gate — `results/gate-ultra/result.json`** (`results/summary.json`):

| Build | Total wall (s) | Total CPU (s) | Peak job (MiB) | Binary (bytes) | Wall vs original |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original Zword | 0.5889 | 0.4063 | 5.172 | 39,587,840 | 1.000× |
| SubNano Rust | 0.0939 | 0.0625 | 2.598 | 474,624 | 0.159× |
| SubNano C++ | 0.0891 | 0.0625 | 3.027 | 326,656 | 0.151× |
| SubNano Ultra | 0.0887 | 0.0625 | 3.418 | 774,656 | 0.151× |

Raw ratios for Ultra versus original Zword: wall 0.1506, CPU 0.1538, peak
memory 0.6609, binary size 0.0196 (~51× smaller). Baseline three-way evidence
used for selection is in `results/gate-rust-cpp/result.json`.

**Experiments gate — `results/gate-experiments/result.json`**:

| Build | Total wall (s) | Total CPU (s) | Peak job (MiB) | Binary (bytes) |
| --- | ---: | ---: | ---: | ---: |
| Original Zword | 0.5835 | 0.3750 | 5.074 | 39,587,840 |
| SubNano Rust | 0.0926 | 0.0469 | 2.594 | 474,624 |
| SubNano C++ | 0.0888 | 0.0313 | 3.156 | 326,656 |
| SubNano Ultra | 0.0924 | 0.0313 | 3.414 | 774,656 |
| Unrestricted Nanolize | 0.0912 | 0.0313 | 3.137 | 328,192 |

`results/experiments-summary.json` records the unrestricted reconstruction as
~0.0912 s wall / ~0.0469 s CPU / 3.18 MiB peak / 328,192 bytes (ratios vs
original: wall 0.154, CPU 0.136, memory 0.620, size 0.0083) and the recursive
pass as fixed point after 1 round with no selection changes; minor differences
between the summary and the final gate JSON are run-to-run variation between
recorded passes.

Charts: [`docs/subnano-ultra-benchmark.png`](docs/subnano-ultra-benchmark.png)
and
[`docs/subnano-experiments-benchmark.png`](docs/subnano-experiments-benchmark.png).
Raw evidence: [`results/gate-ultra/result.json`](results/gate-ultra/result.json),
[`results/gate-experiments/result.json`](results/gate-experiments/result.json),
[`results/gate-rust-cpp/result.json`](results/gate-rust-cpp/result.json),
[`results/recursive.json`](results/recursive.json),
[`results/experiments-summary.json`](results/experiments-summary.json),
[`results/summary.json`](results/summary.json),
[`results/nanolize-scan.json`](results/nanolize-scan.json). The retained
`subnano/draw-benchmark.ps1` and `subnano/draw-experiments.ps1` scripts assume
the in-tree `subnano/results/` layout from the original workspace (and an
`../outputs/` directory for the experiments chart); the published evidence is
consolidated under top-level `results/` and `docs/`.

## Honest limits

- **Fixture scope.** The verified corpus is the Windows x64 PE six-function
  fixture (`zAdd`, `zMix`, `zSumTo`, `zLoop`, `zSwitch`, `zStore`). The
  decompilers cover x86-64 PE export functions and the instruction subset this
  fixture exercises; this is not a general-purpose decompiler or a corpus-wide
  benchmark.
- **Reference gate.** The original Zword Linux/WSL `benchmarks/replay/native-replay`
  harness (clang/lld + pinned eight-binary corpus) is **not** included here and
  remains the reference gate for full-parity qualification; the Windows x64 PE
  gate is the first runnable slice on this host.
- **Measurement noise.** Timings are tens of milliseconds per function on a
  single host; CPU time is reported in 15.625 ms scheduler ticks, so CPU
  medians are coarse (0.0625 s = 4 ticks, 0.03125 s = 2 ticks, 0.046875 s = 3
  ticks). Wall ordering between Rust and C++ candidates is close (e.g.
  0.0891 s vs 0.0939 s in the Ultra gate) and selection follows the recorded
  single-host evidence.
- **Archived evidence.** Historical JSON can contain machine-specific paths.
  New comparisons use the supplied reference path instead.
- **Static scan scope.** `results/nanolize-scan.json` is a read-only scan of
  `subnano/` that found 3 Python complexity candidates (`select.py`
  `choose_function`/`main`, `pipeline.py` `main`); non-Python sources were
  inventoried only and no rewrite was derived from that scan. The
  unrestricted experiment's scan of `tree/` reports 4 source files / 1,060
  lines / 0 candidates.
- **Static hybrid dispatch.** Ultra is a build-time dispatch table from the
  recorded evidence, not a runtime profiler.

## License and attribution

- **License:** Apache License 2.0 — see [`LICENSE`](LICENSE) (copied verbatim
  from the Zword project).
- **Attribution:** SubNano Ultra is built on and derived from the Zword
  project; the original Zword implementation, gate methodology, fixture, and
  licensing come from Zword, the reference baseline.
