# SubNano Ultra

SubNano Ultra is the experimental hybrid extension of the Zword rewrite branch.
It treats Rust and C++ as equal candidates: every function is decompiled by
each implementation, recompiled, behaviour-checked, benchmarked, and only then
selected. This branch no longer launches Zword as a fallback. Unsupported cases fail explicitly. See the root README for the partial coverage boundary.

## Components

- `subnano/rust-core/target/release/zword-rewrite.exe` — preserved SubNano Rust baseline CLI.
- `subnano/rust-core/` — the same Rust decompilation logic exposed through a
  C ABI static library (`subnano_rust_decompile`).
- `subnano/cpp/decompiler.cpp` — independent C++ decoder/decompiler implementation
  (`subnano_cpp_decompile`).
- `subnano/cpp/subnano-cpp.cpp` — SubNano C++ CLI.
- `subnano/cpp/subnano-ultra.cpp` — hybrid executable linking the C++ object
  and Rust static library through the C ABI. The generated
  `selection_table.inc` chooses per function between Rust and C++.
  Unknown functions try native decoders, not a donor process.
- `subnano/select.py` — evidence selector. It requires a passing behaviour row,
  rejects regressions above the configured threshold (default 10%), requires a
  verified improvement (default 5% on at least one of wall/CPU/memory), ranks
  candidates by wall then CPU then peak memory then binary size, and writes a
  backup of the previous selection for rollback.
- `subnano/build.py` — builds Rust baseline, Rust static library, C++ CLI and
  Ultra hybrid with MSVC `/O2 /MT`; Rust release uses opt-level 3.
- `subnano/pipeline.py` — reproducible full comparison: evidence pass for
  Original/Rust/C++, selection, hybrid build, four-way gate, and automatic
  rollback to the prior selection if the four-way gate fails.

## Reproduce

Run with the workspace Python (pywin32 installed for Windows Job Objects):

```powershell
python subnano/pipeline.py --zword PATH_TO_REFERENCE_EXE
```

The four-way gate uses the existing `benchmarks/windows-x64-pe/gate.py`
recompile-and-compare harness, extended to rotate multiple implementations on
one pinned CPU core and record per-function raw samples plus binary sizes.
Results land under `subnano/results/` (`gate-ultra/result.json`,
`summary.json`, `nanolize-scan.json`).

The Linux/WSL `benchmarks/replay/native-replay` gate remains the reference for
future corpus expansion; this Windows x64 PE path establishes the first
reproducible comparison on the six verified fixture functions.
