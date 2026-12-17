"""Run the SubNano Ultra reproducible comparison with automatic rollback."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
SUBNANO = ROOT / "subnano"
BIN = SUBNANO / "bin"
RESULTS = SUBNANO / "results"
GATE = ROOT / "benchmarks/windows-x64-pe/gate.py"
PY = sys.executable


def run(argv, check=True):
    print("+", " ".join(str(a) for a in argv), flush=True)
    r = subprocess.run(argv, cwd=ROOT)
    if check and r.returncode:
        raise SystemExit(r.returncode)
    return r.returncode


def main():
    RESULTS.mkdir(parents=True, exist_ok=True)
    run([PY, str(SUBNANO / "build.py")])

    # 1. Evidence pass for the single-language candidates.
    evidence_path = RESULTS / "evidence-rust-cpp.json"
    run([PY, str(GATE),
         "--zword", str(Path(r"C:\Users\G4mer\Desktop\RE\zword\bin\zword.exe")),
         "--implementation", f"SubNano Rust={ROOT / 'target/release/zword-rewrite.exe'}",
         "--implementation", f"SubNano C++={BIN / 'subnano-cpp.exe'}",
         "--out", str(RESULTS / "gate-rust-cpp"),
         "--warmups", "1", "--repeats", "5"])

    # 2. Select the best verified candidate per function and build the hybrid.
    run([PY, str(SUBNANO / "select.py"), "--gate", str(RESULTS / "gate-rust-cpp/result.json")])
    run([PY, str(SUBNANO / "build.py"), "--only", "hybrid"])

    # 3. Full four-way reproducible gate.
    final_dir = RESULTS / "gate-ultra"
    if final_dir.exists():
        shutil.rmtree(final_dir)
    status = run([PY, str(GATE),
                  "--zword", str(Path(r"C:\Users\G4mer\Desktop\RE\zword\bin\zword.exe")),
                  "--implementation", f"SubNano Rust={ROOT / 'target/release/zword-rewrite.exe'}",
                  "--implementation", f"SubNano C++={BIN / 'subnano-cpp.exe'}",
                  "--implementation", f"SubNano Ultra={BIN / 'subnano-ultra.exe'}",
                  "--out", str(final_dir),
                  "--warmups", "1", "--repeats", "5"], check=False)
    final_path = final_dir / "result.json"
    if status != 0:
        # Automatic rollback: restore the prior verified selection (or original-only),
        # rebuild the hybrid, and rerun the four-way gate once.
        backup = SUBNANO / "cpp/selection_table.inc.bak"
        table = SUBNANO / "cpp/selection_table.inc"
        if backup.is_file():
            shutil.copyfile(backup, table)
        else:
            table.write_text(
                "static const SelectionEntry SELECTION[] = {\n"
                "    {nullptr, IMPL_ORIGINAL}\n};\n", encoding="utf-8")
        rollback = {"trigger": "four-way gate failed", "selection_restored": True,
                    "previous_result": str(final_path)}
        (RESULTS / "rollback.json").write_text(json.dumps(rollback, indent=2), encoding="utf-8")
        run([PY, str(SUBNANO / "build.py"), "--only", "hybrid"])
        if final_dir.exists():
            shutil.rmtree(final_dir)
        status = run([PY, str(GATE),
                      "--zword", str(Path(r"C:\Users\G4mer\Desktop\RE\zword\bin\zword.exe")),
                      "--implementation", f"SubNano Rust={ROOT / 'target/release/zword-rewrite.exe'}",
                      "--implementation", f"SubNano C++={BIN / 'subnano-cpp.exe'}",
                      "--implementation", f"SubNano Ultra={BIN / 'subnano-ultra.exe'}",
                      "--out", str(final_dir),
                      "--warmups", "1", "--repeats", "5"], check=False)
    if not final_path.is_file():
        raise SystemExit("four-way gate did not write result.json")
    report = json.loads(final_path.read_text(encoding="utf-8"))
    selection = json.loads((SUBNANO / "selection.json").read_text(encoding="utf-8"))
    # 4. Apply Nanolize's read-only scan to identify remaining code hot spots.
    nanolize = Path(os.environ.get(
        "NANORUST_EXE",
        r"C:\Users\G4mer\.codex\worktrees\nano-rust-native\Nanolize\rust\target\release\nanolize-desktop.exe",
    ))
    nanolize_report = None
    if nanolize.is_file():
        request = json.dumps({"action": "scan", "path": str(SUBNANO), "limit": 100}).encode()
        r = subprocess.run([str(nanolize), "--json"], input=request, capture_output=True, timeout=180)
        if r.returncode == 0:
            nanolize_report = json.loads(r.stdout)
            (RESULTS / "nanolize-scan.json").write_text(json.dumps(nanolize_report, indent=2), encoding="utf-8")

    summary = {
        "passed": report["passed"],
        "rollback": (RESULTS / "rollback.json").is_file(),
        "selection": selection["counts"],
        "selected_functions": {c["function"]: c["implementation"] for c in selection["functions"]},
        "behavior": {k: all(r["passed"] for r in v)
                     for k, v in report["behavior"].items() if not k.endswith("__passed")},
        "totals": {label: values["total"] for label, values in report["summary"].items()},
        "ratios": report.get("ratios"),
        "binary_sizes": {label: data["size_bytes"] for label, data in report["binaries"].items()},
        "nanolize_candidates": (nanolize_report or {}).get("inspection", {}).get("candidate_count"),
    }
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
