"""Run the SubNano Ultra reproducible comparison with automatic rollback."""
import sys
from pathlib import Path
if sys.path and Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
import argparse
import json
import os
import subprocess
import tempfile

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
    parser = argparse.ArgumentParser()
    parser.add_argument("--zword", required=True, type=Path, help="Reference executable for measurement only")
    parser.add_argument("--max-rounds", type=int, default=8)
    args = parser.parse_args()
    if not 1 <= args.max_rounds <= 32:
        parser.error("max rounds must be in the range 1..32")
    if not args.zword.is_file():
        parser.error("reference executable not found")
    RESULTS.mkdir(parents=True, exist_ok=True)
    run([PY, str(SUBNANO / "build.py")])
    rust = SUBNANO / "rust-core/target/release/zword-rewrite.exe"
    hybrid = BIN / "subnano-ultra.exe"
    gate = [PY, str(GATE), "--zword", str(args.zword.resolve()),
            "--implementation", f"SubNano Rust={rust}",
            "--implementation", f"SubNano C++={BIN / 'subnano-cpp.exe'}",
            "--warmups", "1", "--repeats", "5"]
    evidence = RESULTS / "gate-rust-cpp"
    run(gate + ["--out", str(evidence)])

    # Roll back the exact prior pair and executable together, not stale .bak files.
    selection_path = SUBNANO / "selection.json"
    table = SUBNANO / "cpp/selection_table.inc"
    original = {p: p.read_bytes() for p in (selection_path, table, hybrid)}
    rollback = False
    final_dir = RESULTS / "gate-ultra"
    def verify(directory):
        return run(gate + ["--implementation", f"SubNano Ultra={hybrid}",
                           "--out", str(directory)], check=False)
    try:
        run([PY, str(SUBNANO / "select.py"), "--gate", str(evidence / "result.json")])
        seen = set()
        for number in range(1, args.max_rounds + 1):
            rows = json.loads(selection_path.read_bytes())["functions"]
            signature = tuple(sorted((r["function"], r["implementation"]) for r in rows))
            if signature in seen:
                raise RuntimeError("recursive selection cycle; prior build restored")
            seen.add(signature)
            if number > 1:
                final_dir = Path(tempfile.mkdtemp(dir=RESULTS, prefix=f"round-{number}-"))
            run([PY, str(SUBNANO / "build.py"), "--only", "hybrid"])
            status = verify(final_dir)
            if status:
                rollback = True
                break
            proposal = final_dir / "recursive.json"
            run([PY, str(SUBNANO / "recursive.py"), "--gate", str(final_dir / "result.json"),
                 "--out", str(proposal), "--stage-proposal"])
            if not json.loads(proposal.read_bytes())["requires_revalidation"]:
                (RESULTS / "recursive.json").write_bytes(proposal.read_bytes())
                break
        else:
            raise RuntimeError("revalidation limit reached; prior build restored")
    except BaseException:
        rollback = True
        raise
    finally:
        if rollback:
            for path, content in original.items():
                path.write_bytes(content)
            (RESULTS / "rollback.json").write_text(json.dumps(
                {"trigger": "candidate verification failed", "selection_restored": True}), encoding="utf-8")
    if rollback:
        final_dir = Path(tempfile.mkdtemp(dir=RESULTS, prefix="rollback-gate-"))
        status = verify(final_dir)
    final_path = final_dir / "result.json"
    if not final_path.is_file():
        raise SystemExit("four-way gate did not write result.json")
    report = json.loads(final_path.read_text(encoding="utf-8"))
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    nanolize = Path(os.environ.get("NANORUST_EXE", ""))
    nanolize_report = None
    if nanolize.is_file():
        request = json.dumps({"action": "scan", "path": str(SUBNANO), "limit": 100}).encode()
        r = subprocess.run([str(nanolize), "--json"], input=request, capture_output=True, timeout=180)
        if r.returncode == 0:
            nanolize_report = json.loads(r.stdout)
            (RESULTS / "nanolize-scan.json").write_text(json.dumps(nanolize_report, indent=2), encoding="utf-8")

    summary = {
        "passed": not rollback and status == 0 and report["passed"],
        "rollback": rollback,
        "verification_rounds": len(seen),
        "verified_gate": str(final_path),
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
    return status or int(rollback)


if __name__ == "__main__":
    raise SystemExit(main())
