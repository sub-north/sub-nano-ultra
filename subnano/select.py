"""Select the fastest verified Rust or C++ implementation per function.

Reads gate evidence, rejects behaviour failures and regressions, retains the
original Zword implementation when neither candidate provides a verified
improvement, writes selection.json and selection_table.inc, and keeps a
backup for automatic rollback.
"""
import argparse
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent.parent
SUBNANO = ROOT / "subnano"
TABLE = SUBNANO / "cpp/selection_table.inc"
IMPL_ENUM = {"original": "IMPL_ORIGINAL", "rust": "IMPL_RUST", "cpp": "IMPL_CPP"}


def median_wall_bucket(row):
    return row["median_wall_s"]


def candidate_metrics(summary, label, function):
    item = summary[label]["per_function"].get(function)
    if item is None:
        return None
    return {
        "wall_s": item["median_wall_s"],
        "cpu_s": item["median_cpu_s"],
        "peak_mib": item["max_peak_job_mib"],
    }


def choose_function(function, evidence, labels, min_improvement, max_regression):
    original_label = labels["original"]
    original = candidate_metrics(evidence["summary"], original_label, function)
    if original is None:
        return {"function": function, "implementation": "original", "reason": "no original metrics"}
    behavior = evidence["behavior"]
    valid = []
    rejected = []
    for kind in ("rust", "cpp"):
        label = labels[kind]
        row = next((r for r in behavior.get(label, []) if r.get("function") == function), None)
        if row is None:
            rejected.append({"implementation": kind, "reason": "missing behavior result"})
            continue
        if not row.get("passed"):
            rejected.append({"implementation": kind, "reason": "behaviour verification failed"})
            continue
        metrics = candidate_metrics(evidence["summary"], label, function)
        if metrics is None:
            rejected.append({"implementation": kind, "reason": "missing metrics"})
            continue
        cheapest = min(metrics["wall_s"], metrics["cpu_s"], metrics["peak_mib"])
        # Compare each metric against the original before judging improvement.
        improvements = {
            "wall": 1.0 - metrics["wall_s"] / original["wall_s"],
            "cpu": 1.0 - metrics["cpu_s"] / original["cpu_s"],
            "memory": 1.0 - metrics["peak_mib"] / original["peak_mib"],
        }
        regressions = {
            "wall": metrics["wall_s"] / original["wall_s"] - 1.0,
            "cpu": metrics["cpu_s"] / original["cpu_s"] - 1.0,
            "memory": metrics["peak_mib"] / original["peak_mib"] - 1.0,
        }
        if any(v > max_regression for v in regressions.values()):
            rejected.append({"implementation": kind, "metrics": metrics,
                             "reason": "regression exceeds threshold", "regressions": regressions})
            continue
        if max(improvements.values()) < min_improvement:
            rejected.append({"implementation": kind, "metrics": metrics,
                             "reason": "no verified improvement", "improvements": improvements})
            continue
        valid.append({
            "implementation": kind, "metrics": metrics,
            "improvements": improvements, "regressions": regressions,
            "binary_size": evidence["binaries"][label].get("size_bytes", 0),
        })
    if not valid:
        return {"function": function, "implementation": "original",
                "reason": "neither candidate met verification and improvement gates",
                "rejected": rejected, "original_metrics": original}
    # Choose the fastest wall time, then CPU, then peak memory, then binary size.
    valid.sort(key=lambda c: (c["metrics"]["wall_s"], c["metrics"]["cpu_s"],
                              c["metrics"]["peak_mib"], c["binary_size"],
                              c["implementation"]))
    chosen = valid[0]
    return {
        "function": function,
        "implementation": chosen["implementation"],
        "reason": "fastest verified candidate",
        "metrics": chosen["metrics"],
        "improvements": chosen["improvements"],
        "regressions": chosen["regressions"],
        "original_metrics": original,
        "rejected": rejected + [
            {"implementation": c["implementation"], "reason": "slower than selected candidate",
             "metrics": c["metrics"]} for c in valid[1:]
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gate", required=True)
    parser.add_argument("--original-label", default="Original Zword")
    parser.add_argument("--rust-label", default="SubNano Rust")
    parser.add_argument("--cpp-label", default="SubNano C++")
    parser.add_argument("--min-improvement", type=float, default=0.05)
    parser.add_argument("--max-regression", type=float, default=0.10)
    parser.add_argument("--out", default=str(SUBNANO / "selection.json"))
    args = parser.parse_args()

    evidence = json.loads(Path(args.gate).read_text(encoding="utf-8"))
    labels = {"original": args.original_label, "rust": args.rust_label, "cpp": args.cpp_label}
    original_rows = [r for r in evidence["behavior"].get(args.original_label, [])
                     if isinstance(r, dict) and "function" in r]
    if not original_rows:
        raise RuntimeError("gate evidence has no original behavior rows")
    choices = []
    for row in original_rows:
        if not row.get("passed"):
            raise RuntimeError(f"original Zword failed baseline behaviour on {row['function']}")
        choices.append(choose_function(row["function"], evidence, labels,
                                       args.min_improvement, args.max_regression))
    selection = {
        "gate": str(Path(args.gate).resolve()),
        "gate_sha256": __import__("hashlib").sha256(Path(args.gate).read_bytes()).hexdigest(),
        "thresholds": {"min_improvement": args.min_improvement,
                       "max_regression": args.max_regression},
        "labels": labels,
        "functions": choices,
        "counts": {k: sum(1 for c in choices if c["implementation"] == k)
                   for k in ("original", "rust", "cpp")},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if TABLE.is_file():
        shutil.copyfile(TABLE, TABLE.with_suffix(".inc.bak"))
    if out.is_file():
        shutil.copyfile(out, out.with_suffix(".json.bak"))
    out.write_text(json.dumps(selection, indent=2), encoding="utf-8")
    lines = ["// Generated by subnano/select.py from verified benchmark evidence.",
             "static const SelectionEntry SELECTION[] = {"]
    for item in choices:
        lines.append(f'    {{"{item["function"]}", {IMPL_ENUM[item["implementation"]]}}},')
    lines.append("    {nullptr, IMPL_ORIGINAL}")
    lines.append("};")
    TABLE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"counts": selection["counts"],
                      "functions": {c["function"]: c["implementation"] for c in choices}},
                     indent=2))


if __name__ == "__main__":
    main()
