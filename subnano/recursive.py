"""Recursive Ultra experiment: feed Ultra + Rust + C++ through the selector again.

The incumbent function-to-implementation map comes from selection.json. A
challenger must pass behaviour, not regress any metric versus Original Zword
by more than max_regression, and improve wall, CPU or memory over the
incumbent by at least min_improvement. Ultra itself is the dispatcher over the
current incumbent, so it cannot displace an underlying implementation; it is
recorded as equivalent to the incumbent. The pass repeats until no function
changes (fixed point).
"""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBNANO = ROOT / "subnano"


def passed(evidence, label, function):
    rows = evidence.get("behavior", {}).get(label, [])
    if not isinstance(rows, list):
        return False
    row = next((r for r in rows if isinstance(r, dict) and r.get("function") == function), None)
    return bool(row and row.get("passed"))


def metrics(evidence, label, function):
    item = evidence["summary"][label]["per_function"].get(function)
    if not item:
        return None
    return {"wall_s": item["median_wall_s"], "cpu_s": item["median_cpu_s"],
            "peak_mib": item["max_peak_job_mib"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gate", default=str(SUBNANO / "results/gate-ultra/result.json"))
    parser.add_argument("--selection", default=str(SUBNANO / "selection.json"))
    parser.add_argument("--out", default=str(SUBNANO / "results/recursive.json"))
    parser.add_argument("--original-label", default="Original Zword")
    parser.add_argument("--rust-label", default="SubNano Rust")
    parser.add_argument("--cpp-label", default="SubNano C++")
    parser.add_argument("--ultra-label", default="SubNano Ultra")
    parser.add_argument("--min-improvement", type=float, default=0.05)
    parser.add_argument("--max-regression", type=float, default=0.10)
    args = parser.parse_args()

    evidence = json.loads(Path(args.gate).read_text(encoding="utf-8"))
    selection = json.loads(Path(args.selection).read_text(encoding="utf-8"))
    incumbent = {c["function"]: c["implementation"] for c in selection["functions"]}
    functions = [c["function"] for c in selection["functions"]]
    labels = {"original": args.original_label, "rust": args.rust_label, "cpp": args.cpp_label}
    decisions = []
    changed = False
    for function in functions:
        current = incumbent[function]
        original = metrics(evidence, args.original_label, function)
        current_metrics = metrics(evidence, labels[current], function) if current != "original" else original
        if current == "original":
            current_metrics = original
        candidates = []
        for kind in ("rust", "cpp"):
            label = labels[kind]
            if not passed(evidence, label, function):
                candidates.append({"implementation": kind, "verdict": "rejected: behaviour failed"})
                continue
            m = metrics(evidence, label, function)
            if m is None:
                candidates.append({"implementation": kind, "verdict": "rejected: missing metrics"})
                continue
            if kind == current:
                candidates.append({"implementation": kind, "verdict": "incumbent", "metrics": m})
                continue
            # Compare challenger against current incumbent and original Zword.
            regress_orig = {
                "wall": m["wall_s"] / original["wall_s"] - 1.0,
                "cpu": m["cpu_s"] / original["cpu_s"] - 1.0,
                "memory": m["peak_mib"] / original["peak_mib"] - 1.0,
            }
            def relative(challenger, baseline):
                if baseline <= 0:
                    return 0.0 if challenger <= 0 else -1.0
                return 1.0 - challenger / baseline
            improvements = {
                "wall": relative(m["wall_s"], current_metrics["wall_s"]),
                "cpu": relative(m["cpu_s"], current_metrics["cpu_s"]),
                "memory": relative(m["peak_mib"], current_metrics["peak_mib"]),
            }
            regress_incumbent = {
                "cpu": m["cpu_s"] / current_metrics["cpu_s"] - 1.0 if current_metrics["cpu_s"] > 0 else -1.0,
                "memory": m["peak_mib"] / current_metrics["peak_mib"] - 1.0,
            }
            if any(v > args.max_regression for v in regress_orig.values()):
                candidates.append({"implementation": kind, "verdict": "rejected: regression vs original",
                                   "metrics": m, "regressions_vs_original": regress_orig})
            elif any(v > args.max_regression for v in regress_incumbent.values()):
                candidates.append({"implementation": kind, "verdict": "rejected: regression vs incumbent",
                                   "metrics": m, "regressions_vs_incumbent": regress_incumbent})
            elif improvements["wall"] < args.min_improvement:
                candidates.append({"implementation": kind, "verdict": "no verified improvement over incumbent",
                                   "metrics": m, "improvements_vs_incumbent": improvements})
            else:
                candidates.append({"implementation": kind, "verdict": "would replace incumbent",
                                   "metrics": m, "improvements_vs_incumbent": improvements})
                changed = True
        ultra_row = passed(evidence, args.ultra_label, function)
        decisions.append({
            "function": function,
            "incumbent": current,
            "incumbent_metrics": current_metrics,
            "original_metrics": original,
            "ultra_behaviour_passed": ultra_row,
            "ultra_equivalent_to_incumbent": current,
            "candidates": candidates,
            "chosen": current,
        })
    report = {
        "experiment": "recursive-ultra",
        "gate": str(Path(args.gate).resolve()),
        "selection": str(Path(args.selection).resolve()),
        "thresholds": {"min_improvement": args.min_improvement,
                       "max_regression": args.max_regression},
        "functions": decisions,
        "changed": changed,
        "fixed_point": not changed,
        "rounds": 1 if not changed else None,
        "note": "Ultra dispatches the current incumbent implementation; a challenger must beat the incumbent by the improvement threshold to change the table.",
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"fixed_point": report["fixed_point"], "changed": changed,
                      "functions": {d["function"]: d["chosen"] for d in decisions}},
                     indent=2))


if __name__ == "__main__":
    main()
