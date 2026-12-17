"""Re-rank fixed evidence until no native challenger improves wall time.

A changed proposal is not a verified binary: rebuild and re-run the four-way gate.
"""
from evidence import candidate_metrics, functions, improvements, thresholds, write_selection
import argparse
import json
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBNANO = ROOT / "subnano"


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
    parser.add_argument("--stage-proposal", action="store_true",
                        help="Stage a changed map for the pipeline to rebuild; no new gate implied")
    args = parser.parse_args()

    evidence = json.loads(Path(args.gate).read_text(encoding="utf-8"))
    selection = json.loads(Path(args.selection).read_text(encoding="utf-8"))
    incumbent = {c["function"]: c["implementation"] for c in selection["functions"]}
    names = [c["function"] for c in selection["functions"]]
    labels = {"original": args.original_label, "rust": args.rust_label, "cpp": args.cpp_label}
    thresholds(args)
    required = functions(evidence, args.original_label)
    if len(incumbent) != len(names) or set(names) != required:
        parser.error("selection must cover the original gate exactly once")
    if functions(evidence, args.ultra_label) != required or evidence.get("passed") is not True:
        parser.error("four-way gate is incomplete or failed")
    for label in (args.rust_label, args.cpp_label):
        if functions(evidence, label) != required:
            parser.error("candidate coverage does not match gate")

    history = []
    initial = incumbent.copy()
    for _ in range(len(labels)):
        decisions = []
        for name in names:
            current = incumbent[name]
            metrics = {key: candidate_metrics(evidence["summary"], label, name)
                       for key, label in labels.items()}
            if current not in ("rust", "cpp") or not all(metrics.values()):
                parser.error(f"{name}: missing native incumbent or valid metrics")
            other = "cpp" if current == "rust" else "rust"
            gains = improvements(metrics[other], metrics[current])
            baseline = improvements(metrics[other], metrics["original"])
            if gains is None or baseline is None:
                reason = "positive CPU vs zero baseline"
            elif min(*gains.values(), *baseline.values()) < -args.max_regression - 1e-12:
                reason = "regression"
            elif max(baseline.values()) + 1e-12 < args.min_improvement:
                reason = "insufficient improvement over original"
            elif gains["wall"] + 1e-12 < args.min_improvement or gains["wall"] <= 0:
                reason = "insufficient wall improvement"
            else:
                reason = "qualified"
                incumbent[name] = other
            decisions.append({"function": name, "incumbent": current, "chosen": incumbent[name],
                              "challenger": other, "verdict": reason, "metrics": metrics,
                              "improvements_vs_incumbent": gains, "improvements_vs_original": baseline})
        history.append(decisions)
        if all(row["incumbent"] == row["chosen"] for row in decisions):
            break
    else:
        parser.error("selection did not converge")
    changed = incumbent != initial
    report = {
        "experiment": "recursive-ultra",
        "gate": str(Path(args.gate).resolve()),
        "selection": str(Path(args.selection).resolve()),
        "thresholds": {"min_improvement": args.min_improvement,
                       "max_regression": args.max_regression},
        "functions": decisions, "history": history, "changed": changed,
        "fixed_point": True, "rounds": len(history), "requires_revalidation": changed,
        "note": "Finite re-ranking of the measured candidates only. No fresh measurements.",
    }
    if changed and args.stage_proposal:
        choices = [{"function": row["function"], "implementation": row["chosen"],
                    "metrics": row["metrics"][row["chosen"]],
                    "original_metrics": row["metrics"]["original"],
                    "reason": "recursive evidence selection"} for row in decisions]
        proposed = dict(selection, functions=choices, labels=labels,
                        gate=str(Path(args.gate).resolve()), thresholds=report["thresholds"],
                        gate_sha256=hashlib.sha256(Path(args.gate).read_bytes()).hexdigest(),
                        counts={k: sum(v == k for v in incumbent.values()) for k in labels})
        write_selection(proposed, Path(args.selection), SUBNANO / "cpp/selection_table.inc")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"fixed_point": report["fixed_point"], "changed": changed,
                      "functions": {d["function"]: d["chosen"] for d in decisions}},
                     indent=2))


if __name__ == "__main__":
    main()
