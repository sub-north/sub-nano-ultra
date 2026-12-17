"""Evidence shared by the first selection and subsequent re-ranking."""
import math
import re


def functions(evidence, label):
    names = set()
    for row in evidence["behavior"][label]:
        name = row["function"]
        if not re.fullmatch("[A-Za-z_][A-Za-z0-9_]*", name) or name in names:
            raise ValueError("invalid or duplicate function name")
        if row.get("passed") is not True:
            raise ValueError(f"{label} failed behaviour on {name}")
        names.add(name)
    if not names or set(evidence["summary"][label]["per_function"]) != names:
        raise ValueError(f"incomplete {label} evidence")
    return names


def candidate_metrics(summary, label, function):
    item = summary.get(label, {}).get("per_function", {}).get(function)
    if not item:
        return None
    result = dict(wall_s=item.get("median_wall_s"), cpu_s=item.get("median_cpu_s"),
                  peak_mib=item.get("max_peak_job_mib"))
    for key, value in result.items():
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            return None
        if value == 0 and key != "cpu_s":
            return None
    return result


def improvements(candidate, baseline):
    # CPU samples may be below the clock's resolution. Never reward 0 / 0.
    if baseline["cpu_s"] == 0 and candidate["cpu_s"] > 0:
        return None
    return {metric: 1.0 - candidate[key] / baseline[key] if baseline[key] else 0.0
            for metric, key in (("wall", "wall_s"), ("cpu", "cpu_s"), ("memory", "peak_mib"))}


def thresholds(args):
    if not 0 < args.min_improvement <= 1 or not 0 <= args.max_regression <= 1:
        raise ValueError("invalid selection thresholds")
