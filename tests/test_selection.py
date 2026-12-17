"""Exercise the public selector and recursive CLI without editing the checkout."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Selection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.code = self.root / "subnano"
        (self.code / "cpp").mkdir(parents=True)
        for script in (ROOT / "subnano").glob("*.py"):
            shutil.copy(script, self.code)
        self.gate = json.loads((ROOT / "results/gate-ultra/result.json").read_bytes())
        self.selection = json.loads((ROOT / "subnano/selection.json").read_bytes())

    def cli(self, script="recursive", success=True):
        (self.root / "gate.json").write_text(json.dumps(self.gate))
        (self.code / "selection.json").write_text(json.dumps(self.selection))
        r = subprocess.run([sys.executable, str(self.code / (script+".py")),
                            "--gate", "gate.json", "--out", "report.json"],
                           cwd=self.root, capture_output=True, text=True, timeout=10)
        if not success:
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertFalse((self.root / "report.json").exists())
            return
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads((self.root / "report.json").read_bytes())

    def test_archived_gate(self):
        result = self.cli()
        self.assertTrue(result["fixed_point"])
        self.assertFalse(result["changed"])
        self.assertEqual(len(result["functions"]), 6)

    def test_challenger_applied_then_verified(self):
        current = self.gate["summary"]["SubNano Rust"]["per_function"]["zAdd"]
        alt = self.gate["summary"]["SubNano C++"]["per_function"]["zAdd"]
        alt.update(current)
        alt["median_wall_s"] *= 0.5
        result = self.cli()
        self.assertTrue(result["changed"])
        self.assertTrue(result["fixed_point"])
        self.assertEqual(result["rounds"], 2)
        self.assertEqual(next(r["chosen"] for r in result["functions"]
                              if r["function"] == "zAdd"), "cpp")
        self.assertTrue(result["requires_revalidation"])

    def test_failed_dispatcher_is_not_a_fixed_point(self):
        self.gate["behavior"]["SubNano Ultra"][0]["passed"] = False
        self.cli(success=False)

    def test_missing_incumbent_is_not_a_fixed_point(self):
        self.selection["functions"].pop()
        self.cli(success=False)

    def test_zero_cpu_is_not_improvement(self):
        for label in self.gate["summary"]:
            self.gate["summary"][label]["per_function"]["zAdd"]["median_cpu_s"] = 0
        self.cli("select")
        self.cli()

    def test_failed_candidates_cannot_generate_runtime_fallback(self):
        for label in ("SubNano Rust", "SubNano C++"):
            self.gate["behavior"][label][0]["passed"] = False
        self.cli("select", success=False)
        self.assertFalse((self.code/"cpp/selection_table.inc").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
