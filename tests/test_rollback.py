"""Control-plane tests only. Archived evidence is not a fresh compiler benchmark."""
import contextlib
import io
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class Rollback(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.code = self.root / "subnano"
        self.code.mkdir()
        for file in (ROOT / "subnano").glob("*.py"):
            shutil.copy(file, self.code)
        spec = importlib.util.spec_from_file_location("pipeline", self.code / "pipeline.py")
        self.pipe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.pipe)
        self.files = (self.code / "selection.json", self.code / "cpp/selection_table.inc",
                      self.code / "bin/subnano-ultra.exe")
        for target in self.files:
            target.parent.mkdir(exist_ok=True)
            if target.suffix == ".exe":
                target.write_bytes(b"previous binary (control-plane test only)")
            else:
                shutil.copyfile(ROOT / target.relative_to(self.root), target)
        self.original = [path.read_bytes() for path in self.files]
        self.retries = 0
        self.hybrid_builds = 0

    def verify(self, fail_build, improve=False, cycle=False):
        def run(argv, check=True):
            if argv[1].endswith("build.py"):
                if "--only" in argv:
                    self.hybrid_builds += 1
                    self.files[2].write_bytes(b"new binary (control-plane test only)")
                    if fail_build:
                        raise SystemExit(1)
                return 0
            if argv[1].endswith("gate.py"):
                folder = Path(argv[argv.index("--out")+1])
                folder.mkdir(exist_ok=True)
                if folder.name == "gate-ultra" and not improve:
                    return 1
                if folder.name.startswith("rollback-gate-"):
                    self.retries += 1
                    self.assert_restored()
                source = "gate-rust-cpp" if folder.name == "gate-rust-cpp" else "gate-ultra"
                gate = json.loads((ROOT/"results"/source/"result.json").read_text())
                if improve and source == "gate-ultra":
                    a = gate["summary"]["SubNano Rust"]["per_function"]["zAdd"]
                    b = gate["summary"]["SubNano C++"]["per_function"]["zAdd"]
                    b.update(a)
                    b["median_wall_s"] *= 0.5
                    if cycle and self.hybrid_builds > 1:
                        a["median_wall_s"] *= 0.25
                (folder/"result.json").write_text(json.dumps(gate))
                return 0
            # Execute the real select.py and recursive.py on the copied evidence.
            return subprocess.run(argv, cwd=self.root, capture_output=True,
                                  check=check, timeout=10).returncode

        with patch.object(self.pipe, "run", run), patch.object(sys, "argv", [
                "pipeline.py", "--zword", str(self.files[2])]), patch.dict(os.environ, {"NANORUST_EXE": ""}):
            with contextlib.redirect_stdout(io.StringIO()):
                return self.pipe.main()

    def test_proposal_requires_rebuild_and_new_gate(self):
        self.assertEqual(self.verify(False, improve=True), 0)
        self.assertEqual(self.hybrid_builds, 2)
        summary = json.loads((self.code/"results/summary.json").read_text())
        self.assertEqual(summary["selected_functions"]["zAdd"], "cpp")
        self.assertEqual(summary["verification_rounds"], 2)
        self.assertTrue(summary["passed"])
        self.assertIn('{"zAdd", IMPL_CPP}', self.files[1].read_text())

    def test_cycle_restores_prior_state(self):
        with self.assertRaisesRegex(RuntimeError, "cycle"):
            self.verify(False, improve=True, cycle=True)
        self.assertEqual(self.hybrid_builds, 2)
        self.assert_restored()

    def assert_restored(self):
        self.assertEqual([path.read_bytes() for path in self.files], self.original)

    def test_build_error_restores_table_json_and_binary(self):
        with self.assertRaises(SystemExit):
            self.verify(True)
        self.assert_restored()

    def test_failed_gate_is_still_a_failure_after_successful_rollback(self):
        self.assertEqual(self.verify(False), 1)
        self.assert_restored()
        self.assertEqual(self.retries, 1)
        summary = json.loads((self.code/"results/summary.json").read_text())
        self.assertTrue(summary["rollback"])
        self.assertFalse(summary["passed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
