"""Run the existing Windows recompile gate without pretending to have a donor."""
import importlib.util
from pathlib import Path
import json
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gate", root / "benchmarks/windows-x64-pe/gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
binary = Path(sys.argv[1]).resolve()
out = Path(tempfile.mkdtemp(prefix="ultra-native-test-"))
gate.DEFAULT_STORE_ROOT = out / "store"
gate.DEFAULT_STORE_ROOT.mkdir()
vc = gate.find_vcvars()
fixture = gate.compile_fixture(vc, out / "fixture")
rows, texts = gate.check_behavior(vc, fixture, binary, out, out / "work")
print("Native fixture equivalence, NOT an upstream binary comparison.", binary.name)
print(json.dumps(rows, indent=2))
if set(texts) != set(gate.TARGETS) or len(rows) != len(gate.TARGETS) or not all(r["passed"] for r in rows):
    sys.exit(1)
