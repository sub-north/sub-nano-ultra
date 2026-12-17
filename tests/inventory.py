"""Compare the pinned donor source inventory with Ultra; never run donor binaries."""
from collections import Counter
from pathlib import Path
from zipfile import ZipFile
import argparse
import hashlib
import json
import re

PIN = "040294e8375aab4d4be514089206d5dd5930eb51"
SHA256 = "2c84477b448272052053b696be3d170feb1383fd5710e46195ac0ce46314deb0"
parser = argparse.ArgumentParser()
parser.add_argument("archive", type=Path)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
if hashlib.sha256(args.archive.read_bytes()).hexdigest() != SHA256:
    parser.error("not the pinned source archive")
with ZipFile(args.archive) as z:
    if z.comment.decode() != PIN:
        parser.error("donor archive commit changed")
    files = [p for p in z.namelist() if not p.endswith("/")]
    modules = [p for p in files if p.startswith("src/") and p.endswith(".rs")]
    source = z.read("src/main.rs").decode()
    block = source.split("enum Command {", 1)[1].split("\n}", 1)[0]
    names = re.findall(r"^    ([A-Z][A-Za-z0-9_]+)\b", block, re.MULTILINE)
    if names.count("Decompile") != 1 or len(names) != len(set(names)):
        parser.error("command enum parsing needs review")
    status = {n: "partial" if n in ("Inspect", "Decompile") else "not exposed" for n in names}
    summary = {"archive_commit": PIN, "archive_sha256": SHA256,
               "donor_files": len(files), "src_rust_files": len(modules),
               "source_command_variants": len(names), "status": dict(Counter(status.values())),
               "full_commands_verified": 0, "execution_path_coverage": None,
               "note": "Static source counts, not runtime coverage or donor performance. "
                       "Includes cfg variants. Decompile: named AMD64 PE export text only. Inspect: ZIP32, static ar and ELF metadata subsets only."}
    args.out.write_text(json.dumps({"summary": summary, "commands": status,
                                   "src_rust_inventory": sorted(modules)}, indent=2)+"\n")
    print(json.dumps(summary, indent=2))
