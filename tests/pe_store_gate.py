"""Private end-to-end harness, not a production CLI or a stock oracle."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import tempfile
import sys

gate = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    # Small AMD64 PE/Win64 ABI function with explicit INT3 end padding.\n    root.joinpath("base.s").write_text(".text\\n.globl sum\\nsum:\\n  mov %ecx,%eax\\n  add %edx,%eax\\n  ret\\n  int3\\n")
    root.joinpath("base.def").write_text(
        "EXPORTS\nsum\nsum_alias=sum\nordinal_only=sum @7 NONAME\nforward=other.destination\n"
    )
    for line in (
        "as --64 base.s -o base.o",
        "objcopy -R .comment -O pe-x86-64 base.o base.obj",
        "ld -mi386pep --dll --entry sum base.obj base.def -o base.dll",
    ):
        sp.run(line.split(), cwd=root, check=True)
    data = root.joinpath("base.dll").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    obj = root / "objects" / digest[:2] / digest
    obj.mkdir(parents=True)
    obj.joinpath("input.bin").write_bytes(b"not the snapshot")
    obj.joinpath("input-repair.bin").write_bytes(data)
    rows, offset = [], 0
    while offset is not None:
        page = json.loads(sp.check_output([gate, root, digest, str(offset), "1"]))
        assert page["offset"] == offset and page["limit"] == 1 and page["status"] == "complete"
        rows.extend(page["records"])
        assert page["next_offset"] is None or page["next_offset"] > offset
        offset = page["next_offset"]
    assert len(rows) == 4, rows
    assert [r["name"]["text"] if r["name"] else None for r in rows] == ["forward","sum","sum_alias",None]
    assert rows[0]["forwarder"]["text"] == "other.destination"
    assert rows[1]["target_rva"] == rows[2]["target_rva"] == rows[3]["target_rva"]
    obj.joinpath("input-repair.bin").unlink()
    proc = sp.run([gate,root,digest,"0","1"],capture_output=True,check=False)
    assert proc.returncode != 0 and not proc.stdout
    print("Integrated held snapshot → SHA-256 → PE records → four JSON pages: PASS")
