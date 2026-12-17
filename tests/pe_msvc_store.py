"""Compare the internal Windows snapshot/PE metadata gate with the known MSVC fixture."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

exe, source, *expected = sys.argv[1:]
dll = Path(source).read_bytes()
digest = hashlib.sha256(dll).hexdigest()
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    obj = root / "objects" / digest[:2] / digest
    obj.mkdir(parents=True)
    canonical = obj / "input.bin"
    alternate = obj / "input-repair.bin"
    canonical.write_bytes(b"wrong digest")
    alternate.write_bytes(dll)
    def read(offset, limit):
        return json.loads(sp.check_output([exe,root,digest,str(offset),str(limit)]))
    full = read(0,256)
    assert full["status"] == "complete" and full["diagnostic"] is None
    assert full["offset"] == 0 and full["limit"] == 256 and full["next_offset"] is None
    assert sorted(row["name"]["text"] for row in full["records"]) == sorted(expected)
    rows, offset = [], 0
    while offset is not None:
        page = read(offset,1)
        assert page["status"] == "complete" and page["offset"] == offset and page["limit"] == 1
        assert page["next_offset"] is None or page["next_offset"] > offset
        rows.extend(page["records"])
        offset = page["next_offset"]
    assert rows == full["records"]
    canonical.write_bytes(dll)
    alternate.write_bytes(b"wrong alternate")
    assert read(0,256) == full
    canonical.write_bytes(b"wrong canonical")
    failed = sp.run([exe,root,digest,"0","1"],capture_output=True)
    assert failed.returncode != 0 and not failed.stdout
    print(f"MSVC fixture: {len(rows)}/{len(expected)} export records, canonical/repair SHA binding, identical one-row pages")
