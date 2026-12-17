"""Compare the internal Windows snapshot/PE metadata gate with the known MSVC fixture."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

exe, capture_exe, source, *expected = sys.argv[1:]
dll = Path(source).read_bytes()
digest = hashlib.sha256(dll).hexdigest()
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    (root/'fixture.dll').write_bytes(dll)
    store=root/'capture-store'
    obj=store/'objects'/digest[:2]/digest
    canonical=obj/'input.bin'
    def capture():
        report = sp.check_output([capture_exe,root],text=True).strip()
        assert report == digest
    capture()
    assert canonical.read_bytes()==dll and not canonical.stat().st_mode&0o200
    before=canonical.stat()
    capture()
    assert canonical.stat().st_ino==before.st_ino and canonical.stat().st_mtime_ns==before.st_mtime_ns
    canonical.chmod(0o600)
    canonical.write_bytes(b"wrong canonical")
    capture()
    repairs=list(obj.glob('input-*.bin'))
    assert canonical.read_bytes()==b"wrong canonical"
    assert len(repairs)==1 and repairs[0].read_bytes()==dll and not repairs[0].stat().st_mode&0o200
    capture()
    assert list(obj.glob('input-*.bin'))==repairs
    with tempfile.TemporaryDirectory() as outer:
        joint=Path(outer)/'junction'
        sp.run(['cmd.exe','/c','mklink','/J',str(joint),str(root)],check=True)
        try:
            denied=sp.run([capture_exe,joint],capture_output=True,text=True)
            assert denied.returncode and not denied.stdout
            assert "snapshot must be a plain disk entry" in denied.stderr
        finally:
            joint.rmdir()
    assert not list(obj.glob('.pending-*'))
    alternate=repairs[0]
    print("Windows native capture: owner-only, clean, reuse, repair and junction checks passed")
    def read(offset, limit):
        return json.loads(sp.check_output([exe,store,digest,str(offset),str(limit)]))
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
    alternate.chmod(0o600)
    alternate.write_bytes(b"wrong alternate")
    assert read(0,256) == full
    canonical.write_bytes(b"wrong canonical")
    failed = sp.run([exe,store,digest,"0","1"],capture_output=True)
    assert failed.returncode != 0 and not failed.stdout
    print(f"MSVC fixture: {len(rows)}/{len(expected)} export records, canonical/repair SHA binding, identical one-row pages")
