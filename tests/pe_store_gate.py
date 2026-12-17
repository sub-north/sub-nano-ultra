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
    root.joinpath("base.s").write_text(".text\n.globl sum\nsum:\n  mov %ecx,%eax\n  add %edx,%eax\n  ret\n  int3\n")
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
    store = root / 'store'
    obj = store / "objects" / digest[:2] / digest
    importer=Path(sys.argv[2]).resolve()
    (root/'fixture.dll').write_bytes(data)
    def capture():
        assert sp.check_output([importer,root],text=True).strip()==digest
    capture()
    canonical=obj/'input.bin'
    assert canonical.read_bytes()==data and canonical.stat().st_mode&0o777==0o400
    before=canonical.stat()
    capture()
    assert canonical.stat().st_ino==before.st_ino and canonical.stat().st_mtime_ns==before.st_mtime_ns
    canonical.chmod(0o600)
    canonical.write_bytes(b'wrong canonical')
    capture()
    assert canonical.read_bytes()==b'wrong canonical'
    repairs=list(obj.glob('input-*.bin'))
    assert len(repairs)==1 and repairs[0].read_bytes()==data and repairs[0].stat().st_mode&0o777==0o400
    capture()
    assert list(obj.glob('input-*.bin'))==repairs
    print("Native capture: clean publish, same-inode reuse and no-overwrite repair passed")
    rows, offset = [], 0
    while offset is not None:
        page = json.loads(sp.check_output([gate, store, digest, str(offset), "1"]))
        assert page["offset"] == offset and page["limit"] == 1 and page["status"] == "complete"
        rows.extend(page["records"])
        assert page["next_offset"] is None or page["next_offset"] > offset
        offset = page["next_offset"]
    assert len(rows) == 4, rows
    assert [r["name"]["text"] if r["name"] else None for r in rows] == ["forward","sum","sum_alias",None]
    assert rows[0]["forwarder"]["text"] == "other.destination"
    assert rows[1]["target_rva"] == rows[2]["target_rva"] == rows[3]["target_rva"]
    repairs[0].unlink()
    (root/'fixture.dll').rename(root/'owned.dll')
    (root/'fixture.dll').symlink_to(root/'owned.dll')
    blocked=sp.run([importer,root],capture_output=True)
    assert blocked.returncode!=0 and not blocked.stdout and not list(obj.glob('input-*.bin'))
    proc = sp.run([gate,store,digest,"0","1"],capture_output=True,check=False)
    assert proc.returncode != 0 and not proc.stdout
    print("Integrated held snapshot → SHA-256 → PE records → four JSON pages: PASS")
