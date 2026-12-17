"""Compare actual GNU Bash/Git ELF and packaged zlib ar metadata to GNU tools."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

cli = Path(sys.argv[1]).resolve()
cases = []
def output(*args):
    return subprocess.check_output(args, timeout=20, text=True, env={**os.environ, "LC_ALL":"C"})
def inspect(path, offset, limit):
    return json.loads(output(cli, "inspect", path, "--offset", str(offset), "--limit", str(limit)))
for path in map(Path, ("/usr/bin/bash", "/usr/bin/git")):
    oracle = output("readelf", "-W", "-h", "-l", path)
    entry = hex(int(re.search(r"Entry point address:\s+(\S+)", oracle)[1],16))
    rows = []
    index = 0
    for line in oracle.splitlines():
        if re.match(r"^\s+\S+\s+(?:0x[0-9a-f]+\s+){5}", line):
            f = line.split()
            if f[0] == "LOAD":
                flags="".join(f[6:-1])
                rows.append(dict(name=f"LOAD_{index}", address=hex(int(f[2],16)),
                           file_offset=int(f[1],16), file_size=int(f[4],16), memory_size=int(f[5],16),
                           readable="R" in flags, writable="W" in flags, executable="E" in flags))
            index+=1
    rows.sort(key=lambda row:int(row["address"],16))
    for offset,row in enumerate(rows):
        got=inspect(path,offset,1)
        assert got["image"]["entry"] == entry and got["image"]["architecture"] == "x86_64"
        assert got["image"]["segments"] == [row]
        assert got["segments_page"] == dict(offset=offset,total=len(rows),next_offset=offset+1 if offset+1<len(rows) else None)
    cases.append(dict(artifact=path.name,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                      entry=entry,load_records=len(rows),oracle="GNU readelf"))
path=Path("/usr/lib/x86_64-linux-gnu/libz.a")
expected=output("ar","t",path).splitlines()
actual=[]
offset=0
while offset is not None:
    a=inspect(path,offset,2)["ar_archive"]
    actual.extend(member["name"] for member in a["members"])
    offset=a["next_offset"]
assert actual == ["/", *expected], (actual, expected)
cases.append(dict(artifact="libz.a",sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                  named_members=len(expected),symbol_table_rows=1,oracle="GNU ar t"))
print(json.dumps(cases,indent=2))
