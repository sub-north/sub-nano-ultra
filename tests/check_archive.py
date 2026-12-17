"""Read all pages of a local ZIP32 with Ultra. No archive members are extracted."""
import argparse
import json
from pathlib import Path
import subprocess
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=Path)
parser.add_argument("archive", type=Path)
args = parser.parse_args()
with zipfile.ZipFile(args.archive) as z:
    expected = z.infolist()
    start = z.start_dir
offset = pages = 0
while True:
    result = subprocess.run([str(args.binary.resolve()), "inspect", str(args.archive),
                             "--offset", str(offset), "--limit", "500"], capture_output=True,
                            timeout=30, check=True)
    page = json.loads(result.stdout)["archive"]
    pages += 1
    if page["offset"] != offset or page["total_entries"] != len(expected):
        raise RuntimeError("incorrect offset or total count")
    for row in page["entries"]:
        member = expected[offset]
        name = member.filename.encode("utf-8")
        metadata = {"index": offset, "name": member.filename, "size": member.file_size,
                    "compressed_size": member.compress_size, "is_directory": member.is_dir(),
                    "headers": {"local_header_offset": member.header_offset,
                                "central_directory_offset": start, "flags": member.flag_bits,
                                "compression_method": member.compress_type,
                                "declared_crc32": member.CRC}}
        if metadata != row:
            raise RuntimeError(f"ZIP metadata mismatch at index {offset}")
        offset += 1
        start += 46 + len(name) + len(member.extra) + len(member.comment)
    if not page["has_more"]:
        if page["next_offset"] is not None or offset != len(expected):
            raise RuntimeError("premature end of directory")
        break
    if page["next_offset"] != offset or not page["entries"]:
        raise RuntimeError("cursor did not advance")
print(f"ZIP32 metadata matched Python zipfile: {offset} directory records across {pages} pages")
