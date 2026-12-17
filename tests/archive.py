"""Exercise the native ZIP listing against Python's independent central-directory reader."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

EXE = Path(sys.argv.pop(1)).resolve()


class Archive(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def check(self, name, offset, limit):
        path = self.root / name
        with zipfile.ZipFile(path) as archive:
            all_rows = archive.infolist()
            directory_offset = archive.start_dir
            expected = []
            for index, item in enumerate(all_rows):
                encoded = item.filename.encode('utf-8')
                if offset <= index < offset + limit:
                    expected.append(dict(index=index,name=item.filename,size=item.file_size,
                        compressed_size=item.compress_size,is_directory=item.is_dir(),
                        headers=dict(local_header_offset=item.header_offset,
                            central_directory_offset=directory_offset,flags=item.flag_bits,
                            compression_method=item.compress_type,declared_crc32=item.CRC)))
                directory_offset += 46 + len(encoded) + len(item.extra) + len(item.comment)
        p = subprocess.run([EXE,'inspect',name,'--offset',str(offset),'--limit',str(limit)],
                           capture_output=True,timeout=12,cwd=self.root)
        self.assertEqual(p.returncode,0,p.stderr)
        end = min(len(all_rows),offset+limit)
        more = end < len(all_rows)
        self.assertEqual(json.loads(p.stdout),dict(path=name,kind='zip',size=path.stat().st_size,
            archive=dict(entries=expected,offset=offset,total_entries=len(all_rows),has_more=more,
                         next_offset=end if limit and more else None)))

    def test_listing(self):
        with zipfile.ZipFile(self.root/'samples.zip','w') as z:
            z.writestr('folder/',b'')
            z.writestr('folder/é┤.txt','payload',compress_type=zipfile.ZIP_DEFLATED)
            z.writestr('quotes"\n.txt',b'stored')
            z.comment=b'archive notes'
        for offset,limit in ((0,3),(1,1),(2,1000),(0,0),(7,9)):
            self.check('samples.zip',offset,limit)

    def test_empty(self):
        with zipfile.ZipFile(self.root/'empty.zip','w'):
            pass
        self.check('empty.zip',0,100)

    def test_errors(self):
        (self.root/'other.txt').write_text('plain text')
        for flags in ([],['--limit','1001'],['--offset','-1']):
            p=subprocess.run([EXE,'inspect','other.txt',*flags],capture_output=True,timeout=5,cwd=self.root)
            self.assertGreater(p.returncode,0)
            self.assertFalse(p.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
