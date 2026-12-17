"""Compare inspect to GNU readelf and pinned Zword source contracts on own binaries."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import unittest

CLI = Path(sys.argv.pop(1)).resolve()


class ElfTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)

    def invoke(self, name, *args):
        return sp.run([CLI, 'inspect', name, *args], cwd=self.root, capture_output=True,
                      timeout=10, text=True, encoding='utf-8')

    def check_build(self, flags, name):
        source = 'int values[4096]; int main(void) { return values[0]; }'
        sp.run(['gcc', '-x', 'c', '-', *flags, '-o', name], cwd=self.root,
               input=source, text=True, check=True)
        reference = sp.check_output(['readelf', '-W', '-h', '-l', name], cwd=self.root,
                                    env=dict(os.environ, LC_ALL='C'), text=True)
        rows = []
        index = 0
        for line in reference.splitlines():
            if 'Entry point address:' in line:
                entry = int(line.split()[-1], 16)
            if re.match(r'^\s+\S+\s+(?:0x[0-9a-f]+\s+){5}', line):
                fields = line.split()
                if fields[0] == 'LOAD':
                    mode = ''.join(fields[6:-1])
                    rows.append(dict(name=f'LOAD_{index}', address=hex(int(fields[2],16)),
                                     file_offset=int(fields[1],16), file_size=int(fields[4],16),
                                     memory_size=int(fields[5],16), readable='R' in mode,
                                     writable='W' in mode, executable='E' in mode))
                index += 1
        if '-c' not in flags:
            self.assertGreater(len(rows), 0)
        rows.sort(key=lambda r: int(r['address'], 16))
        for offset,limit in ((0,100),(1,1),(0,0),(len(rows),2),(10000,1000)):
            args = [] if (offset,limit)==(0,100) else ['--limit',str(limit),'--offset',str(offset)]
            result = self.invoke(name, *args)
            self.assertEqual(result.returncode,0,result.stderr)
            end = min(offset+limit,len(rows))
            expected = dict(path=name,size=(self.root/name).stat().st_size,kind='elf',
                            image=dict(format='elf',architecture='x86_64',entry=hex(entry) if entry else None,
                                       segments=rows[offset:end]),
                            segments_page=dict(offset=offset,total=len(rows),next_offset=end if end<len(rows) else None))
            actual = json.loads(result.stdout)
            if '-c' in flags:
                note = actual.pop('relocatable')
                self.assertEqual(note['architecture'],'x86_64')
                self.assertEqual(note['status'],'laid_out_on_analysis')
                self.assertIn('relocatable ELF object (ET_REL)', note['message'])
            self.assertEqual(actual,expected)
        self.assertNotEqual(self.invoke(name,'--limit','1001').returncode,0)

    def test_pie(self):
        self.check_build(['-fPIE','-pie'],'pié')

    def test_exec(self):
        self.check_build(['-no-pie'],'classic')

    def test_shared(self):
        self.check_build(['-shared','-fPIC'],'sample.so')

    def test_object(self):
        self.check_build(['-c'],'sample.o')

    def test_i386(self):
        sp.run(['gcc', '-m32', '-c', '-x', 'c', '-', '-o', 'i386.o'], cwd=self.root,
               input='int value;', text=True, check=True)
        result = self.invoke('i386.o')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['image'], dict(format='elf',architecture='i386',entry=None,segments=[]))
        self.assertEqual(data['relocatable']['status'], 'unsupported')

    def test_short_header(self):
        (self.root/'short').write_bytes(b'\x7fELF')
        p = self.invoke('short')
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout),dict(kind='elf',path='short',size=4,
                         image_status=dict(status='unsupported', reason='native image headers could not be parsed: ELF header is truncated')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
