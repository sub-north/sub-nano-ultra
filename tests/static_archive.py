"""Check public CLI ar metadata. Optional donor cases adapt Zword's Apache-2.0
tests/relocatable_objects.rs ar_archives_list_members_and_import_libraries_list_imports.
No test input is executed, extracted or included in this source tree.
"""
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

EXE = Path(sys.argv.pop(1)).resolve()
DONOR = Path(sys.argv.pop(1)).resolve() if len(sys.argv)>1 and not sys.argv[1].startswith("Ar.") else None


def inspect(path, *args):
    return json.loads(sp.check_output([EXE,'inspect',path,*args],timeout=10))


def member(field, payload):
    header = f'{field:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(payload):<10}`\n'
    return header.encode()+payload+b'\n'*(len(payload)%2)


class Ar(unittest.TestCase):
    def test_pages(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'plain.a'
            path.write_bytes(b'!<arch>\n'+member('short/',b'odd')+
                             member('//',b'a long name for a text file.txt/\n')+
                             member('/0',b'test'))
            page = inspect(path,'--offset','1','--limit','1')['ar_archive']
            self.assertEqual(page['members'][0]['role'],'long_names')
            self.assertEqual(page['next_offset'],2)
            page = inspect(path,'--offset','2')['ar_archive']
            self.assertEqual(page['members'][0]['name'],'a long name for a text file.txt')
            self.assertEqual(page['total_members'],3)
            self.assertEqual(page['variant'],'gnu')
            self.assertIsNone(page['next_offset'])
            page = inspect(path,'--limit','0')['ar_archive']
            self.assertEqual(page['members'],[])
            self.assertTrue(page['has_more'])
            self.assertIsNone(page['next_offset'])
            path.write_bytes(b'!<arch>\n'+member('#1/9',b'hello.txtabc'))
            page = inspect(path)['ar_archive']
            self.assertEqual(page['variant'],'bsd')
            self.assertEqual(page['members'][0]['size'],3)
            self.assertEqual(page['members'][0]['data_offset'],77)
            path.write_bytes(b'!<thin>\n')
            self.assertEqual(inspect(path)['image_status']['status'],'unsupported')

    @unittest.skipUnless(DONOR,'supply the original donor fixture directory')
    def test_pinned_archives(self):
        lib = DONOR/'libdemo.a'
        page = inspect(lib)['ar_archive']
        objs = [m for m in page['members'] if m['role']=='elf_object']
        self.assertEqual([(m['name'],m['size']) for m in objs],
                         [('demo-x86_64.o',2744),('module-x86_64.o',2120)])
        start = objs[0]['data_offset']
        self.assertEqual(lib.read_bytes()[start:start+objs[0]['size']],(DONOR/'demo-x86_64.o').read_bytes())
        page = inspect(DONOR/'libdemo-coff.a')['ar_archive']
        self.assertTrue(any(m['name']=='demo-mingw-x86_64.obj' and m['size']==1834
                            and m['role']=='coff_object' for m in page['members']))
        path = DONOR/'demo-import.lib'
        page = inspect(path)['ar_archive']
        self.assertEqual(page['variant'],'msvc')
        self.assertEqual(page['import_members'],4)
        self.assertEqual([(f['symbol'],f['dll'],f['kind']) for f in
            (m['import'] for m in page['members'] if 'import' in m)],
            [(name,'demo.dll',kind) for name,kind in [('add_scaled','code'),('apply','code'),
              ('greeting','code'),('shared_total','data')]])
        first=inspect(path,'--limit','2')['ar_archive']
        self.assertEqual((len(first['members']),first['next_offset']),(2,2))

if __name__=='__main__':
    unittest.main(verbosity=2)
