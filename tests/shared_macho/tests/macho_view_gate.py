"""Verified stored Mach-O byte views on fresh CI-linked fat images."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

def locate(name):
    for suffix in ('','-18','-19','-20','-17','-16'):
        found=shutil.which(name+suffix)
        if found:
            return found
    fallback=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'LLVM'/'bin'/(name+'.exe')
    if fallback.is_file():
        return fallback
    raise RuntimeError('CI LLVM tool missing: '+name)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def wrap(slices):
    # Universal envelope, containing actual compiler/linker output; independently
    # checked against exact slices rather than assuming Mach-O contents.
    out=bytearray(struct.pack('>II',0xcafebabe,len(slices))+bytes(20*len(slices)))
    exts=[]
    for n,data in enumerate(slices):
        off=(len(out)+0x3fff)&~0x3fff
        out.extend(bytes(off-len(out)))
        fields=struct.unpack_from('<III',data)
        struct.pack_into('>IIIII',out,8+20*n,fields[1],fields[2],off,len(data),14)
        exts.append((off,len(data)))
        out.extend(data)
    return bytes(out),exts

exe=Path(sys.argv[1])
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    store=root/'view-store'
    (root/'demo.c').write_text('int increment(int n){return n+1;}\n')
    clang,ld,readobj=map(locate,('clang','ld64.lld','llvm-readobj'))
    objects=[]; dylibs=[]
    for arch in ('x86_64','arm64'):
        obj=arch+'.o'; dylib=arch+'.dylib'
        sp.run([clang,'--target='+arch+'-apple-macos11','-c','demo.c','-o',obj],cwd=root,check=True)
        sp.run([ld,'-arch',arch,'-dylib','-platform_version','macos','11.0','11.0','-o',dylib,obj],cwd=root,check=True)
        headers=sp.check_output([readobj,'--file-headers',dylib],cwd=root,text=True)
        assert 'Dylib' in headers or 'DynamicLibrary' in headers or 'MH_DYLIB' in headers,headers
        objects.append((root/obj).read_bytes())
        dylibs.append((root/dylib).read_bytes())
    fat,extents=wrap(dylibs)
    if os.environ.get('ULTRA_EMIT_MACHO_FIXTURES')=='1':
        import gzip
        for arch,pair in zip(('x86_64','arm64'),zip(objects,dylibs)):
            for ext,data in zip(('o','dylib'),pair):
                print('CI_MACHO_FIXTURE',arch+'.'+ext,digest(data),base64.b64encode(gzip.compress(data,mtime=0)).decode())
    (root/'demo-universal.dylib').write_bytes(fat)
    def admit(data):
        identity=digest(data)
        directory=store/'objects'/identity[:2]/identity
        directory.mkdir(parents=True,exist_ok=True)
        path=directory/'input.bin'
        if not path.exists():
            with path.open('xb') as out:
                out.write(data)
        assert path.read_bytes()==data
        return identity
    (root/'fixture.dylib').write_bytes(fat)
    original=sp.check_output([exe,'fixture-macho-capture',root],cwd=root,text=True).strip()
    assert original==digest(fat)
    selections=[]
    def make(index):
        encoded=bytes.fromhex(sp.check_output([exe,'fixture-macho-descriptor',store,original,str(index)],text=True).strip())
        assert encoded==b'ZWMSV001'+original.encode()+struct.pack('<Q',index)
        selected=json.loads(sp.check_output([exe,'macho-slice-select',original,str(index),'--store',store],
                                            cwd=root,text=True))
        identity=digest(encoded)
        assert selected['status']=='complete' and selected['binary_id']==identity
        assert selected['size']==len(encoded) and selected['macho_slice_view']=={'parent_binary_id':original,'index':index}
        off,length=extents[index]
        assert selected['slice']['offset']==off and selected['slice']['size']==length
        assert selected['image']['entry'] is None and selected['image']['architecture']==('x86_64','aarch64')[index]
        assert selected['image']['segments'] and min(r['file_offset'] for r in selected['image']['segments'])==off
        artifact=store/'objects'/identity[:2]/identity/'input.bin'
        assert artifact.read_bytes()==encoded and not artifact.stat().st_mode&0o200
        before=artifact.stat()
        second=json.loads(sp.check_output([exe,'macho-slice-select',original,str(index),'--store',store],
                                          cwd=root,text=True))
        assert second==selected and before.st_ino==artifact.stat().st_ino and before.st_mtime_ns==artifact.stat().st_mtime_ns
        selections.append(selected)
        return identity
    def call(view,offset,limit,root_store=store):
        p=sp.run([exe,'macho-slice-bytes',view,'--store',root_store,'--offset',str(offset),'--limit',str(limit)],
                 cwd=root,capture_output=True,text=True,check=False)
        return p.returncode,json.loads(p.stdout)
    def expected(index,offset,limit):
        file,extent=extents[index]
        chunk=dylibs[index][offset:offset+limit]
        finish=offset+len(chunk)
        return dict(offset=offset,file_offset=file+offset,slice_size=extent,
                    next_offset=finish if finish<extent else None,data_base64=base64.b64encode(chunk).decode())
    views=[]
    for n,(file,extent) in enumerate(extents):
        view=make(n)
        views.append(view)
        for offset,limit in [(0,1),(0,4096),(5,3),(extent-1,65536),(extent,1)]:
            assert call(view,offset,limit)==(0,expected(n,offset,limit))
        assert call(view,extent+1,1)==(1,{'status':'error','message':'Mach-O slice byte offset out of range'})
        assert call(view,0,65537)==(1,{'status':'error','message':'Mach-O slice byte limit must be 1..=65536'})
    wrong=admit(b'ZWMSV001'+b'x'*71)
    assert call(wrong,0,1)==(1,{'status':'error','message':'invalid Mach-O slice view size'})
    object_id=admit(wrap(objects)[0])
    object_view=admit(b'ZWMSV001'+object_id.encode()+struct.pack('<Q',0))
    code,error=call(object_view,0,1)
    assert code==1 and error['status']=='unsupported' and 'MH_OBJECT' in error['message']
    other=admit(b'ordinary non-view')
    assert call(other,0,1)==(1,{'status':'error','message':'binary ID does not identify a Mach-O slice view'})
    path=store/'objects'/original[:2]/original/'input.bin'
    path.chmod(0o600)
    path.write_bytes(b'wrong parent content')
    code,error=call(views[0],0,1)
    assert code==1 and error['status']=='error' and 'no verified input snapshot' in error['message']
    path.write_bytes(fat)
    assert digest(path.read_bytes())==original
    print('Native Mach-O selection: 2/2 linked layout reports and immutable reused descriptors')
    print('Stored Mach-O x86_64/arm64: 2/2 exact descriptors, 10/10 bounded original-byte pages; refused EOF overflow, oversized pages, malformed view, MH_OBJECT and wrong SHA parent')
    if len(sys.argv)>2:
        donor,report=map(Path,sys.argv[2:4])
        ref_store=root/'release-store'
        proc=sp.run([donor,'import',root/'demo-universal.dylib','--store',ref_store],cwd=root,
                    capture_output=True,text=True,timeout=30)
        rows=[]
        if proc.returncode==0 and json.loads(proc.stdout).get('binary_id')==original:
            for n,view in enumerate(views):
                selected=sp.run([donor,'macho-slice-select',original,str(n),'--store',ref_store],
                                cwd=root,capture_output=True,text=True,timeout=30)
                doc=json.loads(selected.stdout) if selected.stdout.strip().startswith('{') else {}
                if selected.returncode or doc.get('binary_id')!=view:
                    rows.append(dict(index=n,select_status=selected.returncode,identity_match=False,
                                     diagnostic=doc.get('message','unavailable in this release')))
                    continue
                rows.append(dict(index=n,selection=True,identity_match=True,
                                 match=doc==selections[n],expected=doc,actual=selections[n]))
                for off,lim in [(0,4096),(5,3),(extents[n][1],1)]:
                    original_page=sp.run([donor,'macho-slice-bytes',view,'--store',ref_store,
                                          '--offset',str(off),'--limit',str(lim)],cwd=root,
                                         capture_output=True,text=True,timeout=30)
                    native_status,native=call(view,off,lim,ref_store)
                    stock=json.loads(original_page.stdout) if original_page.stdout.strip().startswith('{') else None
                    rows.append(dict(index=n,offset=off,limit=lim,identity_match=True,
                                     match=(original_page.returncode,native_status)==(0,0) and stock==native))
        report.write_text(json.dumps(dict(tag='attested v0.2.3',import_status=proc.returncode,
                                          results=rows),indent=2)+'\n')
        print('Mach-O stock cross-tag slice rows:',[{k:v for k,v in row.items() if k not in ('expected','actual')} for row in rows])
