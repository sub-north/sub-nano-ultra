"""Benign compiler-generated integer bit operations vs recompiled C."""
import ctypes as ct
import _ctypes
import itertools
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
EXE=Path(sys.argv[1]).resolve()
SRC=ROOT/'tests'/'shift_fixture.c'
U=ct.c_uint32
W=ct.c_uint64
shapes={
    'shift_left':(U,U,U),'shift_right':(U,U,U),'sign_shift':(U,U,U),
    'shift_wide':(U,W,W),'sign_wide':(U,W,W),'wide_left':(U,W,W),
    'constant_step':(U,U),'constant_wide':(W,W),
    'masks':(U,U,U),'bit_union':(W,W,W,W),'choose_shift':(U,U,U,U),
}
counts=(0,1,2,7,15,31,32,33,63,64,65,127,255,256,0xffffffff)
value32=(0,1,0x7fffffff,0x80000000,0x98765432,0xfffffffe,0xffffffff)
value64=(*value32,0x7fffffffffffffff,0x8000000000000000,0xfedcba9876543210,0xffffffffffffffff)

def vectors(name,types):
    if name in ('carry_zero','zero_join'):
        return itertools.product(counts,value32,(0,1,0x80000000),(11,0xffffffff))
    if name in ('shift_left','shift_right','sign_shift','shift_wide','sign_wide','wide_left'):
        return itertools.product(counts,value64 if types[1] is W else value32)
    return itertools.product(*(value64 if t is W else value32 for t in types))

def compile_source(source,library,optimize,windows):
    if windows:
        gate.build_dll(vc,source,library,source.name,
                       exports=None if source==SRC else [source.stem],optimize=optimize)
    else:
        sp.run(['gcc','-O2' if optimize else '-O0','-Wall','-Werror=return-type',
                '-fPIC','-shared',source,'-o',library],check=True,timeout=45)

with tempfile.TemporaryDirectory(ignore_cleanup_errors=os.name=='nt') as directory:
    root=Path(directory)
    windows=os.name=='nt'
    if not windows:
        shapes.update(carry_zero=(U,U,U,U,U),zero_join=(U,U,U,U,U))
    ext='.dll' if windows else '.so'
    original=root/('original'+ext)
    pe=root/'fixture.dll'
    if windows:
        sys.path.insert(0,str(ROOT/'benchmarks'/'windows-x64-pe'))
        import gate
        vc=gate.find_vcvars()
        compile_source(SRC,pe,True,True)
        reference=pe
    else:
        sp.run(['gcc','-O2','-march=x86-64','-mno-bmi2','-DPE_FIXTURE','-fno-asynchronous-unwind-tables','-fno-stack-protector',
                '-c',SRC,'-o',root/'fixture.o'],check=True,timeout=45)
        sp.run(['objcopy','-R','.comment','-O','pe-x86-64',root/'fixture.o',root/'fixture.obj'],check=True,timeout=45)
        (root/'fixture.def').write_text('EXPORTS\n'+'\n'.join([*shapes,'unknown_zero','other_flags'])+'\n')
        sp.run(['ld','-mi386pep','--dll','--entry','shift_left',root/'fixture.obj',
                root/'fixture.def','-o',pe],check=True,timeout=45)
        compile_source(SRC,original,True,False)
        reference=original
    if not windows:
        sp.run(['gcc','--version'],check=True)
        sp.run(['objdump','-d','--disassemble=shift_left',pe],check=True)
        for candidate in sys.argv[1:]:
            candidate=Path(candidate).resolve()
            for args in (('decompile',pe,'shift_left','--text'),):
                p=sp.run([candidate,*args],capture_output=True,text=True,timeout=15)
                print(candidate.name,'return=',p.returncode,'stdout=',p.stdout,'stderr=',p.stderr,flush=True)
    library=ct.CDLL(str(reference))
    total=0
    for name,( *args,restype) in shapes.items():
        src=root/(name+'.c')
        compiled=root/(name+ext)
        raw=sp.check_output([EXE,'decompile',pe,name,'--text'],timeout=15)
        src.write_bytes(b'#include <stdint.h>\n'+raw)
        compile_source(src,compiled,False,windows)
        handle=ct.CDLL(str(compiled))
        actual=getattr(handle,name)
        actual.argtypes=[W]*4; actual.restype=W
        expected=getattr(library,name); expected.argtypes=args; expected.restype=restype
        count=0
        for v in vectors(name,args):
            left=expected(*v)
            right=actual(*v,*([0]*(4-len(v))))
            if restype is U: right &= 0xffffffff
            assert left==right,(name,v,left,right)
            count+=1
        total+=count
        print(name,count,'PASS',flush=True)
        if windows:
            del actual
            _ctypes.FreeLibrary(handle._handle)
    if not windows:
        for unsafe in ('unknown_zero','other_flags'):
            refused=sp.run([EXE,'decompile',pe,unsafe,'--text'],capture_output=True,timeout=15)
            assert refused.returncode and not refused.stdout and refused.stderr,refused
        print('Rejected uninitialized zero flag and additional signed flag on genuine ABI probes')
    if windows:
        del expected
        _ctypes.FreeLibrary(library._handle)
    print(f'Scalar shifts/bitwise: {total} differential vectors; including scoped zero-flag control')
