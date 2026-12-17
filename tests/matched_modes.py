"""Linux same-input candidate benchmark; not an upstream comparison."""
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess as sp
import tempfile

root = Path(__file__).resolve().parents[1]
bin_dir = root / "subnano/bin"
modes = {
    "cpp": bin_dir / "subnano-cpp",
    "rust": root / "subnano/rust-core/target/release/zword-rewrite",
    "hybrid": bin_dir / "sub-nano-ultra",
    "unrestricted": bin_dir / "subnano-unrestricted",
}
names = ("zAdd", "zMix")
with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    def run(*args, **kw):
        return sp.run(args, cwd=d, check=True, timeout=30, **kw)
    (d/"math.s").write_text(""".text
.globl zAdd
zAdd:
    mov %ecx,%eax
    add %edx,%eax
    ret
    int3
.globl zMix
zMix:
    mov %ecx,%eax
    sub %edx,%eax
    ret
    int3
""")
    run("as","--64","math.s","-o","math.o")
    run("objcopy","-O","pe-x86-64","math.o","math.obj")
    run("ld","-mi386pep","--dll","--export-all-symbols","-e","zAdd","math.obj","-o","math.dll")
    emitted = {}
    for mode,binary in modes.items():
        texts=[run(binary,"decompile","math.dll",n,"--text",capture_output=True).stdout for n in names]
        emitted[mode]=texts
        (d/"check.c").write_bytes(b"#include <stdint.h>\n"+b"\n".join(texts)+b"""
int main(void) {
 uint32_t a=1,b=0xffffffffu;
 for(int i=0;i<20000;i++){
  if (zAdd(a,b,0,0)!=(uint32_t)(a+b) || zMix(a,b,0,0)!=(uint32_t)(a-b)) return 1;
  a=1664525u*a+1013904223u; b=1103515245u*b+12345u;
 }
 return 0;
}
""")
        run("cc","-std=c11","-O2","-Werror=return-type","check.c","-o","check")
        run("./check")
    assert emitted["hybrid"][0] == emitted["rust"][0]
    assert emitted["hybrid"][1] == emitted["cpp"][1]
    assert emitted["unrestricted"] == emitted["cpp"]
    # The digest verifies that each timed batch emits exactly the checked result.
    # Process startup is included deliberately; this is short CLI end-to-end work.
    for mode,binary in modes.items():
        (d/(mode+".py")).write_text(
            "import subprocess as s,sys\nfor _ in range(32):\n"
            f" for name in {names!r}:\n"
            f"  sys.stdout.buffer.write(s.check_output([{str(binary)!r},'decompile','math.dll',name,'--text']))\n")
    rng=random.Random(41)
    raw={m:[] for m in modes}
    expected={m: hashlib.sha256(b"".join(t)*32).hexdigest() for m,t in emitted.items()}
    for i in range(8):
        order=list(modes)
        rng.shuffle(order)
        for mode in order:
            env={**os.environ,"LC_ALL":"C"}
            timed=run("/usr/bin/time","-f","%e %U %S %M","-o","sample",
                      "python3",mode+".py",capture_output=True,env=env)
            assert hashlib.sha256(timed.stdout).hexdigest()==expected[mode]
            if i:
                wall,user,system,peak=map(float,(d/"sample").read_text().split())
                raw[mode].append(dict(round=i,order=order.index(mode),wall_s=wall,
                                      user_s=user,sys_s=system,max_rss_kib=peak))
    result={m:dict(raw=v,median={k:statistics.median(x[k] for x in v)
                                for k in ("wall_s","user_s","sys_s","max_rss_kib")})
            for m,v in raw.items()}
    print(json.dumps(dict(fixture_sha256=hashlib.sha256((d/"math.dll").read_bytes()).hexdigest(),
        calls_per_batch=64, warmups_per_mode=1, measured_batches_per_mode=7,
        behavioral_checks_per_mode=40000, emitted_sha256=expected, result=result,
        caveat="Includes Python launch harness; GNU time max RSS is not per-backend allocator peak. No Zword comparator. Dispatch verified by compiled table and emitted output, not profiler."),indent=2))
