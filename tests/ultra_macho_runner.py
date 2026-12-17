"""Build opt-in real Hybrid and Unrestricted entry points with the shared reader."""
import importlib.util
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

root=Path(__file__).resolve().parents[1]
suite=root/"tests/shared_macho/tests"
cpp=root/"subnano/cpp"
rust=root/"subnano/rust-core/target/release"
unrestricted=root/"subnano/experiments/unrestricted-nanolize/reconstructed/unrestricted.cpp"
win=os.name=="nt"
with tempfile.TemporaryDirectory() as work:
    for mode, sources in (
        ("hybrid",[cpp/"subnano-ultra.cpp",cpp/"decompiler.cpp"]),
        ("unrestricted",[unrestricted]),
    ):
        probe=Path(work)/(mode+(".exe" if win else ""))
        sources=[*sources,suite/"ultra_probe.cpp"]
        if win:
            spec=importlib.util.spec_from_file_location("builder",root/"subnano/build.py")
            b=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(b)
            rustlib=f'"{rust / "subnano_rust_core.lib"}" synchronization.lib ws2_32.lib userenv.lib ntdll.lib' if mode=="hybrid" else ""
            inputs=" ".join(f'"{p}"' for p in sources)
            b.cl([f'call "{b.vcvars()}" >nul',
                  f'cl /nologo /O2 /MT /EHsc /std:c++20 /DSUBNANO_TEST_MACHO_ROUTE /D_WIN32_WINNT=0x0A00 /Fe:"{probe}" {inputs} {rustlib} bcrypt.lib advapi32.lib'],cwd=work)
        else:
            libs=[rust/"libsubnano_rust_core.a","-ldl","-lpthread","-lm"] if mode=="hybrid" else []
            sp.run(["c++","-std=c++20","-O2","-DSUBNANO_TEST_MACHO_ROUTE",*sources,*libs,"-lcrypto","-o",probe],check=True,timeout=120)
        print(f"Running actual {mode} main with test-only shared reader",flush=True)
        sp.run([sys.executable,suite/"macho_view_gate.py",probe],check=True,timeout=120)
