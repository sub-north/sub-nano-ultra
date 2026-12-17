"""Explicitly opt in to the internal store probe; no installed CLI command."""
import os, runpy, subprocess as sp, sys, shutil, tempfile, importlib.util
from pathlib import Path
root=Path(__file__).resolve().parents[1]
src=root/"subnano/cpp/decompiler.cpp"
suite=root/"tests"
rust=root/"subnano/rust-core"
sp.run(["cargo","build","--release","--locked","--lib","--features","verified-store-test","--manifest-path",rust/"Cargo.toml"],check=True,timeout=300)
lib=rust/"target/release"
def run(*args):
    sp.run(args,check=True,timeout=180)
with tempfile.TemporaryDirectory() as name:
    out=Path(name)
    binary=out/("pe-store.exe" if os.name=="nt" else "pe-store")
    if os.name!="nt":
        run("c++","-std=c++20","-O2","-DSUBNANO_TEST_VERIFIED_EXPORT","-DSUBNANO_TEST_RUST_SNAPSHOT",src,suite/"pe_store_gate.cpp",lib/"libsubnano_rust_core.a","-lcrypto","-ldl","-lpthread","-lm","-o",binary)
        capture=out/"capture-test-fixture"
        run("c++","-std=c++20","-O2",suite/"capture_test_fixture.cpp","-lcrypto","-o",capture)
        run(sys.executable,suite/"pe_store_gate.py",binary,capture)
    else:
        spec=importlib.util.spec_from_file_location("builder",root/"subnano/build.py")
        builder=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        spec=importlib.util.spec_from_file_location("gate", root/"benchmarks/windows-x64-pe/gate.py")
        gate=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        vc=builder.vcvars()
        capture=out/"capture-test-fixture.exe"
        probe=out/"junction-probe.exe"
        builder.cl([f'call "{vc}" >nul',
            f'cl /nologo /std:c++20 /EHsc /DSUBNANO_TEST_VERIFIED_EXPORT /DSUBNANO_TEST_RUST_SNAPSHOT "{src}" "{suite / "pe_store_gate.cpp"}" /Fe:"{binary}" "{lib / "subnano_rust_core.lib"}" bcrypt.lib synchronization.lib advapi32.lib ws2_32.lib userenv.lib ntdll.lib',
            f'cl /nologo /std:c++20 /EHsc "{suite / "snapshot_windows.cpp"}" /Fe:"{probe}" bcrypt.lib',
            f'cl /nologo /std:c++20 /EHsc /D_WIN32_WINNT=0x0A00 "{suite / "capture_test_fixture_windows.cpp"}" /Fe:"{capture}" bcrypt.lib advapi32.lib'],cwd=out)
        fixture=gate.compile_fixture(vc,out/"fixture")
        run(sys.executable,suite/"pe_msvc_store.py",binary,capture,fixture,*gate.TARGETS)
        store=out/"store"
        digest="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        (store/"objects"/"ba").mkdir(parents=True)
        target=out/"plain"
        target.mkdir()
        (target/"input.bin").write_bytes(b"abc")
        junction=store/"objects"/"ba"/digest
        run("cmd","/c","mklink","/J",junction,target)
        try:
            run(probe,store,"--resolve","reparse")
        finally:
            os.rmdir(junction)
