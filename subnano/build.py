"""Build the SubNano Rust baseline, C++ candidate, Rust static library and Ultra hybrid."""
import sys
from pathlib import Path
# Avoid shadowing the standard library's select module with subnano/select.py.
if sys.path and Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
import argparse
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SUBNANO = ROOT / "subnano"
BIN = SUBNANO / "bin"


def vcvars():
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    out = subprocess.check_output(
        [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
        text=True, timeout=30,
    ).strip().splitlines()
    if not out:
        raise RuntimeError("No Visual Studio installation found")
    return Path(out[0].strip()) / "VC/Auxiliary/Build/vcvars64.bat"


def cl(lines, cwd=None, timeout=180):
    with tempfile.TemporaryDirectory(prefix="subnano-build-") as temp:
        bat = Path(temp) / "build.bat"
        bat.write_text("@echo off\r\n" + "\r\n".join(lines) + "\r\n", encoding="utf-8")
        r = subprocess.run(["cmd", "/c", str(bat)], cwd=cwd or ROOT,
                           capture_output=True, text=True, errors="replace", timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"build failed:\n{r.stdout}\n{r.stderr}")


def run(argv, cwd=None):
    r = subprocess.run(argv, cwd=cwd or ROOT, capture_output=True, text=True, errors="replace", timeout=300)
    if r.returncode:
        raise RuntimeError(f"command failed {argv}:\n{r.stdout}\n{r.stderr}")


def build_rust_baseline():
    run(["cargo", "build", "--release", "--locked", "--bin", "zword-rewrite",
         "--manifest-path", str(SUBNANO / "rust-core/Cargo.toml")], cwd=ROOT)


def build_rust_core():
    # Keep the Rust component reproducible from the crate lockfile in subnano/rust-core.
    run(["cargo", "build", "--release", "--locked", "--lib", "--manifest-path",
         str(SUBNANO / "rust-core/Cargo.toml")], cwd=ROOT)


def build_portable(only, name):
    BIN.mkdir(parents=True, exist_ok=True)
    cpp = SUBNANO / "cpp"
    args = [os.environ.get("CXX", "c++"), "-std=c++20", "-O2", str(cpp / "decompiler.cpp")]
    if only == "cpp":
        args += [str(cpp / "subnano-cpp.cpp")]
    else:
        args += [str(cpp / "subnano-ultra.cpp")]
        if only == "cpp-only":
            args += ["-DSUBNANO_CPP_ONLY"]
        else:
            args += [str(SUBNANO / "rust-core/target/release/libsubnano_rust_core.a"),
                     "-ldl", "-lpthread", "-lm"]
    run(args + ["-o", str(BIN / Path(name).stem)], cwd=ROOT)


def build_cpp():
    if os.name != "nt":
        return build_portable("cpp", "subnano-cpp")
    BIN.mkdir(parents=True, exist_ok=True)
    vc = vcvars()
    obj = (SUBNANO / "cpp").resolve()
    exe = (BIN / "subnano-cpp.exe").resolve()
    lines = [
        f'call "{vc}" >nul',
        f'cl /nologo /O2 /MT /EHsc /std:c++20 /Fe:"{exe}" /Fo:"{obj}\\\\" '
        f'"{obj / "decompiler.cpp"}" "{obj / "subnano-cpp.cpp"}"',
    ]
    cl(lines)


def build_unrestricted():
    """Reproduce the historical standalone C++ amalgamation from the current sources."""
    source = SUBNANO / "experiments/unrestricted-nanolize/reconstructed/unrestricted.cpp"
    cpp = SUBNANO / "cpp"
    body = "// Standalone Ultra amalgamation; regenerate with build.py --only unrestricted.\n"
    for header in ("pe_address_map.hpp", "pe_exports.hpp"):
        body += (cpp / header).read_text(encoding="utf-8").replace("#pragma once", "")
    for name in ("decompiler.cpp", "subnano-cpp.cpp"):
        body += (cpp / name).read_text(encoding="utf-8").replace('#include "decompiler.hpp"', "")
    for header in ("pe_address_map.hpp", "pe_exports.hpp"):
        body = body.replace(f'#include "{header}"', "")
    body = body.replace("subnano-cpp", "subnano-unrestricted")
    if source.read_text(encoding="utf-8") != body:
        source.write_text(body, encoding="utf-8", newline="\n")
    BIN.mkdir(parents=True, exist_ok=True)
    binary = BIN / "subnano-unrestricted"
    if os.name == "nt":
        cl([f'call "{vcvars()}" >nul',
            f'cl /nologo /O2 /MT /EHsc /std:c++20 /Fe:"{binary}.exe" /Fo:"{binary}.obj" "{source}"'])
    else:
        run([os.environ.get("CXX", "c++"), "-std=c++20", "-O2", str(source), "-o", str(binary)])


def build_hybrid(name="subnano-ultra.exe"):
    if os.name != "nt":
        return build_portable("hybrid", name)
    BIN.mkdir(parents=True, exist_ok=True)
    vc = vcvars()
    obj = (SUBNANO / "cpp").resolve()
    exe = (BIN / name).resolve()
    rustlib = (SUBNANO / "rust-core/target/release/subnano_rust_core.lib").resolve()
    if not rustlib.is_file():
        raise RuntimeError(f"missing Rust static library: {rustlib}")
    lines = [
        f'call "{vc}" >nul',
        f'cl /nologo /O2 /MT /EHsc /std:c++20 /Fe:"{exe}" /Fo:"{obj}\\\\" '
        f'"{obj / "decompiler.cpp"}" "{obj / "subnano-ultra.cpp"}" "{rustlib}" '
        f'advapi32.lib ws2_32.lib userenv.lib bcrypt.lib ntdll.lib synchronization.lib',
    ]
    cl(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=["rust", "rust-core", "cpp", "hybrid", "cpp-only", "unrestricted"], default=None)
    parser.add_argument("--branded", action="store_true", help="Build sub-nano-ultra.exe for the hybrid target")
    parser.add_argument("--ultra-name", choices=["sub-nano-ultra.exe", "subnano-ultra.exe", "subnv-ultra.exe"], help="Choose a compatible Ultra executable name")
    args = parser.parse_args()
    hybrid_name = args.ultra_name or ("sub-nano-ultra.exe" if args.branded else "subnano-ultra.exe")
    if args.only == "unrestricted":
        build_unrestricted()
    if args.only == "cpp-only":
        if os.name == "nt":
            parser.error("cpp-only verification build requires a Unix C++ toolchain")
        build_portable("cpp-only", hybrid_name)
    if args.only in (None, "rust"):
        build_rust_baseline()
    if args.only in (None, "rust-core"):
        build_rust_core()
    if args.only in (None, "cpp"):
        build_cpp()
    if args.only in (None, "hybrid"):
        build_hybrid(hybrid_name)
    for name in ("zword-rewrite.exe", "subnano-cpp.exe", "subnano-unrestricted.exe", hybrid_name):
        path = (SUBNANO / "rust-core/target/release" / name) if name == "zword-rewrite.exe" else (BIN / name)
        if os.name != "nt":
            path = path.with_suffix("")
        if path.is_file():
            print(path.name, path.stat().st_size, path)


if __name__ == "__main__":
    main()
