"""Build the SubNano Rust baseline, C++ candidate, Rust static library and Ultra hybrid."""
import argparse
from pathlib import Path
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
    run(["cargo", "build", "--release", "--locked", "--bin", "zword-rewrite"], cwd=ROOT)


def build_rust_core():
    # Keep the Rust component reproducible from the crate lockfile in subnano/rust-core.
    run(["cargo", "build", "--release", "--offline", "--manifest-path",
         str(SUBNANO / "rust-core/Cargo.toml")], cwd=ROOT)


def build_cpp():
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


def build_hybrid(name="subnano-ultra.exe"):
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
        f'advapi32.lib ws2_32.lib userenv.lib bcrypt.lib ntdll.lib',
    ]
    cl(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=["rust", "rust-core", "cpp", "hybrid"], default=None)
    parser.add_argument("--branded", action="store_true", help="Build sub-nano-ultra.exe for the hybrid target")
    parser.add_argument("--ultra-name", choices=["sub-nano-ultra.exe", "subnano-ultra.exe", "subnv-ultra.exe"], help="Choose a compatible Ultra executable name")
    args = parser.parse_args()
    hybrid_name = args.ultra_name or ("sub-nano-ultra.exe" if args.branded else "subnano-ultra.exe")
    if args.only in (None, "rust"):
        build_rust_baseline()
    if args.only in (None, "rust-core"):
        build_rust_core()
    if args.only in (None, "cpp"):
        build_cpp()
    if args.only in (None, "hybrid"):
        build_hybrid(hybrid_name)
    for name in ("zword-rewrite.exe", "subnano-cpp.exe", hybrid_name):
        path = (ROOT / "target/release" / name) if name == "zword-rewrite.exe" else (BIN / name)
        if path.is_file():
            print(name, path.stat().st_size, path)


if __name__ == "__main__":
    main()
