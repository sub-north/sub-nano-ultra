"""Build the exact shared stored Mach-O contract in a separate internal probe."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root=Path(__file__).resolve().parents[1]
suite=root/"tests/shared_macho/tests"
with tempfile.TemporaryDirectory() as work:
    probe=Path(work)/("macho-probe.exe" if os.name=="nt" else "macho-probe")
    source=suite/"ultra_probe.cpp"
    if os.name=="nt":
        spec=importlib.util.spec_from_file_location("builder",root/"subnano/build.py")
        b=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(b)
        b.cl([f'call "{b.vcvars()}" >nul',
              f'cl /nologo /O2 /MT /EHsc /std:c++20 /D_WIN32_WINNT=0x0A00 /Fe:"{probe}" "{source}" bcrypt.lib advapi32.lib'],cwd=work)
    else:
        subprocess.run(["c++","-std=c++20","-O2",source,"-lcrypto","-o",probe],check=True,timeout=120)
    subprocess.run([sys.executable,suite/"macho_view_gate.py",probe],check=True,timeout=120)
