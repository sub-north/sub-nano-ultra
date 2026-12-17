"""Real CLI integration: generate our own benign PE exports, recompile, compare results."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = Path(os.environ.get("ULTRA", ROOT / "subnano/bin/sub-nano-ultra")).resolve()


class NativeCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.dll = self.work / "sample inputs.dll"

    def invoke(self, name):
        return subprocess.run(
            [str(CLI), "decompile", str(self.dll), name, "--text"],
            capture_output=True, text=True, timeout=5,
            env={**os.environ, "SUBNV_ORIGINAL_ZWORD": "/bin/false"},
        )

    def test_bad_inputs(self):
        for data in (b"", b"M", b"MZ", bytes(128)):
            self.dll.write_bytes(data)
            for name in ("zAdd", "zMix", "FreshName"):
                r = self.invoke(name)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(r.stdout, "")
                self.assertNotIn("Zword", r.stderr)

    def test_generated_pe(self):
        def run(*args):
            subprocess.run(args, cwd=self.work, check=True, timeout=20)

        # Arithmetic only. INT3 separates functions just like MSVC's padding.
        expressions = {"Plus": ("mov %ecx,%eax; add %edx,%eax", "a+b"),
                       "Xor": ("mov %ecx,%eax; xor %edx,%eax", "a^b"),
                       "Diff": ("mov %ecx,%eax; sub %edx,%eax", "a-b"),
                       "zMix": ("mov %edx,%eax", "b"),
                       "zAdd": ("mov %ecx,%eax", "a")}
        asm = "".join(f".globl {name}\n{name}: {code}; ret; int3\n"
                      for name,(code,_) in expressions.items())
        (self.work / "math.s").write_text(".text\n"+asm+
            ".globl Incomplete\nIncomplete: mov %ecx,%eax; int3\n")
        run("as", "--64", "math.s", "-o", "math.o")
        run("objcopy", "-O", "pe-x86-64", "math.o", "math.obj")
        run("ld", "-mi386pep", "--dll", "--export-all-symbols", "-e", "Plus",
            "math.obj", "-o", str(self.dll))
        if not os.environ.get("ULTRA_STANDALONE"):
            cmd = [str(CLI), "pe-export-names"]
            got = subprocess.check_output(cmd+[str(self.dll)], text=True, timeout=5)
            self.assertEqual(got.splitlines(), sorted([*expressions, "Incomplete"]))
            self.assertNotIn("function", got)
            bad = subprocess.run(cmd+[str(self.work/"absent.dll")], capture_output=True, timeout=5)
            self.assertEqual((bad.returncode, bad.stdout), (1, b""))
        src = "#include <stdint.h>\n"
        checks = ""
        for name, (_, expression) in expressions.items():
            r = self.invoke(name)
            self.assertEqual(r.returncode, 0, r.stderr)
            if not os.environ.get("ULTRA_STANDALONE"):
                lines = r.stdout.splitlines(keepends=True)
                for i,line in enumerate(lines):
                    got = subprocess.run([str(CLI), "decompile", "--offset", str(i), str(self.dll),
                                          name, "--text", "--max-bytes=1"], text=True,
                                         check=True, capture_output=True, timeout=5)
                    self.assertEqual(line, got.stdout)
                for args in (["--max-bytes", "0"], ["--offset=-1"], ["--offset", str(len(lines)+1)],
                             ["--bogus"], ["--offset=1", "--offset=2"], ["--max-input-bytes=1"]):
                    got = subprocess.run([str(CLI), "decompile", str(self.dll), name, "--text", *args],
                                         text=True, capture_output=True, timeout=5)
                    self.assertGreater(got.returncode, 0)
                    self.assertEqual(got.stdout, "")
            src += r.stdout
            checks += f"if ((uint32_t){name}(a,b,0,0) != ({expression})) return 1;\n"
        src += """int main(void) {
    uint32_t a=0, b=0xffffffffu;
    for (int i=0;i<10000;i++) {
""" + checks + """
        a=a*1664525u+1013904223u;
        b=b*1103515245u+12345u;
    }
    return 0;
}
"""
        (self.work / "check.c").write_text(src)
        run("cc", "-std=c11", "-O2", "-Werror=return-type", "check.c", "-o", "check")
        run("./check")
        print("5 PE exports, 50,000 arithmetic comparisons passed")
        for name in ("Missing", "Incomplete"):
            r = self.invoke(name)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
