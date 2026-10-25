"""Execute the production C parser and attr/current handler with instrumented
kernel dependencies. This checks control flow, ownership and observable side
effects; the MLS fixture is not a substitute for the target kernel's MLS code.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SelinuxContextTests(unittest.TestCase):
    def test_production_control_flow(self):
        source = Path(os.environ.get(
            "NCCSU_SELINUX_TEST_SOURCE", ROOT / "kernel/feature/selinux_hide.c"
        )).read_text()
        parser = source[source.index("\nstatic int string_to_context_struct("):
                        source.index("\n/*\n * Write the security context string")]
        handler = source[source.index("\nstatic int __nocfi my_setprocattr("):
                         source.index("\nstatic DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key)")]
        with tempfile.TemporaryDirectory(prefix="nccsu-selinux-") as directory:
            work = Path(directory)
            (work / "production.inc").write_text(parser + handler)
            executable = work / "context-test"
            subprocess.run([
                os.environ.get("CC", "clang"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-g", "-O1", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-I", str(work), str(ROOT / "nccsu/tests/selinux_context_test.c"),
                "-o", str(executable),
            ], check=True)
            env = os.environ.copy()
            # Explicit fixture ownership counters remain active. LSan's ptrace
            # helper is unavailable in some restricted build environments.
            env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            subprocess.run([str(executable)], check=True, env=env)


if __name__ == "__main__":
    unittest.main()
