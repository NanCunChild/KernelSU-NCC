import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import build
import build_release


class LocalBackendTests(unittest.TestCase):
    def prepare_tree(self, root):
        kernel, llvm = root / "gki", root / "llvm/bin"
        for name in ("Makefile", "Module.symvers", "vmlinux", "include/generated/autoconf.h", "usr/include/linux/unistd.h"):
            path = kernel / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
        (kernel / ".config").write_text("CONFIG_ARM64=y\nCONFIG_MODVERSIONS=y\n")
        release = kernel / "include/config/kernel.release"
        release.parent.mkdir(parents=True)
        release.write_text("6.12.0-android16-0-test\n")
        llvm.mkdir(parents=True)
        for name in ("clang", "clang++", "ld.lld", "llvm-ar", "llvm-nm", "llvm-objcopy", "llvm-objdump", "llvm-strip"):
            path = llvm / name
            path.write_text("fixture")
            path.chmod(0o755)
        return kernel, llvm

    def test_local_command_keeps_signer_and_never_invokes_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel, llvm = self.prepare_tree(root)
            for name in ("kernel", "uapi", "nccsu"):
                (root / name).mkdir()
            (root / "nccsu/version.properties").write_text(f"versionName={build.VERSION_NAME}\n")
            certificate = root / "cert.der"
            certificate.write_bytes(b"public-certificate-fixture")
            with mock.patch.multiple(build, ROOT=root, WORK=root / "work"):
                stage, command, identity = build_release.prepare_backend(
                    certificate, kernel_dir=kernel, llvm_bin=llvm)
            self.assertEqual(command[0], "make")
            self.assertNotIn("docker", command)
            self.assertIn("ARCH=arm64", command)
            self.assertIn(f"KDIR={kernel}", command)
            self.assertIn(f"KSU_NEXT_MANAGER_HASH={identity['certificate_sha256']}", command)
            self.assertIn("KSU_MANAGER_PACKAGE=dev.ncc.su", command)
            self.assertEqual(json.loads((stage / "build-context.json").read_text())["mode"], "local")

    def test_rejects_wrong_architecture_or_non_android_kernel(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, llvm = self.prepare_tree(Path(directory))
            (kernel / ".config").write_text("CONFIG_X86_64=y\n")
            with self.assertRaisesRegex(ValueError, "arm64 android16-6.12"):
                build_release.local_backend_context(kernel, llvm)
            (kernel / ".config").write_text("CONFIG_ARM64=y\n")
            (kernel / "include/config/kernel.release").write_text("6.12.12\n")
            with self.assertRaisesRegex(ValueError, "arm64 android16-6.12"):
                build_release.local_backend_context(kernel, llvm)

    def test_prepared_ddk_release_without_android_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, llvm = self.prepare_tree(Path(directory))
            (kernel / "include/config/kernel.release").write_text("6.12.76-4k\n")
            renamed = kernel.with_name(build_release.KMI)
            kernel.rename(renamed)
            context = build_release.local_backend_context(renamed, llvm)
            self.assertEqual(context["kernel_release"], "6.12.76-4k")

    def test_rejects_unprepared_tree_or_missing_toolchain(self):
        with tempfile.TemporaryDirectory() as directory:
            kernel, llvm = self.prepare_tree(Path(directory))
            (kernel / "Module.symvers").unlink()
            with self.assertRaisesRegex(ValueError, "missing Module.symvers"):
                build_release.local_backend_context(kernel, llvm)
            (kernel / "Module.symvers").touch()
            (llvm / "ld.lld").unlink()
            with self.assertRaisesRegex(ValueError, "ld.lld"):
                build_release.local_backend_context(kernel, llvm)


if __name__ == "__main__":
    unittest.main()
