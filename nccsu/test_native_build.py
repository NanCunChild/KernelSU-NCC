import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import build


TARGET = "aarch64-linux-android"
ABI = "arm64-v8a"


def init_elf(extra_kind=None, dynamic_tag=0):
    count = 1 + (extra_kind is not None)
    data = bytearray(64 + 56 * count + 16)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HH", data, 16, 2, 183)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, count)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0, 0, len(data), len(data), 4096)
    if extra_kind is not None:
        struct.pack_into("<IIQQQQQQ", data, 120, extra_kind, 4,
                         len(data) - 16, 0, 0, 16, 16, 8)
        struct.pack_into("<QQ", data, len(data) - 16, dynamic_tag, 0)
    return bytes(data)


class InitElfTests(unittest.TestCase):
    def test_static_executable_and_static_pie(self):
        build.validate_init_elf(init_elf(), TARGET)
        pie = bytearray(init_elf(2))
        struct.pack_into("<H", pie, 16, 3)
        build.validate_init_elf(pie, TARGET)

    def test_rejects_linker_dependencies_wrong_arch_and_truncation(self):
        cases = [init_elf(3), init_elf(2, 1), init_elf()[:80], b"not ELF"]
        wrong_arch = bytearray(init_elf())
        struct.pack_into("<H", wrong_arch, 18, 62)
        cases.append(wrong_arch)
        for data in cases:
            with self.subTest(data_length=len(data)), self.assertRaises(ValueError):
                build.validate_init_elf(data, TARGET)


class NativeBuildTests(unittest.TestCase):
    def test_actual_ndk_strip_is_accepted_but_modified_cli_is_rejected(self):
        sdk = Path(os.environ.get("ANDROID_HOME", str(Path.home() / "Android/Sdk")))
        compiler = sdk / "ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
        if not compiler.is_file():
            self.skipTest("Pinned Android NDK unavailable for real ELF strip regression")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cli = root / f"manager/app/src/main/jniLibs/{ABI}/libnccctl.so"
            cli.parent.mkdir(parents=True)
            source = root / "cli.c"
            source.write_text('const char asset[] = "embedded-init"; int entry(void) { return 7; }\n')
            subprocess.run([compiler, "-g", "-shared", "-nostdlib", source, "-o", cli], check=True)
            original = cli.read_bytes()
            stripped = build.stripped_cli(cli, sdk)
            self.assertNotEqual(original, stripped)
            manifest = {"version_code": build.VERSION_CODE, "version": build.VERSION_NAME,
                        "abis": {ABI: {"target": TARGET, "assets": {"ksuinit": "fixture"},
                                       "cli_sha256": build.sha256(original)}}}
            (root / "native-build.json").write_text(json.dumps(manifest))
            with mock.patch.multiple(build, ROOT=root, WORK=root, ABIS={TARGET: ABI}), \
                 mock.patch.object(build, "asset_inventory", return_value={"ksuinit": "fixture"}):
                for payload, valid in ((original, True), (stripped, True), (stripped + b"modified", False)):
                    with zipfile.ZipFile(io.BytesIO(), "w") as archive:
                        archive.writestr(f"lib/{ABI}/libnccctl.so", payload)
                        if valid:
                            result = build.verify_native_payloads(archive, sdk)
                            self.assertEqual(result["abis"][ABI]["apk_cli_sha256"], build.sha256(payload))
                        else:
                            with self.assertRaisesRegex(ValueError, "stale or incomplete"):
                                build.verify_native_payloads(archive, sdk)
                cli.write_bytes(original + b"changed-source")
                with zipfile.ZipFile(io.BytesIO(), "w") as archive:
                    archive.writestr(f"lib/{ABI}/libnccctl.so", stripped)
                    with self.assertRaisesRegex(ValueError, "Native CLI is stale"):
                        build.verify_native_payloads(archive, sdk)

    def test_rebuilds_init_before_embedding_and_rejects_stale_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            assets = root / "userspace/ksud/bin/aarch64"
            assets.mkdir(parents=True)
            (assets / "ksuinit").write_bytes(b"stale init")
            builtins = root / "compiler/lib/linux/libclang_rt.builtins-aarch64-android.a"
            builtins.parent.mkdir(parents=True)
            builtins.touch()
            calls = []

            def run(arguments, **kwargs):
                arguments = list(map(str, arguments))
                if "--print-resource-dir" in arguments:
                    return str(root / "compiler") + "\n"
                manifest = arguments[arguments.index("--manifest-path") + 1]
                calls.append((arguments[1], Path(manifest).parent.name))
                if arguments[1] == "clean":
                    return
                target_dir = Path(arguments[arguments.index("--target-dir") + 1])
                binary = target_dir / TARGET / "release" / Path(manifest).parent.name
                binary.parent.mkdir(parents=True, exist_ok=True)
                if binary.name == "ksuinit":
                    self.assertIn("+crt-static", kwargs["env"]["RUSTFLAGS"])
                    binary.write_bytes(init_elf())
                else:
                    # Model rust-embed reading the inputs at compilation time.
                    self.assertEqual((assets / "ksuinit").read_bytes(), init_elf())
                    binary.write_bytes(b"compiled-cli:" + (assets / "ksuinit").read_bytes())

            with mock.patch.multiple(build, ROOT=root, WORK=work, ABIS={TARGET: ABI}), \
                 mock.patch.object(build, "android_environment", return_value=({}, root / "clang")), \
                 mock.patch.object(build, "run", side_effect=run):
                build.build_native(root / "sdk", offline=True)
                self.assertEqual(calls, [("build", "ksuinit"), ("clean", "ksud"), ("build", "ksud")])
                cli = (root / f"manager/app/src/main/jniLibs/{ABI}/libnccctl.so").read_bytes()
                data = io.BytesIO()
                with zipfile.ZipFile(data, "w") as archive:
                    archive.writestr(f"lib/{ABI}/libnccctl.so", cli)
                with zipfile.ZipFile(data) as archive:
                    build.verify_native_payloads(archive)
                    (assets / "ksuinit").write_bytes(b"changed after build")
                    with self.assertRaisesRegex(ValueError, "stale or incomplete"):
                        build.verify_native_payloads(archive)
                    (assets / "ksuinit").write_bytes(init_elf())
                with zipfile.ZipFile(io.BytesIO(), "w") as archive:
                    archive.writestr(f"lib/{ABI}/libnccctl.so", b"previous CLI")
                    with self.assertRaisesRegex(ValueError, "stale or incomplete"):
                        build.verify_native_payloads(archive)

    def test_missing_init_cannot_be_certified_by_matching_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            manifest = {"version_code": build.VERSION_CODE, "version": build.VERSION_NAME,
                        "abis": {ABI: {"target": TARGET, "assets": {},
                                       "cli_sha256": build.sha256(b"CLI")}}}
            (work / "native-build.json").write_text(json.dumps(manifest))
            with mock.patch.multiple(build, WORK=work, ABIS={TARGET: ABI}), \
                 mock.patch.object(build, "asset_inventory", return_value={}), \
                 zipfile.ZipFile(io.BytesIO(), "w") as archive:
                archive.writestr(f"lib/{ABI}/libnccctl.so", b"CLI")
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    build.verify_native_payloads(archive)

    def test_failed_build_invalidates_previous_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            manifest = work / "native-build.json"
            manifest.write_text("old successful build")
            with mock.patch.multiple(build, WORK=work, ABIS={TARGET: ABI}), \
                 mock.patch.object(build, "build_ksuinit", side_effect=ValueError("build failed")):
                with self.assertRaisesRegex(ValueError, "build failed"):
                    build.build_native(work)
            self.assertFalse(manifest.exists())


class SigningEnvironmentTests(unittest.TestCase):
    def test_literal_values_and_environment_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("export STORE='$(do-not-execute);literal'\nKEY=from-file\n")
            args = SimpleNamespace(env_file=path, storepass_env="STORE", keypass_env="KEY")
            with mock.patch.dict(os.environ, {"KEY": "from-environment"}, clear=True):
                build.load_signing_environment(args)
                self.assertEqual(os.environ["STORE"], "$(do-not-execute);literal")
                self.assertEqual(os.environ["KEY"], "from-environment")

    def test_rejects_unknown_or_duplicate_keys_without_echoing_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            args = SimpleNamespace(env_file=path, storepass_env="STORE", keypass_env="KEY")
            for text in ("PATH=private-value", "STORE=one\nSTORE=private-value", "KEY='private-value"):
                path.write_text(text)
                with self.assertRaises(ValueError) as error:
                    build.load_signing_environment(args)
                self.assertNotIn("private-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
