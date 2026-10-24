import io
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

from build import PAYLOAD, repack, runtime_jar, sha256


class PackagingTests(unittest.TestCase):
    def make_apk(self, path, extra=()):
        with zipfile.ZipFile(path, "w") as apk:
            for name, data in [
                ("AndroidManifest.xml", b"binary-manifest"),
                ("resources.arsc", b"resources"),
                ("classes.dex", b"dex\n035\0primary"),
                ("classes2.dex", b"dex\n035\0secondary"),
                ("lib/arm64-v8a/libnccctl.so", b"\x7fELF-cli"),
                ("META-INF/LICENSE", b"license must survive"),
                ("META-INF/CERT.SF", b"obsolete signature"),
                ("META-INF/CERT.RSA", b"obsolete signer"),
                *extra,
            ]:
                apk.writestr(name, data)

    def test_split_preserves_resources_native_and_license(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory)/"in.apk", Path(directory)/"out.apk"
            self.make_apk(source)
            with zipfile.ZipFile(source) as apk:
                runtime = runtime_jar(apk)
            repack(source, output, b"dex\n035\0loader", runtime)
            with zipfile.ZipFile(output) as packed, zipfile.ZipFile(source) as original:
                self.assertNotIn("classes2.dex", packed.namelist())
                self.assertNotIn("META-INF/CERT.SF", packed.namelist())
                self.assertNotIn("META-INF/CERT.RSA", packed.namelist())
                self.assertEqual(packed.read("classes.dex"), b"dex\n035\0loader")
                for name in ("AndroidManifest.xml", "resources.arsc", "META-INF/LICENSE",
                             "lib/arm64-v8a/libnccctl.so"):
                    self.assertEqual(packed.read(name), original.read(name))
                self.assertEqual(sha256(packed.read(PAYLOAD)), sha256(runtime))
                with zipfile.ZipFile(io.BytesIO(packed.read(PAYLOAD))) as nested:
                    self.assertEqual(nested.namelist(), ["classes.dex", "classes2.dex"])
                    for name in nested.namelist():
                        self.assertEqual(nested.read(name), original.read(name))
                        info = nested.getinfo(name)
                        self.assertEqual((info.header_offset + 30 + len(name) + len(info.extra)) % 4, 0)

    def test_duplicate_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/"bad.apk"
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                self.make_apk(source, [("classes.dex", b"dex\n035\0shadow")])
            with zipfile.ZipFile(source) as apk, self.assertRaises(ValueError):
                runtime_jar(apk)

    def test_runtime_is_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/"in.apk"
            self.make_apk(source)
            with zipfile.ZipFile(source) as apk:
                self.assertEqual(runtime_jar(apk), runtime_jar(apk))

    def test_repacking_a_bootstrap_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory)/"in.apk", Path(directory)/"out.apk"
            self.make_apk(source, [(PAYLOAD, b"old-runtime")])
            with self.assertRaises(ValueError):
                repack(source, output, b"dex\n035\0loader", b"runtime")


if __name__ == "__main__":
    unittest.main()
