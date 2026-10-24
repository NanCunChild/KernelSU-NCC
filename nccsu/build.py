#!/usr/bin/env python3
"""Offline NCCSU packaging. Never installs an APK or flashes a device."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "nccsu/.work"
OUT = ROOT / "nccsu/out"
PAYLOAD = "assets/ncc/runtime.jar"
LOADER = ROOT / "manager/app/src/main/java/dev/ncc/su/loader"
DEX_PATTERN = re.compile(r"classes(?:[2-9][0-9]*|1[0-9]+)?\.dex\Z")
ABIS = {"aarch64-linux-android": "arm64-v8a", "x86_64-linux-android": "x86_64"}


def run(args, *, cwd=ROOT, env=None, capture=False):
    print("+", " ".join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE if capture else None,
                          text=capture).stdout


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dex_entries(archive: zipfile.ZipFile):
    return sorted((n for n in archive.namelist() if DEX_PATTERN.fullmatch(n)),
                  key=lambda n: 1 if n == "classes.dex" else int(n[7:-4]))


def runtime_jar(archive: zipfile.ZipFile) -> bytes:
    names = dex_entries(archive)
    if not names or names[0] != "classes.dex":
        raise ValueError("Input APK has no primary DEX")
    if len(archive.namelist()) != len(set(archive.namelist())):
        raise ValueError("Duplicate ZIP entries are not allowed")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_STORED) as output:
        for name in names:
            content = archive.read(name)
            if not content.startswith(b"dex\n"):
                raise ValueError(f"Invalid DEX magic: {name}")
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            # Stored DEX data must be 4-byte aligned for direct ART mmap.
            offset = output.fp.tell() + 30 + len(name.encode("utf-8"))
            if offset % 4:
                padding = (-offset - 4) % 4
                info.extra = struct.pack("<HH", 0xFFFF, padding) + bytes(padding)
            output.writestr(info, content)
    return data.getvalue()


def strip_signature_entry(name: str) -> bool:
    upper = name.upper()
    return upper.startswith("META-INF/") and (
        upper.endswith((".SF", ".RSA", ".DSA", ".EC")) or upper == "META-INF/MANIFEST.MF")


def repack(source: Path, destination: Path, shell_dex: bytes, payload: bytes):
    if not shell_dex.startswith(b"dex\n"):
        raise ValueError("Invalid bootstrap DEX")
    if not payload or len(payload) > 128 * 1024 * 1024:
        raise ValueError("Invalid runtime size")
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(destination, "w") as output:
        if PAYLOAD in original.namelist():
            raise ValueError("Input APK is already bootstrapped")
        for item in original.infolist():
            if DEX_PATTERN.fullmatch(item.filename) or strip_signature_entry(item.filename):
                continue
            # zipalign is run after repacking, before signing.
            output.writestr(item, original.read(item))
        for name, data in (("classes.dex", shell_dex), (PAYLOAD, payload)):
            item = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            output.writestr(item, data)


def build_native(sdk: Path):
    ndk = sdk / "ndk/29.0.14206865"
    toolchain = ndk / "toolchains/llvm/prebuilt/linux-x86_64"
    if not toolchain.is_dir():
        raise SystemExit(f"Missing NDK: {ndk}")
    for target, abi in ABIS.items():
        compiler = toolchain / "bin" / f"{target}29-clang"
        env = os.environ.copy()
        env.update({
            "ANDROID_NDK_HOME": str(ndk),
            "ANDROID_NDK_ROOT": str(ndk),
            "CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER": str(compiler),
            "CC_" + target.replace("-", "_"): str(compiler),
            "AR_" + target.replace("-", "_"): str(toolchain / "bin/llvm-ar"),
            "BINDGEN_EXTRA_CLANG_ARGS_" + target.replace("-", "_"):
                f"--target={target}29 --sysroot={toolchain}/sysroot "
                f"-I{toolchain}/sysroot/usr/include/{target}",
        })
        run(["cargo", "build", "--locked", "--release", "--target", target,
             "--manifest-path", "userspace/ksud/Cargo.toml"], env=env)
        binary = ROOT / f"userspace/ksud/target/{target}/release/ksud"
        destination = ROOT / f"manager/app/src/main/jniLibs/{abi}/libnccctl.so"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, destination)


def build_apk(sdk: Path, gradle: str):
    for abi in ABIS.values():
        if not (ROOT / f"manager/app/src/main/jniLibs/{abi}/libnccctl.so").is_file():
            raise SystemExit(f"Missing native CLI for {abi}; run --stage native first")
    env = os.environ.copy()
    env["ANDROID_HOME"] = env["ANDROID_SDK_ROOT"] = str(sdk)
    run([gradle, ":app:assembleRelease", "--no-daemon", "--console=plain"],
        cwd=ROOT / "manager", env=env)


def compile_loader(sdk: Path, tools: Path, digest: str) -> bytes:
    directory = WORK / "bootstrap"
    if directory.exists():
        shutil.rmtree(directory)
    directory.mkdir(parents=True)
    classes = directory / "classes"
    classes.mkdir()
    spec = directory / "RuntimeSpec.java"
    spec.write_text((LOADER / "RuntimeSpec.java").read_text().replace(
        'SHA256 = ""', f'SHA256 = "{digest}"'))
    android = sdk / "platforms/android-36/android.jar"
    run(["javac", "--release", "17", "-cp", android, "-d", classes,
         LOADER / "EntryFactory.java", spec])
    jar = directory / "bootstrap.jar"
    run(["jar", "--create", "--file", jar, "-C", classes, "."])
    dexdir = directory / "dex"
    dexdir.mkdir()
    run([tools / "d8", "--release", "--min-api", "29", "--lib", android,
         "--output", dexdir, jar])
    return (dexdir / "classes.dex").read_bytes()


def sign(apk: Path, output: Path, tools: Path, args):
    aligned = WORK / (output.stem + "-aligned.apk")
    run([tools / "zipalign", "-f", "-P", "16", "4", apk, aligned])
    run([tools / "apksigner", "sign", "--ks", args.keystore,
         "--ks-key-alias", args.alias, "--ks-pass", "env:" + args.storepass_env,
         "--key-pass", "env:" + args.keypass_env,
         "--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
         "--v3-signing-enabled", "false", "--v4-signing-enabled", "false",
         "--out", output, aligned])
    run([tools / "apksigner", "verify", "--verbose", "--print-certs", output])
    run([tools / "zipalign", "-c", "-P", "16", "4", output])


def export_certificate(args):
    cert = OUT / "ncc-lab-release-cert.der"
    # keytool refuses to overwrite certificates on some JDKs; export via stdout.
    data = subprocess.run(["keytool", "-exportcert", "-keystore", str(args.keystore),
                           "-alias", args.alias, "-storepass:env", args.storepass_env],
                          check=True, stdout=subprocess.PIPE).stdout
    cert.write_bytes(data)
    identity = {"package": "dev.ncc.su", "certificate_sha256": sha256(data),
                "certificate_size": len(data), "alias": args.alias}
    (OUT / "signing-public.json").write_text(json.dumps(identity, indent=2) + "\n")
    (OUT / "kernel-signing.mk").write_text(
        "# Include/pass these parameters when building the matching KernelSU-Next backend.\n"
        f"KSU_NEXT_MANAGER_SIZE := 0x{len(data):x}\n"
        f"KSU_NEXT_MANAGER_HASH := {sha256(data)}\n"
        "KSU_MANAGER_PACKAGE := dev.ncc.su\n")
    return identity


def package(sdk: Path, args):
    for name in (args.storepass_env, args.keypass_env):
        if not os.environ.get(name):
            raise SystemExit(f"Set {name} in the environment (no password is stored in source)")
    tools = sdk / "build-tools/36.1.0"
    metadata = ROOT / "manager/app/build/outputs/apk/release/output-metadata.json"
    meta = json.loads(metadata.read_text())
    source = metadata.parent / meta["elements"][0]["outputFile"]
    with zipfile.ZipFile(source) as archive:
        runtime = runtime_jar(archive)
        natives = sorted(n for n in archive.namelist() if n.startswith("lib/") and n.endswith(".so"))
        for abi in ABIS.values():
            for name in ("libnccctl.so", "libnccbridge.so", "libnccadb.so"):
                if f"lib/{abi}/{name}" not in natives:
                    raise ValueError(f"Required native payload missing: {abi}/{name}")
        for name in natives:
            if Path(name).name in ("libksud.so", "libkernelsu.so", "libadbroot.so"):
                raise ValueError(f"Old native identity remains: {name}")
    digest = sha256(runtime)
    shell = compile_loader(sdk, tools, digest)
    unsigned = WORK / "nccsu-bootstrap-unsigned.apk"
    repack(source, unsigned, shell, runtime)
    identity = export_certificate(args)
    sign(source, OUT / "NCCSU-full.apk", tools, args)
    sign(unsigned, OUT / "NCCSU-bootstrap.apk", tools, args)
    report = {
        "base_commit": run(["git", "rev-parse", "HEAD"], capture=True).strip(),
        "version": meta["elements"][0]["versionName"],
        "version_code": meta["elements"][0]["versionCode"],
        "identity": identity,
        "runtime_sha256": digest,
        "runtime_bytes": len(runtime),
        "bootstrap_dex_bytes": len(shell),
        "native_entries": natives,
        "artifacts": {p.name: {"sha256": sha256(p.read_bytes()), "bytes": p.stat().st_size}
                      for p in sorted(OUT.glob("NCCSU-*.apk"))},
        "kernel_payload_note": "Kernel modules must be built with the exported certificate parameters.",
    }
    (OUT / "build-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("all", "native", "apk", "package"), default="all")
    parser.add_argument("--sdk", type=Path,
                        default=Path(os.environ.get("ANDROID_HOME", str(Path.home() / "Android/Sdk"))))
    parser.add_argument("--gradle", default="./gradlew")
    parser.add_argument("--keystore", type=Path,
                        default=Path.home() / "keys/android_dev/ncc-lab-release-key.jks")
    parser.add_argument("--alias", default="ncc-lab-android-release-key")
    parser.add_argument("--storepass-env", default="NCCSU_STORE_PASSWORD")
    parser.add_argument("--keypass-env", default="NCCSU_KEY_PASSWORD")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    if args.stage in ("all", "native"):
        build_native(args.sdk)
    if args.stage in ("all", "apk"):
        build_apk(args.sdk, args.gradle)
    if args.stage in ("all", "package"):
        package(args.sdk, args)


if __name__ == "__main__":
    main()
