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


def release_version():
    properties = dict(line.split("=", 1) for line in
                      (ROOT / "nccsu/version.properties").read_text().splitlines()
                      if line and not line.startswith("#"))
    code, name = int(properties["versionCode"]), properties["versionName"]
    if not 0 < code < 2100000000 or not re.fullmatch(r"v[0-9][A-Za-z0-9._-]*", name):
        raise ValueError("Invalid NCCSU release version")
    return code, name


VERSION_CODE, VERSION_NAME = release_version()
WORK = ROOT / "nccsu/.work" / VERSION_NAME
OUT = ROOT / "nccsu/out" / VERSION_NAME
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


def load_signing_environment(args):
    """Read only signing variables, as literal values; never execute a dotenv file."""
    if not args.env_file:
        return
    allowed = {args.storepass_env, args.keypass_env}
    values = {}
    for number, line in enumerate(args.env_file.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export[ \t]+", "", line)
        name, separator, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not separator or name not in allowed or name in values:
            raise ValueError(f"Invalid signing environment entry at line {number}")
        if value.startswith(("'", '"')):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError(f"Unclosed signing environment value at line {number}")
            value = value[1:-1]
        values[name] = value
    for name, value in values.items():
        os.environ.setdefault(name, value)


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


def android_environment(sdk: Path, target: str, api: int = 29):
    ndk = sdk / "ndk/29.0.14206865"
    toolchain = ndk / "toolchains/llvm/prebuilt/linux-x86_64"
    if not toolchain.is_dir():
        raise SystemExit(f"Missing NDK: {ndk}")
    compiler = toolchain / "bin" / f"{target}{api}-clang"
    env = os.environ.copy()
    env.update({
        "ANDROID_NDK_HOME": str(ndk),
        "ANDROID_NDK_ROOT": str(ndk),
        "CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER": str(compiler),
        "CC_" + target.replace("-", "_"): str(compiler),
        "AR_" + target.replace("-", "_"): str(toolchain / "bin/llvm-ar"),
        "BINDGEN_EXTRA_CLANG_ARGS_" + target.replace("-", "_"):
            f"--target={target}{api} --sysroot={toolchain}/sysroot "
            f"-I{toolchain}/sysroot/usr/include/{target}",
    })
    return env, compiler


def validate_init_elf(data: bytes, target: str):
    machine = {"aarch64-linux-android": 183, "x86_64-linux-android": 62}[target]
    if (len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or
            int.from_bytes(data[18:20], "little") != machine or
            int.from_bytes(data[16:18], "little") not in (2, 3)):
        raise ValueError(f"Invalid ksuinit ELF architecture/type: {target}")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    if size < 56 or not count or offset + size * count > len(data):
        raise ValueError("Invalid ksuinit program headers")
    loadable = False
    for index in range(count):
        kind, _, start, _, _, length, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset + size * index)
        if kind == 3:  # PT_INTERP: early init cannot depend on Android's linker.
            raise ValueError("ksuinit must be static (PT_INTERP found)")
        if start + length > len(data):
            raise ValueError("Truncated ksuinit segment")
        loadable |= kind == 1
        if kind == 2:  # PT_DYNAMIC is permitted for static PIE, but not DT_NEEDED.
            if length % 16:
                raise ValueError("Invalid ksuinit dynamic table")
            for position in range(start, start + length, 16):
                tag, _ = struct.unpack_from("<QQ", data, position)
                if tag == 0:
                    break
                if tag == 1:
                    raise ValueError("ksuinit must be static (DT_NEEDED found)")
    if not loadable:
        raise ValueError("ksuinit has no loadable segment")


def asset_inventory(target: str):
    directory = ROOT / "userspace/ksud/bin" / target.split("-", 1)[0]
    return {str(path.relative_to(directory)): sha256(path.read_bytes())
            for path in sorted(directory.rglob("*")) if path.is_file()}


def build_ksuinit(sdk: Path, target: str, *, offline=False):
    env, compiler = android_environment(sdk, target, api=26)
    resource = Path(run([compiler, "--print-resource-dir"], capture=True).strip())
    arch = "aarch64" if target.startswith("aarch64-") else "x86_64"
    builtins = resource / f"lib/linux/libclang_rt.builtins-{arch}-android.a"
    if not builtins.is_file():
        raise SystemExit(f"Missing compiler runtime: {builtins}")
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["RUSTFLAGS"] = ("-C target-feature=+crt-static -C link-arg=-Wl,-z,max-page-size=16384 "
                        f"-C link-arg=-Wno-unused-command-line-argument -C link-arg={builtins}")
    target_dir = ROOT / "userspace/ksuinit/target"
    run(["cargo", "build", "--locked", *(["--offline"] if offline else []),
         "--release", "--bin", "ksuinit", "--target", target, "--target-dir", target_dir,
         "--manifest-path", ROOT / "userspace/ksuinit/Cargo.toml"], env=env)
    binary = target_dir / target / "release/ksuinit"
    validate_init_elf(binary.read_bytes(), target)
    destination = ROOT / "userspace/ksud/bin" / arch / "ksuinit"
    shutil.copy2(binary, destination)


def build_native(sdk: Path, *, offline=False):
    WORK.mkdir(parents=True, exist_ok=True)
    manifest = WORK / "native-build.json"
    manifest.unlink(missing_ok=True)
    natives = {}
    for target, abi in ABIS.items():
        build_ksuinit(sdk, target, offline=offline)
        assets = asset_inventory(target)
        env, _ = android_environment(sdk, target)
        target_dir = ROOT / "userspace/ksud/target"
        # rust-embed may not invalidate its compressed assets when a binary changes.
        run(["cargo", "clean", "-p", "ksud", "--target", target, "--target-dir", target_dir,
             "--manifest-path", ROOT / "userspace/ksud/Cargo.toml"], env=env)
        run(["cargo", "build", "--locked", *(["--offline"] if offline else []),
             "--release", "--target", target, "--target-dir", target_dir,
             "--manifest-path", ROOT / "userspace/ksud/Cargo.toml"], env=env)
        if assets != asset_inventory(target):
            raise ValueError(f"Embedded assets changed during compilation: {target}")
        binary = ROOT / f"userspace/ksud/target/{target}/release/ksud"
        destination = ROOT / f"manager/app/src/main/jniLibs/{abi}/libnccctl.so"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, destination)
        natives[abi] = {"target": target, "cli_sha256": sha256(binary.read_bytes()), "assets": assets}
    manifest.write_text(json.dumps({"version_code": VERSION_CODE, "version": VERSION_NAME,
                                    "abis": natives}, indent=2) + "\n")


def build_apk(sdk: Path, gradle: str, *, offline=False):
    for abi in ABIS.values():
        if not (ROOT / f"manager/app/src/main/jniLibs/{abi}/libnccctl.so").is_file():
            raise SystemExit(f"Missing native CLI for {abi}; run --stage native first")
    env = os.environ.copy()
    env["ANDROID_HOME"] = env["ANDROID_SDK_ROOT"] = str(sdk)
    run([gradle, ":app:assembleRelease", "--no-daemon", "--console=plain",
         *(["--offline"] if offline else [])],
        cwd=ROOT / "manager", env=env)


def stripped_cli(source: Path, sdk: Path) -> bytes:
    strip = sdk / "ndk/29.0.14206865/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
    with tempfile.TemporaryDirectory(prefix="nccsu-strip-") as directory:
        output = Path(directory) / "libnccctl.so"
        # Match AGP's stripReleaseDebugSymbols transformation exactly. Never
        # trust an intermediate output solely because Gradle produced it.
        run([strip, "--strip-unneeded", "-o", output, source])
        return output.read_bytes()


def verify_native_payloads(archive, sdk: Path | None = None):
    manifest = json.loads((WORK / "native-build.json").read_text())
    if (manifest["version_code"], manifest["version"]) != (VERSION_CODE, VERSION_NAME):
        raise ValueError("Native build metadata is stale; rebuild with --stage native")
    for abi in ABIS.values():
        entry = manifest["abis"][abi]
        if "ksuinit" not in entry["assets"] or entry["assets"] != asset_inventory(entry["target"]):
            raise ValueError(f"Native assets are stale or incomplete: {abi}; rebuild native and APK stages")
        source = ROOT / f"manager/app/src/main/jniLibs/{abi}/libnccctl.so"
        if sha256(source.read_bytes()) != entry["cli_sha256"]:
            raise ValueError(f"Native CLI is stale or incomplete: {abi}; rebuild the native stage")
        packaged = archive.read(f"lib/{abi}/libnccctl.so")
        packaged_hash = sha256(packaged)
        transformation = "none"
        if packaged_hash != entry["cli_sha256"]:
            if sdk is None or packaged != stripped_cli(source, sdk):
                raise ValueError(f"Native APK payload is stale or incomplete: {abi}; rebuild the APK stage")
            transformation = "ndk-strip-unneeded"
        entry["apk_cli_sha256"] = packaged_hash
        entry["apk_transformation"] = transformation
    return manifest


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
    if (meta["elements"][0]["versionCode"], meta["elements"][0]["versionName"]) != (VERSION_CODE, VERSION_NAME):
        raise ValueError("APK metadata is stale; rebuild the app for the current NCCSU version")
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
        native_build = verify_native_payloads(archive, sdk)
    digest = sha256(runtime)
    shell = compile_loader(sdk, tools, digest)
    unsigned = WORK / "nccsu-bootstrap-unsigned.apk"
    repack(source, unsigned, shell, runtime)
    identity = export_certificate(args)
    sign(source, OUT / "NCCSU-full.apk", tools, args)
    sign(unsigned, OUT / "NCCSU-bootstrap.apk", tools, args)
    report = {
        "base_commit": run(["git", "rev-parse", "HEAD"], capture=True).strip(),
        "source_dirty": bool(run(["git", "status", "--porcelain"], capture=True).strip()),
        "version": meta["elements"][0]["versionName"],
        "version_code": meta["elements"][0]["versionCode"],
        "identity": identity,
        "runtime_sha256": digest,
        "runtime_bytes": len(runtime),
        "bootstrap_dex_bytes": len(shell),
        "native_entries": natives,
        "native_build": native_build,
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
    parser.add_argument("--offline", action="store_true", help="Use cached Cargo and Gradle dependencies")
    parser.add_argument("--keystore", type=Path,
                        default=Path.home() / "keys/android_dev/ncc-lab-release-key.jks")
    parser.add_argument("--alias", default="ncc-lab-android-release-key")
    parser.add_argument("--storepass-env", default="NCCSU_STORE_PASSWORD")
    parser.add_argument("--keypass-env", default="NCCSU_KEY_PASSWORD")
    parser.add_argument("--env-file", type=Path, help="Optional literal signing KEY=value file (not a shell script)")
    args = parser.parse_args()
    load_signing_environment(args)
    OUT.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    if args.stage in ("all", "native"):
        build_native(args.sdk, offline=args.offline)
    if args.stage in ("all", "apk"):
        build_apk(args.sdk, args.gradle, offline=args.offline)
    if args.stage in ("all", "package"):
        package(args.sdk, args)


if __name__ == "__main__":
    main()
