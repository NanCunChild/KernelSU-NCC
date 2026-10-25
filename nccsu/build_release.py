#!/usr/bin/env python3
"""Build a paired NCCSU kernel/CLI/APK release. No device installation or flashing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import build


DDK = "ghcr.io/ylarod/ddk-min@sha256:fd3ec5cc71d7f2716212e9df8d5674a9afe68fb769282fcac87b83f207f949ee"
KMI = "android16-6.12"


def source_fingerprint():
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
         "--", "kernel", "uapi", "manager", "userspace", "nccsu", ".github",
         "build.sh", ".gitignore", ".env.example"], cwd=build.ROOT)
    digest = hashlib.sha256()
    for name in sorted(set(names.split(b"\0")) - {b""}):
        path = build.ROOT / os.fsdecode(name)
        digest.update(name + b"\0")
        if path.is_symlink():
            digest.update(b"symlink\0" + os.fsencode(os.readlink(path)))
        elif path.is_file():
            digest.update(path.read_bytes())
        else:
            digest.update(b"deleted")
        digest.update(b"\0")
    return digest.hexdigest()


def local_backend_context(kernel_dir, llvm_bin):
    kernel_dir, llvm_bin = kernel_dir.resolve(), llvm_bin.resolve()
    for name in ("Makefile", ".config", "Module.symvers", "vmlinux",
                 "include/config/kernel.release", "include/generated/autoconf.h", "usr/include/linux/unistd.h"):
        if not (kernel_dir / name).is_file():
            raise ValueError(f"Prepared GKI build directory is missing {name}: {kernel_dir}")
    config = (kernel_dir / ".config").read_text()
    release = (kernel_dir / "include/config/kernel.release").read_text().strip()
    # Some prepared GKI/DDK trees use releases such as 6.12.76-4k, without
    # the Android generation. In that case require the explicit KMI directory.
    android16 = re.search(r"-android16(?:-|$)", release) or kernel_dir.name == KMI
    if (not re.search(r"^CONFIG_ARM64=y$", config, re.M) or
            not re.match(r"^6\.12\.\d+(?:-|$)", release) or not android16):
        raise ValueError(f"Local kernel must be arm64 {KMI}; found {release}")
    for name in ("clang", "clang++", "ld.lld", "llvm-ar", "llvm-nm", "llvm-objcopy", "llvm-objdump", "llvm-strip"):
        if not os.access(llvm_bin / name, os.X_OK):
            raise ValueError(f"Kernel LLVM tool is missing or not executable: {llvm_bin / name}")
    return {"mode": "local", "kernel_dir": str(kernel_dir), "llvm_bin": str(llvm_bin),
            "kernel_release": release, "config_sha256": build.sha256(config.encode()),
            "symvers_sha256": build.sha256((kernel_dir / "Module.symvers").read_bytes())}


def prepare_backend(certificate, *, kernel_dir=None, llvm_bin=None):
    if (kernel_dir is None) != (llvm_bin is None):
        raise ValueError("Use --kernel-dir and --llvm-bin together for a local kernel build")
    context = (local_backend_context(kernel_dir, llvm_bin) if kernel_dir is not None
               else {"mode": "docker", "ddk_image": DDK})
    data = certificate.read_bytes()
    identity = {"package": "dev.ncc.su", "certificate_sha256": build.sha256(data),
                "certificate_size": len(data)}
    build.WORK.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="backend-", dir=build.WORK))
    for directory in ("kernel", "uapi"):
        shutil.copytree(build.ROOT / directory, stage / directory, symlinks=True,
                        ignore=shutil.ignore_patterns("*.o", "*.ko", "*.mod", "*.mod.c",
                                                     ".*.cmd", ".*.d", "Module.symvers",
                                                     "modules.order", "compile_commands.json",
                                                     "check_symbol", "runner.elf"))
    (stage / "nccsu").mkdir()
    shutil.copy2(build.ROOT / "nccsu/version.properties", stage / "nccsu/version.properties")
    if kernel_dir is not None:
        llvm = Path(context["llvm_bin"])
        command = ["make", "-C", str(stage / "kernel"), f"KDIR={context['kernel_dir']}",
                   "CONFIG_KSU=m", "ARCH=arm64", f"LLVM={llvm}/", "LLVM_IAS=1",
                   f"CC={llvm / 'clang'}", f"HOSTCC={llvm / 'clang'}", f"HOSTCXX={llvm / 'clang++'}"]
    else:
        command = [
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
            "--mount", f"type=bind,src={stage},dst=/work", "--workdir", "/work/kernel",
            "--env", "CONFIG_KSU=m", "--env", "CC=clang", DDK, "make",
        ]
    command += [
        "KSU_GIT_VERSION_VALID=1", f"KSU_GIT_VERSION={build.VERSION_CODE - 30000}",
        f"KSU_GIT_TAG={build.VERSION_NAME}",
        f"KSU_NEXT_MANAGER_SIZE=0x{len(data):x}",
        f"KSU_NEXT_MANAGER_HASH={identity['certificate_sha256']}",
        "KSU_MANAGER_PACKAGE=dev.ncc.su",
    ]
    (stage / "build-command.json").write_text(json.dumps(command, indent=2) + "\n")
    (stage / "build-context.json").write_text(json.dumps(context, indent=2) + "\n")
    return stage, command, identity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only", action="store_true",
                        help="Stage kernel sources and command only; no compilation or signing")
    parser.add_argument("--certificate", type=Path,
                        default=build.ROOT / "nccsu/out/ncc-lab-release-cert.der",
                        help="Previously exported public certificate, used only with --prepare-only")
    parser.add_argument("--sdk", type=Path,
                        default=Path(os.environ.get("ANDROID_HOME", str(Path.home() / "Android/Sdk"))))
    parser.add_argument("--gradle", default="./gradlew")
    parser.add_argument("--offline", action="store_true", help="Use cached Cargo and Gradle dependencies")
    parser.add_argument("--kernel-dir", type=Path, help="Prepared arm64 android16-6.12 GKI build directory; bypasses Docker")
    parser.add_argument("--llvm-bin", type=Path, help="Matching kernel LLVM bin directory (requires --kernel-dir)")
    parser.add_argument("--keystore", type=Path,
                        default=Path.home() / "keys/android_dev/ncc-lab-release-key.jks")
    parser.add_argument("--alias", default="ncc-lab-android-release-key")
    parser.add_argument("--storepass-env", default="NCCSU_STORE_PASSWORD")
    parser.add_argument("--keypass-env", default="NCCSU_KEY_PASSWORD")
    parser.add_argument("--env-file", type=Path, help="Optional literal signing KEY=value file (not a shell script)")
    args = parser.parse_args()
    if not args.prepare_only:
        build.load_signing_environment(args)
    before = source_fingerprint()
    if args.prepare_only:
        certificate = args.certificate
    else:
        for name in (args.storepass_env, args.keypass_env):
            if not os.environ.get(name):
                raise SystemExit(f"Set {name} in the environment; the release key is not replaced")
        # Use the actual signing certificate to configure manager authentication.
        build.OUT.mkdir(parents=True, exist_ok=True)
        build.export_certificate(args)
        certificate = build.OUT / "ncc-lab-release-cert.der"
    stage, command, identity = prepare_backend(certificate, kernel_dir=args.kernel_dir, llvm_bin=args.llvm_bin)
    print(f"Prepared {build.VERSION_NAME} ({build.VERSION_CODE}): {stage}", flush=True)
    if args.prepare_only:
        print("Source preparation only: no new .ko or APK has been produced.")
        return

    build.run(command)
    module = stage / "kernel/kernelsu.ko"
    elf = module.read_bytes()
    if (elf[:6] != b"\x7fELF\x02\x01" or int.from_bytes(elf[18:20], "little") != 183 or
            identity["certificate_sha256"].encode() not in elf or
            build.VERSION_NAME.encode() not in elf):
        raise ValueError("Backend architecture/version/manager identity check failed")
    backend = build.OUT / "backend"
    backend.mkdir(parents=True, exist_ok=True)
    module_name = f"{KMI}_kernelsu.ko"
    shutil.copy2(module, backend / module_name)
    shutil.copy2(module, build.ROOT / "userspace/ksud/bin/aarch64" / module_name)

    # Never advertise a second KMI backed by an unpaired module left in bin/.
    for target in build.ABIS:
        modules = {name for name in build.asset_inventory(target) if name.endswith("_kernelsu.ko")}
        expected = {module_name} if target == "aarch64-linux-android" else set()
        if modules != expected:
            raise ValueError(f"Unexpected kernel payloads for {target}: {sorted(modules)}")
    build.build_native(args.sdk, offline=args.offline)
    build.build_apk(args.sdk, args.gradle, offline=args.offline)
    if source_fingerprint() != before:
        raise RuntimeError("Sources changed during compilation; rebuild before signing")
    build.package(args.sdk, args)
    if source_fingerprint() != before:
        raise RuntimeError("Sources changed during release; discard these artifacts and rebuild")
    report_path = build.OUT / "build-report.json"
    report = json.loads(report_path.read_text())
    for key, value in identity.items():
        if report["identity"][key] != value:
            raise ValueError("APK signer and kernel manager identity do not match")
    if report["native_build"]["abis"]["arm64-v8a"]["assets"][module_name] != build.sha256(elf):
        raise ValueError("APK native build does not contain this release's backend")
    init_paths = []
    for target in build.ABIS:
        arch = target.split("-", 1)[0]
        destination = backend / arch / "ksuinit"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(build.ROOT / "userspace/ksud/bin" / arch / "ksuinit", destination)
        init_paths.append(destination)
    report.update({
        "source_fingerprint": before,
        "backend": {"kmi": KMI, **json.loads((stage / "build-context.json").read_text()), "sha256": build.sha256(elf),
                    "artifact": f"backend/{module_name}",
                    "symbol_check_passed": True, "device_runtime_verified": False},
        "kernel_payload_note": "Both CLIs rebuilt with fresh static ksuinit; only arm64 android16-6.12 includes a paired backend. Installing the APK alone does not replace the running module.",
    })
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    paths = [build.OUT / "NCCSU-full.apk", build.OUT / "NCCSU-bootstrap.apk", backend / module_name, *init_paths]
    (build.OUT / "SHA256SUMS").write_text("".join(
        f"{build.sha256(path.read_bytes())}  {path.relative_to(build.OUT)}\n" for path in paths))
    print(f"Paired release: {build.OUT}")


if __name__ == "__main__":
    main()
