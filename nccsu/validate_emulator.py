#!/usr/bin/env python3
"""Destructive to NCCSU app data on the specified disposable emulator only."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import time

from build import ROOT, WORK, OUT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--sdk", type=Path, default=Path.home() / "Android/Sdk")
    args = parser.parse_args()
    if not re.fullmatch(r"emulator-\d+", args.serial):
        raise SystemExit("This test only accepts an explicit emulator serial")
    adb = [str(args.sdk / "platform-tools/adb"), "-s", args.serial]
    result_dir = OUT / "validation"
    result_dir.mkdir(exist_ok=True)
    results = []

    def command(argv):
        return subprocess.run(list(map(str, argv)), check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60).stdout

    def device(*argv):
        return command(adb + list(argv))

    def record(name, value):
        (result_dir / (name + ".txt")).write_text(value)
        results.append(name)
        print("PASS:", name, flush=True)

    if device("shell", "getprop", "ro.kernel.qemu").strip() != "1":
        raise SystemExit("The selected target is not an emulator")
    device("root")
    device("wait-for-device")
    if device("shell", "id", "-u").strip() != "0":
        raise SystemExit("A rootable AOSP emulator is required")

    probe = WORK / "probe"
    for name in ("classes", "dex"):
        (probe / name).mkdir(parents=True, exist_ok=True)
    android = args.sdk / "platforms/android-36/android.jar"
    command(["javac", "--release", "17", "-cp", android, "-d", probe / "classes",
             ROOT / "nccsu/tests/RuntimeProbe.java"])
    command(["jar", "--create", "--file", probe / "probe.jar", "-C", probe / "classes", "."])
    command([args.sdk / "build-tools/36.1.0/d8", "--release", "--min-api", "29",
             "--lib", android, "--output", probe / "dex", probe / "probe.jar"])
    device("push", str(probe / "dex/classes.dex"), "/data/local/tmp/nccsu-probe.dex")
    mapping = (ROOT / "manager/app/build/outputs/mapping/release/mapping.txt").read_text()
    def mapped(name):
        return re.search(r"^" + re.escape(name) + r" -> ([\w.$]+):$", mapping, re.M)[1]
    probe_command = ("CLASSPATH=/data/local/tmp/nccsu-probe.dex app_process /system/bin "
                     "dev.ncc.validation.RuntimeProbe " + mapped("dev.ncc.su.ui.PackageService")
                     + " " + mapped("rikka.parcelablelist.ParcelableListSlice"))

    def launch(name):
        device("shell", "am", "force-stop", "dev.ncc.su")
        device("logcat", "-c")
        text = device("shell", "am", "start", "-W", "-n", "dev.ncc.su/.ui.Dashboard")
        time.sleep(2)
        pid = device("shell", "pidof", "dev.ncc.su").strip()
        log = device("logcat", "-d", "-s", "AndroidRuntime:E")
        if "Status: ok" not in text or not pid or "FATAL EXCEPTION" in log:
            raise AssertionError(text + log)
        record(name, text + "PID=" + pid + "\n" + log)

    def root_probe(name):
        text = device("shell", probe_command)
        if "RUNTIME_PROBE=PASS" not in text:
            raise AssertionError(text)
        record(name, text)

    report = json.loads((OUT / "build-report.json").read_text())
    cache = "/data/user/0/dev.ncc.su/code_cache/ncc-runtime"
    runtime = cache + "/" + report["runtime_sha256"] + ".jar"
    def cache_check(name):
        text = device("shell", "sha256sum", runtime)
        if text.split()[0] != report["runtime_sha256"]:
            raise AssertionError(text)
        uid = device("shell", "stat", "-c", "%u", "/data/user/0/dev.ncc.su").strip()
        stat = device("shell", "stat", "-c", "%a:%u", runtime).strip()
        if stat != "400:" + uid:
            raise AssertionError("Invalid runtime owner/mode: " + stat)
        record(name, text + stat + "\n")

    device("install", "-r", str(OUT / "NCCSU-full.apk"))
    device("shell", "pm", "clear", "dev.ncc.su")
    launch("full-cold-start")
    root_probe("full-root-service")
    device("install", "-r", str(OUT / "NCCSU-bootstrap.apk"))
    launch("full-to-bootstrap")
    root_probe("bootstrap-root-service")
    cache_check("bootstrap-cache")
    device("shell", "am", "force-stop", "dev.ncc.su")
    device("shell", "printf corrupt > " + runtime)
    launch("corrupt-cache-recovery")
    cache_check("recovered-cache")
    device("shell", "am", "force-stop", "dev.ncc.su")
    device("shell", "rm", "-rf", cache)
    root_probe("root-first-extraction")
    cache_check("root-created-cache-owner")
    launch("app-after-root-extraction")
    device("install", "-r", str(OUT / "NCCSU-full.apk"))
    launch("bootstrap-to-full")
    device("install", "-r", str(OUT / "NCCSU-bootstrap.apk"))
    launch("final-bootstrap")
    apk_path = device("shell", "pm", "path", "dev.ncc.su").strip().removeprefix("package:")
    native = apk_path.removesuffix("/base.apk") + "/lib/x86_64/libnccctl.so"
    record("native-cli-version", device("shell", native, "--version"))
    record("device", device("shell", "getprop", "ro.build.fingerprint")
           + device("shell", "getprop", "ro.build.version.sdk"))
    with (result_dir / "bootstrap-home.png").open("wb") as output:
        subprocess.run(adb + ["exec-out", "screencap", "-p"], stdout=output, check=True, timeout=30)
    (result_dir / "results.json").write_text(json.dumps({
        "serial": args.serial, "passed": results, "artifacts": report["artifacts"],
        "limitations": ["No KernelSU backend on emulator", "No physical-phone test",
                        "AIDL transaction is local in the root probe, not cross-process client binding"]
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
