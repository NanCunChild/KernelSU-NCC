NCCSU — local manager fork
==========================

Source baseline: KernelSU-Next b427a3f9 (v3.4.2-50-gb427a3f9).
Package: dev.ncc.su. Display name: NCCSU. Minimum Android: 10 (API 29).
ABIs: arm64-v8a (phone), x86_64 (emulator).

Build
-----
Required: JDK 21, Rust Android targets, Android SDK 36, build-tools 36.1.0,
NDK 29.0.14206865, Gradle 9.2.0, network access for pinned dependencies.

  rustup target add aarch64-linux-android x86_64-linux-android
  read -rs NCCSU_STORE_PASSWORD
  export NCCSU_STORE_PASSWORD
  export NCCSU_KEY_PASSWORD="$NCCSU_STORE_PASSWORD"
  python3 nccsu/build.py --keystore /path/to/ncc-lab-release-key.jks
  unset NCCSU_STORE_PASSWORD NCCSU_KEY_PASSWORD

Default key location: ~/keys/android_dev/ncc-lab-release-key.jks
Default alias: ncc-lab-android-release-key
The existing private key is used in place, not copied or regenerated.
Passwords are never written to tracked Gradle properties or build metadata.
Stages can be run separately using --stage native / apk / package.
--gradle /path/to/gradle uses an already installed Gradle distribution.

Outputs in nccsu/out (ignored by Git):
  NCCSU-full.apk             Complete manager, no dynamic-code extraction.
  NCCSU-bootstrap.apk        Small top-level DEX with embedded manager runtime.
  build-report.json          Artifact hashes, payload hash and public signer identity.
  ncc-lab-release-cert.der   Public certificate only.
  signing-public.json       Certificate hash/DER size, package, alias.
  kernel-signing.mk          Parameters required by the matching kernel build.

The two APKs have the same package/version/signer and replace one another.
They are signed with APK Signature Scheme v2 only, matching this KernelSU-Next
source's manager signature parser. Android verifies installation signatures.
zipalign validates 16 KiB native-library alignment.
The retained upstream CI workflows upload unsigned compile-check artifacts only.
They do not sign or send APKs to Telegram. Use nccsu/build.py for signed outputs.

Bootstrap architecture
----------------------
Full APK component/resource IDs are retained. The packager moves classes*.dex
into assets/ncc/runtime.jar and supplies a small EntryFactory DEX. Android 10+
calls instantiateClassLoader before Application/providers/activities are loaded.
The factory installs a DexClassLoader, then delegates component instantiation
to the original AndroidX CoreComponentFactory, preserving CompatWrapped behavior.

The payload digest is compiled into the signed bootstrap. Extraction is private,
bounded, locked across processes, read-only, fsynced and atomic. Cached payloads
are checked on every process load and repaired from the signed APK if damaged.
The loader handles root-owned startup via libsu's package Context without leaving
root-owned cache files. Resources/locale configuration, providers and shortcuts
remain in the installed APK, avoiding fragile framework resource patching.

Executable native files remain in Android's installed nativeLibraryDir so Android's
restrictions on executing writable app-data files are respected:
  libnccctl.so    upstream ksud CLI, built from the same source
  libnccbridge.so renamed JNI bridge with matching dev_ncc_su exports
  libnccadb.so    renamed packaged ADB helper

Kernel/module paths such as /data/adb/ksud and /data/adb/ksu are intentionally
unchanged: they are backend/module contracts, not APK filenames.

Trust and migration
-------------------
A manager signed by your key is not automatically trusted by an official Next
kernel. Build the backend with ALL parameters in kernel-signing.mk. Existing
signature verification is retained. Do not disable verification to get past an
identity mismatch. A newer manager APK alone does not deploy a matching backend.

This source checkout does not contain built kernel modules by default. An APK
without matching *_kernelsu.ko payloads is not a complete LKM installer. Build and
validate the matching module separately before using boot-image installation or
Direct Install. A rollback plan must include the current known-working init_boot.

NCCSU can be installed alongside the old differently named manager for review,
but only one manager is recognized by a given backend. Leave the existing manager
available until the new backend/manager pair has been validated. Installing the
APK, switching the trusted manager, and flashing the backend are separate steps.
This build script does none of them.

Official Next APK update checks are disabled because they use a different signing
identity. Module update checks are retained. Preserve the existing signing key
for future NCCSU updates.

Verification
------------
  python3 -m unittest discover -s nccsu -p 'test_*.py' -v
  python3 nccsu/validate_emulator.py --serial emulator-5570
The second command requires a disposable rootable AOSP emulator already running;
it replaces NCCSU and clears its app data on that explicitly selected emulator.
It rejects physical-device serials. RuntimeProbe is test-only, excluded from APKs.
See VALIDATION.txt for the actual build/runtime results and remaining limits.

The bootstrap is NOT an encryption or secrecy boundary: anyone able to read the
APK can extract the embedded runtime. It reduces the original top-level DEX,
component and native-filename fingerprints. NCCSU/package/signer may themselves
become detectable. No claim of universal root hiding or passing Play Integrity.
The SELinux timing observation in the latest phone report is a separate issue.

Credits: KernelSU-Next/KernelSU and their contributors; AndroidX; libsu.
Original license and authorship notices remain applicable. Bootstrap/packaging
code is distributed under the same license as the surrounding manager project.
