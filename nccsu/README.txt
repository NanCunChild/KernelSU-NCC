NCCSU — local manager fork
==========================

Source baseline: KernelSU-Next b427a3f9 (v3.4.2-50-gb427a3f9).
Current release source: v3.4.2-ncc.3 (versionCode 33408).
Version source of truth: nccsu/version.properties, shared by manager, CLI and kernel.
See RELEASE_VALIDATION.txt for current verification and build limitations.
SELINUX_FAILURE_PATH.txt records the earlier parser change and its initial checks.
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
  python3 nccsu/build_release.py --keystore /path/to/ncc-lab-release-key.jks
  unset NCCSU_STORE_PASSWORD NCCSU_KEY_PASSWORD

Alternatively copy .env.example to .env, fill in the existing key's passwords,
and run ./build.sh --env-file .env. The file is ignored by Git. The parser accepts
only the two signing variables (optional export prefix), treats values literally
(optional matching quotes),
does not execute shell syntax, and gives existing environment variables precedence.
Keep this local file private (chmod 600 .env); never commit actual signing values.

Default key location: ~/keys/android_dev/ncc-lab-release-key.jks
Default alias: ncc-lab-android-release-key
The existing private key is used in place, not copied or regenerated.
Passwords are never written to tracked Gradle properties or build metadata.
build_release.py (also ./build.sh) builds the paired android16-6.12 arm64
backend using the pinned DDK image and retains manager signature verification.
It builds static ksuinit for both Android ABIs from the locked source, rejects
wrong-architecture or dynamically linked init binaries, and then cleans/rebuilds
ksud so rust-embed includes the new init and module before APK packaging.
Unexpected additional KernelSU modules in the asset directories are rejected;
only arm64 android16-6.12 is a paired installation target. x86_64 is for manager tests.
Docker access is required; the image must already be available locally.
Docker is used only for the kernel backend. APK, CLI, init and signing already
run directly on the host. To build the backend on the host as well, supply:

  ./build.sh --env-file .env --kernel-dir /path/to/android16-6.12 \
    --llvm-bin /path/to/matching-kernel-clang/bin

The kernel directory must be a prepared arm64 Android 16 / Linux 6.12 GKI build,
with its Makefile, .config, generated headers, exported UAPI headers, Module.symvers
and vmlinux. modules_prepare alone does not generate Module.symvers. If kernel.release
lacks the Android suffix (e.g. 6.12.76-4k), the directory must be named android16-6.12.
Use the matching kernel toolchain and GKI inputs; the host PC's Linux headers and
the NDK alone are insufficient. The script keeps signing identity and symbol checks
in both modes, and records whether the backend was built locally or with Docker.
--prepare-only stages source and the exact backend command without building or signing.
Developer APK stages remain available via nccsu/build.py --stage native / apk / package;
these stages alone do not rebuild the kernel and are not a paired release.
--gradle /path/to/gradle uses an already installed Gradle distribution.
--offline uses cached Cargo/Gradle dependencies; it still needs Docker and local IPC.
Native stages write .work/<version>/native-build.json with each CLI and embedded
asset hash. Packaging rejects missing init, changed assets, or a stale CLI in the
APK, even when the APK version number matches. AGP may strip the CLI again: the
packager accepts only the recorded original bytes or the exact output of the pinned
NDK's llvm-strip --strip-unneeded on that verified original. It records both hashes
and the transformation; executable or embedded-resource changes are still rejected.
No manifest is retained after a
failed native build. Ignored generated assets are covered by this inventory.

If compilation succeeded but packaging failed, resume just packaging/signing with:
  python3 nccsu/build.py --stage package --env-file .env
This uses verified existing compiler outputs and does not invoke Docker or Gradle.
The Gradle APK under manager/app/build/outputs is unsigned and cannot be installed.
Install the signed nccsu/out/<version>/NCCSU-full.apk or NCCSU-bootstrap.apk.

Outputs in nccsu/out/<versionName>/ (ignored by Git; older releases are retained):
  NCCSU-full.apk             Complete manager, no dynamic-code extraction.
  NCCSU-bootstrap.apk        Small top-level DEX with embedded manager runtime.
  build-report.json          Artifact hashes, payload hash and public signer identity.
  ncc-lab-release-cert.der   Public certificate only.
  signing-public.json       Certificate hash/DER size, package, alias.
  kernel-signing.mk          Parameters required by the matching kernel build.
  backend/android16-6.12_kernelsu.ko  Newly compiled backend (paired release only).
  backend/aarch64/ksuinit    Fresh static arm64 init (paired release only).
  backend/x86_64/ksuinit     Fresh static x86_64 init (paired release only).
  SHA256SUMS                APK/backend/init hashes (paired release only).

The two APKs have the same package/version/signer and replace one another.
They are signed with APK Signature Scheme v2 only, matching this KernelSU-Next
source's manager signature parser. Android verifies installation signatures.
zipalign validates 16 KiB native-library alignment.
Manager CI uploads unsigned compile-check artifacts only. Tags also run a compile
check, with read-only repository permissions; they do not create GitHub releases
or publish unsigned APKs/upstream-identity modules. They do not send APKs to Telegram.
Use nccsu/build_release.py for locally signed, certificate-paired release outputs.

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
See RELEASE_VALIDATION.txt for current verification and remaining limits;
VALIDATION.txt describes the earlier manager/bootstrap release.

The bootstrap is NOT an encryption or secrecy boundary: anyone able to read the
APK can extract the embedded runtime. It reduces the original top-level DEX,
component and native-filename fingerprints. NCCSU/package/signer may themselves
become detectable. No claim of universal root hiding or passing Play Integrity.
The new kernel source reduces invalid-context parsing overhead; timing on the
target phone has not yet been measured. Installing an APK alone does not replace
the running kernel module or activate this optimization.

Credits: KernelSU-Next/KernelSU and their contributors; AndroidX; libsu.
Original license and authorship notices remain applicable. Bootstrap/packaging
code is distributed under the same license as the surrounding manager project.
