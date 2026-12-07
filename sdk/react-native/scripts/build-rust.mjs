/**
 * Builds the native library (`../rust`) for a phone platform and generates its uniffi bindings
 * into the paths the iOS pod and the Android library read. The npm package ships these outputs,
 * so an app that installs it needs no Rust toolchain; this script is for working on the SDK and
 * for packing a release (`npm pack` runs it through `prepack`).
 *
 *   node scripts/build-rust.mjs android [--abis arm64-v8a,x86_64]
 *       android/generated/jniLibs/<abi>/libzcrypt_react_native.so
 *       android/generated/kotlin/uniffi/zcrypt_react_native/zcrypt_react_native.kt
 *   node scripts/build-rust.mjs ios
 *       ios/ZcryptReactNative.xcframework (device + Apple-silicon simulator)
 *       ios/Generated/zcrypt_react_native.swift
 *   node scripts/build-rust.mjs check
 *       fails unless every output above exists (run by `prepack`, so no package ships without them)
 *
 * Needs rustup (the toolchain and targets come from `rust/rust-toolchain.toml`); for Android,
 * cargo-ndk and ANDROID_NDK_HOME; for iOS, macOS with Xcode. A missing tool stops the build and
 * says what to install.
 */
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, renameSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PACKAGE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUST_DIR = join(PACKAGE_DIR, "rust");
const LIB = "zcrypt_react_native";
const CRATE = "zcrypt-react-native";

/** Android ABI to Rust target. Only 64-bit: zcrypt-shield does not compile for 32-bit targets. */
const ANDROID_TARGETS = { "arm64-v8a": "aarch64-linux-android", x86_64: "x86_64-linux-android" };
const IOS_TARGETS = ["aarch64-apple-ios", "aarch64-apple-ios-sim"];

function run(cmd, args) {
  execFileSync(cmd, args, { stdio: "inherit", cwd: RUST_DIR });
}

function requireTool(cmd, args, install) {
  try {
    execFileSync(cmd, args, { stdio: "ignore", cwd: RUST_DIR });
  } catch {
    throw new Error(`[react-native-zcrypt] ${cmd} ${args.join(" ")} failed: ${install}`);
  }
}

function bindgen(library, language, outDir) {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  run("cargo", [
    "run", "--release", "--locked", "-p", "uniffi-bindgen", "--",
    "generate", "--library", library, "--language", language, "--out-dir", outDir, "--no-format",
  ]);
}

function buildAndroid(abis) {
  const unknown = abis.filter((abi) => !(abi in ANDROID_TARGETS));
  if (abis.length === 0 || unknown.length > 0) {
    throw new Error(
      `[react-native-zcrypt] Android ABIs must be among ${Object.keys(ANDROID_TARGETS).join(", ")}; got "${abis.join(",")}"`,
    );
  }
  requireTool("cargo", ["--version"], "install rustup from https://rustup.rs");
  requireTool("cargo", ["ndk", "--version"], "cargo install cargo-ndk --locked");
  if (!process.env.ANDROID_NDK_HOME) {
    throw new Error("[react-native-zcrypt] ANDROID_NDK_HOME must point at the Android NDK");
  }
  const out = join(PACKAGE_DIR, "android", "generated");
  const jniLibs = join(out, "jniLibs");
  rmSync(jniLibs, { recursive: true, force: true });
  run("cargo", [
    "ndk", ...abis.flatMap((abi) => ["-t", abi]), "-o", jniLibs,
    "build", "--release", "--locked", "-p", CRATE,
  ]);
  bindgen(join(jniLibs, abis[0], `lib${LIB}.so`), "kotlin", join(out, "kotlin"));
}

function buildIos() {
  if (process.platform !== "darwin") {
    throw new Error("[react-native-zcrypt] the iOS library is built on macOS (Xcode's toolchain and xcodebuild)");
  }
  requireTool("cargo", ["--version"], "install rustup from https://rustup.rs");
  requireTool("xcodebuild", ["-version"], "install Xcode");
  for (const target of IOS_TARGETS) {
    run("cargo", ["build", "--release", "--locked", "-p", CRATE, "--target", target]);
  }
  const staticLib = (target) => join(RUST_DIR, "target", target, "release", `lib${LIB}.a`);
  const generated = join(RUST_DIR, "target", "uniffi-swift");
  bindgen(staticLib(IOS_TARGETS[0]), "swift", generated);

  // The C header and module map go beside each library in the xcframework; the Swift binding is
  // compiled by the pod (ZcryptReactNative.podspec: Generated/*.swift).
  const headers = join(generated, "headers");
  mkdirSync(headers, { recursive: true });
  renameSync(join(generated, `${LIB}FFI.h`), join(headers, `${LIB}FFI.h`));
  renameSync(join(generated, `${LIB}FFI.modulemap`), join(headers, "module.modulemap"));
  const iosDir = join(PACKAGE_DIR, "ios");
  const framework = join(iosDir, "ZcryptReactNative.xcframework");
  rmSync(framework, { recursive: true, force: true });
  execFileSync(
    "xcodebuild",
    [
      "-create-xcframework",
      ...IOS_TARGETS.flatMap((target) => ["-library", staticLib(target), "-headers", headers]),
      "-output", framework,
    ],
    { stdio: "inherit" },
  );
  const swiftOut = join(iosDir, "Generated");
  rmSync(swiftOut, { recursive: true, force: true });
  mkdirSync(swiftOut, { recursive: true });
  copyFileSync(join(generated, `${LIB}.swift`), join(swiftOut, `${LIB}.swift`));
}

function check() {
  const outputs = [
    ...Object.keys(ANDROID_TARGETS).map((abi) => join("android", "generated", "jniLibs", abi, `lib${LIB}.so`)),
    join("android", "generated", "kotlin", "uniffi", LIB, `${LIB}.kt`),
    join("ios", "ZcryptReactNative.xcframework", "Info.plist"),
    join("ios", "Generated", `${LIB}.swift`),
  ];
  const missing = outputs.filter((path) => !existsSync(join(PACKAGE_DIR, path)));
  if (missing.length > 0) {
    throw new Error(
      `[react-native-zcrypt] the package needs the native outputs; missing:\n  ${missing.join("\n  ")}\n` +
        "run `npm run build:android` (with the NDK) and `npm run build:ios` (on macOS) first",
    );
  }
}

function option(name) {
  const i = process.argv.indexOf(name);
  return i === -1 ? undefined : process.argv[i + 1];
}

const platform = process.argv[2];
if (platform === "android") {
  buildAndroid((option("--abis") ?? Object.keys(ANDROID_TARGETS).join(",")).split(",").filter(Boolean));
} else if (platform === "ios") {
  buildIos();
} else if (platform === "check") {
  check();
} else {
  throw new Error(`[react-native-zcrypt] usage: build-rust.mjs android [--abis <list>] | ios | check (got "${platform ?? ""}")`);
}
