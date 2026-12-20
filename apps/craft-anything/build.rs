//! Windows only: embed the app icon and version info (VERSIONINFO) into the desktop executable.
//!
//! On every other target this does nothing for Windows resources. On all targets, the build
//! channel comes from `BREAKITDOWN_BUILD_CHANNEL` (fallback: `CRAFT_ANYTHING_BUILD_CHANNEL`):
//! `nightly-v1` compiles a Nightly build with its own version identity, `stable`/unset is the
//! stable build, and anything else is refused.

#[path = "src/build_channel.rs"]
mod build_channel;

fn env_with_legacy(primary: &str, legacy: &str) -> Result<String, std::env::VarError> {
    match std::env::var(primary) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => std::env::var(legacy),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/build_channel.rs");
    println!("cargo:rerun-if-changed=../../assets/app-icon/breakitdown.ico");
    println!("cargo:rerun-if-changed=../../assets/app-icon/breakitdown-nightly.ico");
    println!("cargo:rerun-if-env-changed=BREAKITDOWN_REQUIRE_WINRES");
    println!("cargo:rerun-if-env-changed=CRAFT_ANYTHING_REQUIRE_WINRES");
    println!("cargo:rerun-if-env-changed=BREAKITDOWN_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=CRAFT_ANYTHING_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=BREAKITDOWN_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=CRAFT_ANYTHING_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=BREAKITDOWN_VERSION");
    println!("cargo:rerun-if-env-changed=CRAFT_ANYTHING_VERSION");
    println!("cargo:rustc-check-cfg=cfg(breakitdown_nightly_v1)");
    println!("cargo:rustc-check-cfg=cfg(craft_anything_nightly_v1)");

    let nightly = match env_with_legacy("BREAKITDOWN_BUILD_CHANNEL", "CRAFT_ANYTHING_BUILD_CHANNEL").as_deref() {
        Ok("nightly-v1") => {
            println!("cargo:rustc-cfg=breakitdown_nightly_v1");
            println!("cargo:rustc-cfg=craft_anything_nightly_v1");
            true
        }
        Ok("stable" | "") | Err(std::env::VarError::NotPresent) => false,
        _ => {
            eprintln!("unsupported BREAKITDOWN_BUILD_CHANNEL (expected stable or nightly-v1)");
            std::process::exit(1);
        }
    };
    let built_version = if nightly {
        match env_with_legacy("BREAKITDOWN_VERSION", "CRAFT_ANYTHING_VERSION") {
            Ok(version) if build_channel::is_nightly_version(&version) => version,
            _ => {
                eprintln!("nightly-v1 requires an explicit BREAKITDOWN_VERSION feed identity");
                std::process::exit(1);
            }
        }
    } else {
        std::env::var("CARGO_PKG_VERSION").unwrap_or_default()
    };
    println!("cargo:rustc-env=BREAKITDOWN_BUILT_VERSION={built_version}");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon(build_channel::windows_icon_path(nightly))
        .set("ProductName", if nightly { "BreakItDown Nightly" } else { "BreakItDown" })
        .set(
            "FileDescription",
            if nightly { "BreakItDown Nightly: see how software works and build your own" } else { "BreakItDown: see how software works and build your own" },
        )
        .set("LegalCopyright", "Copyright (c) BreakItDown & upstream Craft Anything contributors. MIT OR Apache-2.0.")
        .set("OriginalFilename", "breakitdown.exe")
        .set("InternalName", "breakitdown");
    if nightly {
        res.set("ProductVersion", &built_version);
    }
    if let Err(e) = res.compile() {
        if std::env::var_os("BREAKITDOWN_REQUIRE_WINRES").is_some() || std::env::var_os("CRAFT_ANYTHING_REQUIRE_WINRES").is_some() {
            println!("cargo::error=embedding Windows resources failed: {e}");
            return;
        }
        println!("cargo:warning=breakitdown.exe built without icon/version resources: {e}");
    }
}
