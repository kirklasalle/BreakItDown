//! Managed setup and version validation for the pinned `rea-agents` external MCP provider.
//!
//! REA runs as a local stdio MCP server (`rea --mcp`) outside this Rust binary; BreakItDown does
//! not copy or reimplement REA's analysis tools.

use breakitdown_evidence::{ErrorCode, ToolError};
use breakitdown_platform::process::{Cancel, Process};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Engine id in [`crate::ENGINES`] and `ToolPaths`.
pub const ID: &str = "rea";
/// Published npm package name.
pub const PACKAGE: &str = "rea-agents";
/// Pinned upstream release whose MCP tool catalog is audited in `capability_registry`.
pub const PINNED_VERSION: &str = "7.2.0";
/// npm tarball SHA-512 integrity digest for `rea-agents@7.2.0`.
pub const TARBALL_SHA512: &str = "sha512-cI5q3PhNHIhvpKtY3tqkIDcdfo79S2gcM3xtzzkkz1YYqEyfk7uvu20niLCqvMqyS4Eel03cEfxzg3xj8Ku4pg==";
/// `npm install` may unpack a large bundle and run slowly on antivirus-scanned disks.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Parse a `node --version` string (e.g. `v26.15.1`) and verify it satisfies `rea-agents@7.2.0`'s
/// engine requirement: `^22.23.4 || ^24.22.1 || >=26.12.1`.
pub fn check_node_version(version_output: &str) -> Result<String, ToolError> {
    let raw = version_output.lines().next().unwrap_or_default().trim();
    let clean = raw.strip_prefix('v').or_else(|| raw.strip_prefix('V')).unwrap_or(raw);
    let mut parts = clean.split(['.', '-', '+']);
    let parse = |s: Option<&str>| s.and_then(|v| v.parse::<u64>().ok());
    let (Some(major), Some(minor), Some(patch)) = (parse(parts.next()), parse(parts.next()), parse(parts.next())) else {
        return Err(ToolError::new(ErrorCode::EngineMissing, format!("Couldn't parse the Node.js version ({raw:?})."))
            .with_remediation("Install Node.js 22.23.4+, 24.22.1+, or 26.12.1+, then try again."));
    };
    let supported = match major {
        22 => (minor, patch) >= (23, 4),
        24 => (minor, patch) >= (22, 1),
        m if m >= 26 => (m, minor, patch) >= (26, 12, 1),
        _ => false,
    };
    if !supported {
        return Err(ToolError::new(
            ErrorCode::EngineMissing,
            format!("Node.js {clean} is too old or unsupported for {PACKAGE}@{PINNED_VERSION} (requires ^22.23.4 || ^24.22.1 || >=26.12.1)."),
        )
        .with_remediation("Install Node.js 22.23.4+, 24.22.1+, or 26.12.1+ and make sure `node` is on PATH."));
    }
    Ok(clean.to_string())
}

/// Install pinned `rea-agents@7.2.0` into `<store>/rea` using the host's `node` and `npm`.
pub fn install(store: &Path, cancel: Option<Cancel>, report: &dyn Fn(&str)) -> Result<PathBuf, ToolError> {
    report("Checking Node.js version…");
    let mut node = Process::new("node")
        .arg("--version")
        .timeout(PROBE_TIMEOUT)
        .label("Node.js")
        .remediation("Install Node.js 22.23.4+, 24.22.1+, or 26.12.1+ and make sure `node` is on PATH.");
    if let Some(c) = cancel.clone() {
        node = node.cancel(c);
    }
    let node_out = node.run()?;
    if !node_out.success {
        return Err(ToolError::new(ErrorCode::EngineMissing, "Node.js did not report its version cleanly.")
            .with_remediation("Install Node.js 22.23.4+, 24.22.1+, or 26.12.1+ and make sure `node` is on PATH."));
    }
    let node_ver = check_node_version(&node_out.stdout_text())?;

    let dir = store.join(ID);
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    report(&format!("Downloading and verifying {PACKAGE}@{PINNED_VERSION} tarball…"));
    let tarball_url = format!("https://registry.npmjs.org/{PACKAGE}/-/{PACKAGE}-{PINNED_VERSION}.tgz");
    let tarball_path = dir.join(format!("{PACKAGE}-{PINNED_VERSION}.tgz"));
    let agent: ureq::Agent = ureq::Agent::config_builder().https_only(true).max_redirects(3).timeout_global(Some(Duration::from_secs(120))).build().into();
    let mut resp = agent.get(&tarball_url).call().map_err(|e| {
        ToolError::new(ErrorCode::ProgramFailed, format!("Couldn't download {tarball_url}: {e}"))
            .with_remediation("Check your network connection and try again.")
    })?;
    if !(200..300).contains(&resp.status().as_u16()) {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Downloading {tarball_url} returned HTTP {}.", resp.status().as_u16())));
    }
    let mut bytes = Vec::new();
    let limit = 64 * 1024 * 1024u64;
    std::io::Read::read_to_end(&mut std::io::Read::take(resp.body_mut().as_reader(), limit + 1), &mut bytes)
        .map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Reading {tarball_url} failed: {e}")))?;
    if bytes.len() as u64 > limit {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{PACKAGE} tarball exceeded 64 MiB limit.")));
    }
    {
        use base64::Engine as _;
        use sha2::Digest as _;
        let digest = sha2::Sha512::digest(&bytes);
        let actual_sri = format!("sha512-{}", base64::engine::general_purpose::STANDARD.encode(digest));
        if actual_sri != TARBALL_SHA512 {
            return Err(ToolError::new(
                ErrorCode::BadSettings,
                format!("Integrity mismatch for {PACKAGE}@{PINNED_VERSION} tarball (expected {TARBALL_SHA512}, got {actual_sri})."),
            )
            .with_remediation("Refusing to install unverified package bytes."));
        }
    }
    std::fs::write(&tarball_path, &bytes).map_err(|e| ToolError::io(tarball_path.display(), e))?;
    report(&format!("Installing verified {PACKAGE}@{PINNED_VERSION} with Node.js {node_ver}…"));
    let npm_program = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let mut npm = Process::new(npm_program)
        .args(["install", "--ignore-scripts", "--prefix"])
        .arg(&dir)
        .args(["--no-save", "--no-audit", "--no-fund", "--save-exact"])
        .arg(&tarball_path)
        .timeout(INSTALL_TIMEOUT)
        .label("npm")
        .remediation("Install Node.js (which includes npm) and check your network connection, then try again.");
    if let Some(c) = cancel {
        npm = npm.cancel(c);
    }
    let npm_out = npm.run();
    let _ = std::fs::remove_file(&tarball_path);
    let npm_out = npm_out?;
    if !npm_out.success {
        let excerpt = breakitdown_platform::process::output_excerpt(&npm_out.end_text());
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Installing {PACKAGE}@{PINNED_VERSION} failed (exit code {:?}).", npm_out.code))
            .with_remediation(if excerpt.is_empty() {
                "Check your network connection and npm configuration, then try again.".to_string()
            } else {
                format!("What npm printed last:\n{excerpt}")
            }));
    }

    let pkg_json = dir.join("node_modules").join(PACKAGE).join("package.json");
    let text = std::fs::read_to_string(&pkg_json).map_err(|e| {
        ToolError::io(pkg_json.display(), e).with_remediation(format!("Re-run `engines_install` for `{ID}` to reinstall {PACKAGE}@{PINNED_VERSION}."))
    })?;
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| ToolError::new(ErrorCode::ProgramFailed, format!("Couldn't read installed {PACKAGE} package.json: {e}")))?;
    let installed_ver = parsed.get("version").and_then(serde_json::Value::as_str).unwrap_or_default();
    if installed_ver != PINNED_VERSION {
        return Err(ToolError::new(ErrorCode::ProgramFailed, format!("Expected {PACKAGE}@{PINNED_VERSION} after install, found version {installed_ver:?}."))
            .with_remediation(format!("Remove {} and run `engines_install` for `{ID}` again.", dir.display())));
    }

    let exes = crate::engine(ID).map(|e| e.host_exes()).unwrap_or(&["rea", "rea-agents"]);
    crate::in_managed(&dir, exes).ok_or_else(|| {
        ToolError::new(ErrorCode::EngineMissing, format!("{PACKAGE}@{PINNED_VERSION} was installed in {}, but no `rea` launcher was found.", dir.display()))
            .with_remediation(format!("Remove {} and run `engines_install` for `{ID}` again.", dir.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_version_check_matches_rea_7_2_0_engines_range() {
        for ok in ["v22.23.4", "v22.24.0", "22.23.9", "v24.22.1", "v24.25.0", "v26.12.1", "v26.15.1", "v27.0.0\n"] {
            assert!(check_node_version(ok).is_ok(), "expected {ok:?} to be accepted");
        }
        for bad in ["", "not-a-version", "v18.20.0", "v20.18.0", "v22.10.0", "v22.23.3", "v23.5.0", "v24.21.9", "v24.22.0", "v25.0.0", "v26.1.0", "v26.12.0"] {
            let err = check_node_version(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::EngineMissing, "expected {bad:?} to be rejected");
        }
    }
}
