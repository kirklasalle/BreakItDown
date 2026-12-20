//! Build-time channel and standalone startup profile parsing for BreakItDown.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const APP_ID: &str = "breakitdown";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildFlavor {
    Stable,
    NightlyV1,
}

pub const COMPILED: BuildFlavor = if cfg!(craft_anything_nightly_v1) { BuildFlavor::NightlyV1 } else { BuildFlavor::Stable };

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    Stable,
    NightlyV1(PathBuf),
}

impl Profile {
    pub fn is_nightly(&self) -> bool {
        matches!(self, Profile::NightlyV1(_))
    }

    pub fn root(&self) -> Option<&Path> {
        match self {
            Profile::Stable => None,
            Profile::NightlyV1(path) => Some(path.as_path()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    NightlyFlagsInStableBuild,
    MissingValue(&'static str),
    UnknownProfile(String),
    NotADirectory(PathBuf),
    Io(String),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProfileError::NightlyFlagsInStableBuild => write!(f, "nightly launch flags are not accepted by a stable build"),
            ProfileError::MissingValue(flag) => write!(f, "missing value for {flag}"),
            ProfileError::UnknownProfile(value) => write!(f, "unknown launch profile {value:?}"),
            ProfileError::NotADirectory(path) => write!(f, "profile root is not a directory: {}", path.display()),
            ProfileError::Io(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ProfileError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub profile: Profile,
    pub config_dir: Option<PathBuf>,
    pub passthrough_args: Vec<OsString>,
    version_query: bool,
}

impl Launch {
    pub fn is_version_query(&self) -> bool {
        self.version_query
    }

    pub fn override_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref().or_else(|| self.profile.root())
    }
}

pub fn parse_startup(flavor: BuildFlavor, argv: Vec<OsString>) -> Result<Launch, ProfileError> {
    let mut iter = argv.into_iter();
    let mut passthrough_args = Vec::new();
    let mut config_dir: Option<PathBuf> = None;
    let mut profile_root: Option<PathBuf> = None;
    let mut literal = false;

    while let Some(arg) = iter.next() {
        if literal {
            passthrough_args.push(arg);
            continue;
        }
        if arg == "--" {
            literal = true;
            continue;
        }
        if arg == "--config-dir" {
            let value = iter.next().ok_or(ProfileError::MissingValue("--config-dir"))?;
            config_dir = Some(PathBuf::from(value));
            continue;
        }
        if arg == "--launch-profile" {
            let value = iter.next().ok_or(ProfileError::MissingValue("--launch-profile"))?;
            let text = value.to_string_lossy();
            if text != "nightly-v1" {
                return Err(ProfileError::UnknownProfile(text.into_owned()));
            }
            if flavor != BuildFlavor::NightlyV1 {
                return Err(ProfileError::NightlyFlagsInStableBuild);
            }
            continue;
        }
        if arg == "--profile-root" {
            let value = iter.next().ok_or(ProfileError::MissingValue("--profile-root"))?;
            if flavor != BuildFlavor::NightlyV1 {
                return Err(ProfileError::NightlyFlagsInStableBuild);
            }
            profile_root = Some(PathBuf::from(value));
            continue;
        }
        passthrough_args.push(arg);
    }

    let version_query = passthrough_args.len() == 1 && passthrough_args.first().is_some_and(|a| a == "--version" || a == "-V");
    let profile = match flavor {
        BuildFlavor::Stable => Profile::Stable,
        BuildFlavor::NightlyV1 => Profile::NightlyV1(profile_root.unwrap_or_else(default_nightly_root)),
    };

    Ok(Launch { profile, config_dir, passthrough_args, version_query })
}

pub fn prepare_launch(flavor: BuildFlavor, argv: Vec<OsString>) -> Result<Launch, ProfileError> {
    let launch = parse_startup(flavor, argv)?;
    if !launch.is_version_query()
        && let Some(dir) = launch.override_dir()
    {
        if dir.exists() && !dir.is_dir() {
            return Err(ProfileError::NotADirectory(dir.to_path_buf()));
        }
        std::fs::create_dir_all(dir).map_err(|e| ProfileError::Io(format!("cannot create directory {}: {e}", dir.display())))?;
    }
    Ok(launch)
}

fn default_nightly_root() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("XDG_DATA_HOME")).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(APP_ID).join("nightly-v1")
}

pub fn needs_native_error(flavor: BuildFlavor, desktop_session: bool) -> bool {
    desktop_session && flavor == BuildFlavor::NightlyV1
}

pub fn version(flavor: BuildFlavor, stable: &str) -> String {
    match flavor {
        BuildFlavor::Stable => stable.to_owned(),
        BuildFlavor::NightlyV1 => format!("{stable} (nightly-v1)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn sample_dir() -> PathBuf {
        if cfg!(windows) { PathBuf::from(r"C:\Temp\breakitdown-profile") } else { PathBuf::from("/tmp/breakitdown-profile") }
    }

    #[test]
    fn only_a_nightly_desktop_refusal_requests_a_native_dialog() {
        assert!(needs_native_error(BuildFlavor::NightlyV1, true));
        assert!(!needs_native_error(BuildFlavor::NightlyV1, false));
        assert!(!needs_native_error(BuildFlavor::Stable, true));
        assert!(!needs_native_error(BuildFlavor::Stable, false));
    }

    #[test]
    fn stable_build_supports_config_dir_and_rejects_nightly_flags() {
        let dir = sample_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let launch = parse_startup(BuildFlavor::Stable, args(&["--config-dir", &dir_s, "sample.bin"])).unwrap();
        assert_eq!(launch.profile, Profile::Stable);
        assert!(!launch.profile.is_nightly());
        assert_eq!(launch.override_dir(), Some(dir.as_path()));
        assert_eq!(launch.passthrough_args, args(&["sample.bin"]));

        let err = parse_startup(BuildFlavor::Stable, args(&["--launch-profile", "nightly-v1"]));
        assert!(matches!(err, Err(ProfileError::NightlyFlagsInStableBuild)));
    }

    #[test]
    fn explicit_delimiter_preserves_option_looking_targets() {
        let dir = sample_dir();
        let dir_s = dir.to_string_lossy().into_owned();
        let launch =
            parse_startup(BuildFlavor::NightlyV1, args(&["--launch-profile", "nightly-v1", "--profile-root", &dir_s, "--", "--profile-root", "target.bin"]))
                .unwrap();
        assert_eq!(launch.profile, Profile::NightlyV1(dir));
        assert_eq!(launch.passthrough_args, args(&["--profile-root", "target.bin"]));
    }

    #[test]
    fn version_queries_are_recognized_cleanly() {
        assert_eq!(version(BuildFlavor::Stable, "0.8.0"), "0.8.0");
        assert_eq!(version(BuildFlavor::NightlyV1, "0.8.0-nightly.1"), "0.8.0-nightly.1 (nightly-v1)");
        for argv in [args(&["--version"]), args(&["-V"]), args(&["--config-dir", "custom", "--version"]), args(&["--launch-profile", "nightly-v1", "--", "-V"])]
        {
            let launch = parse_startup(BuildFlavor::NightlyV1, argv.clone()).unwrap();
            assert!(launch.is_version_query(), "{argv:?}");
        }
        let extra = parse_startup(BuildFlavor::Stable, args(&["--version", "extra"])).unwrap();
        assert!(!extra.is_version_query());
    }

    #[test]
    fn a_non_directory_profile_root_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("ordinary-file");
        std::fs::write(&file, b"existing file").unwrap();
        let file_s = file.to_string_lossy().into_owned();
        let err = prepare_launch(BuildFlavor::Stable, args(&["--config-dir", &file_s, "sample.bin"]));
        assert!(matches!(err, Err(ProfileError::NotADirectory(_))));
        assert_eq!(std::fs::read(file).unwrap(), b"existing file");
    }
}
