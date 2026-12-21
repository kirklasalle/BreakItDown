//! Vendor-neutral release checks against BreakItDown's GitHub Releases API.
//!
//! No files are written and no installer processes are launched from the UI layer;
//! users install newer versions through Releases or their package manager.

use crate::i18n::{tr, trf};
use crate::widgets::{Button, ButtonKind};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

pub const RELEASES_URL: &str = "https://github.com/kirklasalle/BreakItDown/releases";
const LATEST_API_URL: &str = "https://api.github.com/repos/kirklasalle/BreakItDown/releases/latest";
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub html_url: String,
}

impl Release {
    pub fn version_label(&self) -> String {
        self.tag.strip_prefix('v').unwrap_or(&self.tag).to_string()
    }
}

fn parse_semver(text: &str) -> Option<(u64, u64, u64)> {
    let core = text.trim().strip_prefix('v').unwrap_or(text.trim());
    let core = core.split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn is_newer(remote_tag: &str, current: &str) -> bool {
    match (parse_semver(remote_tag), parse_semver(current)) {
        (Some(remote), Some(cur)) => remote > cur,
        _ => false,
    }
}

fn fetch_latest_release() -> Result<Option<Release>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .into();
    let mut response = agent
        .get(LATEST_API_URL)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", concat!("BreakItDown/", env!("CARGO_PKG_VERSION")))
        .call()
        .map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    if status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    let text = response.body_mut().with_config().limit(512 * 1024).read_to_string().map_err(|e| e.to_string())?;
    let body: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let tag = body.get("tag_name").and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
    let raw_url = body.get("html_url").and_then(serde_json::Value::as_str).unwrap_or(RELEASES_URL);
    let html_url = sanitize_release_url(raw_url);
    if tag.is_empty() || !is_newer(&tag, VERSION) { Ok(None) } else { Ok(Some(Release { tag, html_url })) }
}

fn sanitize_release_url(raw_url: &str) -> String {
    if raw_url.starts_with("https://github.com/kirklasalle/BreakItDown/") { raw_url.to_string() } else { RELEASES_URL.to_string() }
}

enum Reply {
    Checked(Result<Option<Release>, String>),
}

#[derive(Default)]
pub struct Updates {
    open: bool,
    message: String,
    release: Option<Release>,
    worker: Option<Receiver<Reply>>,
}

impl Updates {
    /// Prepare startup update state (no background network calls or helper installs).
    pub fn startup(&mut self) {}

    /// Start a manual check off the UI thread; repeated requests share the running check.
    pub fn check(&mut self, ctx: &egui::Context) {
        self.check_using(ctx, fetch_latest_release);
    }

    fn check_using(&mut self, ctx: &egui::Context, check: impl FnOnce() -> Result<Option<Release>, String> + Send + 'static) {
        self.open = true;
        if self.worker.is_some() {
            return;
        }
        self.message = tr("Checking for updates…");
        self.release = None;
        let (tx, rx) = channel();
        self.worker = Some(rx);
        let ctx = ctx.clone();
        let result = std::thread::Builder::new().name("release-check".into()).spawn(move || {
            let result = check();
            let _ = tx.send(Reply::Checked(result));
            ctx.request_repaint();
        });
        if let Err(error) = result {
            self.worker = None;
            self.message = error.to_string();
        }
    }

    /// Always returns `false`: manual release checks never lock editing or trigger self-installs.
    pub fn show(&mut self, ctx: &egui::Context, _safe_to_install: bool) -> bool {
        let reply = self.worker.as_ref().map(Receiver::try_recv);
        match reply {
            Some(Ok(Reply::Checked(result))) => {
                self.worker = None;
                self.checked(result);
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.worker = None;
                self.message = tr("The update worker stopped unexpectedly. Try checking again.");
            }
            _ => {}
        }
        if self.worker.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if self.open {
            let mut open = true;
            let mut again = false;
            egui::Window::new(tr("Check for Updates"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .default_width(440.0)
                .max_width((ctx.content_rect().width() - 32.0).max(160.0))
                .show(ctx, |ui| {
                    ui.label(format!("BreakItDown {VERSION}"));
                    ui.label(&self.message);
                    if self.release.is_some() {
                        ui.label(tr("Use Releases or your package manager to update this installation."));
                    }
                    ui.horizontal(|ui| {
                        let url = self.release.as_ref().map_or(RELEASES_URL, |r| r.html_url.as_str());
                        ui.hyperlink_to(tr("Releases"), url);
                        again = ui.add(Button::new(ButtonKind::Secondary, "Check again").enabled(self.worker.is_none())).clicked();
                    });
                });
            self.open = open;
            if again {
                self.check(ctx);
            }
        }
        false
    }

    fn checked(&mut self, result: Result<Option<Release>, String>) {
        match result {
            Ok(Some(release)) => {
                self.message = trf("{version} is available.", &[("version", &release.version_label())]);
                self.release = Some(release);
            }
            Ok(None) => {
                self.message = tr("You're up to date.");
                self.release = None;
            }
            Err(error) => {
                self.message = trf("Couldn't check for updates: {error}", &[("error", &error)]);
                self.release = None;
            }
        }
    }

    pub fn finish(&mut self) {}
}

/// Retained as a no-op hook for desktop startup; BreakItDown does not run a self-update helper.
pub fn finish_helper() -> Option<Result<(), String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw(updates: &mut Updates) -> egui::FullOutput {
        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        ctx.run_ui(egui::RawInput::default(), |_| {}).textures_delta.clear();
        let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(640.0, 400.0))), ..Default::default() };
        let mut output = ctx.run_ui(input, |ui| {
            updates.show(ui.ctx(), true);
        });
        output.textures_delta.clear();
        output
    }

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert!(is_newer("v0.9.0", "0.8.0"));
        assert!(is_newer("1.0.0", "0.8.0"));
        assert!(!is_newer("v0.8.0", "0.8.0"));
        assert!(!is_newer("v0.7.9", "0.8.0"));
        assert!(!is_newer("not-a-version", "0.8.0"));
        let r = Release { tag: "v1.2.3".into(), html_url: RELEASES_URL.into() };
        assert_eq!(r.version_label(), "1.2.3");
    }

    #[test]
    fn available_release_is_shown_without_locking_or_installing() {
        let release = Release { tag: "v99.0.0".into(), html_url: RELEASES_URL.into() };
        let (tx, rx) = channel();
        tx.send(Reply::Checked(Ok(Some(release)))).expect("receiver is alive");
        let mut updates = Updates { open: true, worker: Some(rx), ..Updates::default() };
        let output = draw(&mut updates);
        assert!(updates.message.contains("99.0.0"));
        assert!(!output.shapes.is_empty());
        assert!(updates.worker.is_none());
        assert!(finish_helper().is_none());
    }

    #[test]
    fn checks_run_off_thread_and_repeated_requests_share_the_worker() {
        let ctx = egui::Context::default();
        let (started, wait) = channel();
        let mut updates = Updates::default();
        updates.check_using(&ctx, move || {
            wait.recv().expect("release test worker");
            Ok(None)
        });
        assert!(updates.worker.is_some());
        updates.check_using(&ctx, || panic!("must not start a second check"));
        draw(&mut updates);
        started.send(()).expect("worker waiting");
        let reply = updates.worker.as_ref().expect("worker").recv_timeout(std::time::Duration::from_secs(5)).expect("worker finishes");
        let (tx, rx) = channel();
        tx.send(reply).expect("receiver");
        updates.worker = Some(rx);
        draw(&mut updates);
        assert_eq!(updates.message, "You're up to date.");
        assert!(updates.worker.is_none());
    }

    #[test]
    fn a_manual_check_reports_success_and_failure() {
        let mut updates = Updates::default();
        updates.checked(Ok(None));
        assert_eq!(updates.message, "You're up to date.");
        updates.checked(Err("network unavailable".into()));
        assert!(updates.message.contains("network unavailable"));
        assert!(updates.release.is_none());
    }

    #[test]
    fn a_dropped_worker_reports_failure_and_unblocks_the_app() {
        let (tx, rx) = channel();
        drop(tx);
        let mut updates = Updates { worker: Some(rx), ..Updates::default() };
        assert!(!updates.show(&egui::Context::default(), false));
        assert!(updates.message.contains("stopped unexpectedly"));
    }

    #[test]
    fn the_manual_result_window_is_visible_without_network() -> Result<(), String> {
        use egui_kittest::kittest::Queryable as _;
        let mut updates = Updates { open: true, message: "You're up to date.".into(), ..Updates::default() };
        let mut first = true;
        let mut harness = egui_kittest::Harness::builder().with_size(egui::vec2(640.0, 360.0)).build_ui(|ui| {
            if std::mem::take(&mut first) {
                crate::theme::install_fonts(ui.ctx());
                ui.ctx().request_repaint();
                return;
            }
            updates.show(ui.ctx(), true);
        });
        harness.run();
        harness.get_by_label("You're up to date.");
        harness.get_by_label("Check again");
        Ok(())
    }

    #[test]
    fn sanitize_release_url_rejects_foreign_or_non_https_links() {
        let valid = "https://github.com/kirklasalle/BreakItDown/releases/tag/v0.16.0";
        assert_eq!(sanitize_release_url(valid), valid);
        assert_eq!(sanitize_release_url("https://evil.example/payload"), RELEASES_URL);
        assert_eq!(sanitize_release_url("http://github.com/kirklasalle/BreakItDown/releases"), RELEASES_URL);
        assert_eq!(sanitize_release_url("javascript:alert(1)"), RELEASES_URL);
    }
}
