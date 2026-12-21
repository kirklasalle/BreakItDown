//! Renders genuine BreakItDown desktop UI views and optionally saves README screenshots
//! when `BREAKITDOWN_WRITE_SCREENSHOTS` is set.

use breakitdown_engine::{Mode, Settings};
use breakitdown_ui_egui::{CraftApp, demo, i18n};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::path::PathBuf;

fn build_harness(mode: Mode) -> Harness<'static, CraftApp> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    std::mem::forget(dir);
    let mut settings = Settings { mode, first_run_done: true, language: "en".into(), ..Default::default() };
    settings.engines.store_dir = Some(root.join("engines"));
    settings.projects_dir = Some(root.join("projects"));
    i18n::set_language("en");

    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        let engine = demo::engine(mode, true);
        {
            let mut session = engine.session();
            session.settings = settings;
        }
        demo::app(engine)
    })
}

fn screenshots_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/screenshots")
}

#[test]
fn render_breakitdown_home_and_workbench_views() {
    let write = std::env::var_os("BREAKITDOWN_WRITE_SCREENSHOTS").is_some();
    if write {
        std::fs::create_dir_all(screenshots_dir()).expect("create docs/screenshots");
    }

    // 1. Simple / Home Make view.
    let mut home = build_harness(Mode::Beginner);
    home.run_steps(4);
    assert!(home.query_by_label("BreakItDown").is_some(), "expected BreakItDown heading in Home view");
    assert!(home.query_by_label("Craft Anything").is_none(), "unexpected upstream Craft Anything label in Home view");
    if write {
        let img = home.render().expect("render Home view");
        img.save(screenshots_dir().join("breakitdown-home.png")).expect("save breakitdown-home.png");
    }

    // 2. Experienced Workbench view.
    let mut wb = build_harness(Mode::Experienced);
    wb.run_steps(4);
    assert!(wb.query_by_label("Craft Anything").is_none(), "unexpected upstream Craft Anything label in Workbench view");
    if write {
        let img = wb.render().expect("render Workbench view");
        img.save(screenshots_dir().join("breakitdown-workbench.png")).expect("save breakitdown-workbench.png");
    }
}
