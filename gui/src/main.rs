// theme-lint: 0
// No console window for the GUI in release builds on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod crash;

use std::path::PathBuf;

use zword_gui::app::{DetailPanel, LaunchOptions, ZwordApp, parse_hex_address};

const USAGE: &str = "usage: zword-gui [FILE... | --attach SESSION] [--select ADDRESS] [--line N] [--filter TEXT] \
[--panel disassembly|references|callers|callees|strings|hex|graph|ir|ssa|hir|annotations|debug] [--string-query TEXT] \
[--server PATH] [--store DIR] [--profile DIR] [--screenshot OUT.png]";

fn parse_args() -> Result<(LaunchOptions, Option<PathBuf>), String> {
    let mut options = LaunchOptions::default();
    let mut profile = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} needs a value\n{USAGE}"))
        };
        match arg.as_str() {
            "--attach" => {
                let id = value("--attach")?;
                if !zword_gui::mcp::session::valid_session_id(&id) {
                    return Err("Invalid Zword session ID.".into());
                }
                options.attach = Some(id);
            }
            "--select" => {
                let v = value("--select")?;
                options.select = Some(
                    parse_hex_address(&v).map_err(|_| format!("--select: invalid address {v}"))?,
                );
            }
            "--line" => {
                let v = value("--line")?;
                options.line = Some(
                    v.parse()
                        .map_err(|_| format!("--line: {v} is not a number"))?,
                );
            }
            "--screenshot" => options.screenshot = Some(PathBuf::from(value("--screenshot")?)),
            "--filter" => options.filter = Some(value("--filter")?),
            "--profile" => profile = Some(PathBuf::from(value("--profile")?)),
            "--server" | "--store" => {
                let path = PathBuf::from(value(&arg)?);
                if path.as_os_str().is_empty() {
                    return Err(format!("{arg} needs a path\n{USAGE}"));
                }
                if arg == "--server" {
                    options.server = Some(path);
                } else {
                    options.store = Some(path);
                }
            }
            "--panel" => {
                let panel = value("--panel")?;
                options.show_callees = panel == "callees";
                options.show_annotations = panel == "annotations";
                options.panel = match panel.as_str() {
                    "disassembly" | "annotations" => DetailPanel::Disassembly,
                    "references" | "callers" | "callees" => DetailPanel::References,
                    "strings" => DetailPanel::Strings,
                    "hex" => DetailPanel::Hex,
                    "graph" => DetailPanel::Graph,
                    "ir" => DetailPanel::Ir,
                    "ssa" => DetailPanel::Ssa,
                    "hir" => DetailPanel::Hir,
                    "debug" => DetailPanel::Debug,
                    _ => return Err(format!("Unknown panel {panel}\n{USAGE}")),
                };
            }
            "--string-query" => options.string_query = Some(value("--string-query")?),
            "-h" | "--help" => return Err(USAGE.to_string()),
            other if other.starts_with("--") => {
                return Err(format!("unknown option {other}\n{USAGE}"));
            }
            file => {
                if let Some(previous) = options.file.replace(PathBuf::from(file)) {
                    options.more_files.push(previous);
                }
            }
        }
    }
    if options.attach.is_some() && options.file.is_some() {
        return Err(format!("Choose either a file or a session.\n{USAGE}"));
    }
    Ok((options, profile))
}

fn main() -> eframe::Result {
    crash::install();
    let (options, profile) = match parse_args() {
        Ok(parsed) => parsed,
        Err(message) => {
            crash::message(&message);
            std::process::exit(if message == USAGE { 0 } else { 2 });
        }
    };
    let profile = match zword_gui::paths::init_profile(profile) {
        Ok(Some(profile)) => {
            if let Err(error) = zword_gui::paths::create_private_dir_if_missing(&profile) {
                crash::message(&format!(
                    "Cannot create profile {}: {error}",
                    profile.display()
                ));
                std::process::exit(2);
            }
            Some(profile)
        }
        Ok(None) => None,
        Err(message) => {
            crash::message(&message);
            std::process::exit(2);
        }
    };
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(zword_gui::paths::TITLE)
        .with_inner_size([1440.0, 860.0])
        .with_min_inner_size([800.0, 480.0])
        .with_drag_and_drop(true);
    let logo = include_bytes!("../assets/zword-window.png");
    if let Ok(icon) = eframe::icon_data::from_png_bytes(logo) {
        viewport = viewport.with_icon(icon);
    }
    let native = eframe::NativeOptions {
        viewport,
        // A scripted screenshot run starts clean, ignoring saved window state.
        persist_window: options.screenshot.is_none(),
        // eframe takes the settings file itself, despite its field name.
        persistence_path: profile.map(|profile| profile.join(zword_gui::paths::SETTINGS_FILE)),
        ..Default::default()
    };
    eframe::run_native(
        zword_gui::paths::APP_ID,
        native,
        Box::new(move |cc| Ok(Box::new(ZwordApp::new(cc, options)))),
    )
    .inspect_err(|error| crash::message(&format!("Zword could not run. {error}")))
}
