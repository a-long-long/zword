//! Windows preview packaging. This example runs only when explicitly requested.
//! See NOTICES.md for the command and scope. Never reads the engine's Cargo graph.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

mod verify_release;

use serde_json::Value;
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const GUI: &str = env!("CARGO_MANIFEST_DIR");
const TARGET: &str = "x86_64-pc-windows-gnu";

fn run(program: &str, args: &[&str]) -> Result<String> {
    let output =
        Command::new(env::var_os(program.to_uppercase()).unwrap_or_else(|| program.into()))
            .current_dir(GUI)
            .args(args)
            .stderr(Stdio::inherit())
            .output()?;
    if !output.status.success() {
        return Err(format!("{program} {args:?} failed ({})", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn string(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing Cargo field {v}").into())
}

// Metadata alone includes unused optional renderers. Select the actual release
// artifacts, including cached, build-script and procedural macro packages.
fn release(root: &str) -> Result<(PathBuf, BTreeSet<String>)> {
    let build = run(
        "cargo",
        &[
            "build",
            "-j",
            "4",
            "--release",
            "--locked",
            "--offline",
            "--bin",
            "zword-gui",
            "--message-format=json-render-diagnostics",
        ],
    )?;
    let mut packages = BTreeSet::new();
    let mut exe = None;
    for line in build.lines() {
        let event: Value = serde_json::from_str(line)?;
        if event["reason"] != "compiler-artifact" {
            continue;
        }
        let id = string(&event["package_id"])?;
        if id != root {
            packages.insert(id.to_owned());
        } else if event["target"]["name"] == "zword-gui" && !event["executable"].is_null() {
            if event["features"]
                .as_array()
                .is_none_or(|items| items.iter().any(|item| item == "qa"))
            {
                return Err("Only a normal release build can be packaged.".into());
            }
            exe = Some(PathBuf::from(string(&event["executable"])?));
        }
    }
    let exe = exe.ok_or("Cargo did not report the GUI executable.")?;
    if exe.file_name().is_none_or(|name| name != "zword-gui.exe") || packages.is_empty() {
        return Err("Unexpected release target or empty graph.".into());
    }
    Ok((exe, packages))
}

fn legal(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace([' ', '_'], "-");
    [
        "license",
        "licence",
        "unlicense",
        "copying",
        "copyright",
        "notice",
        "authors",
        "credits",
        "patents",
        "attribution",
        "third-party-licenses",
        "third-party-notices",
    ]
    .iter()
    .any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with(['-', '.']))
    })
}

fn collect(dir: &Path, files: &mut BTreeSet<PathBuf>, rights: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_symlink() {
            return Err(format!("Registry link requires manual review: {}", path.display()).into());
        }
        if kind.is_dir() {
            collect(&path, files, rights)?;
        } else if kind.is_file() {
            if legal(&entry.file_name().to_string_lossy()) {
                files.insert(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                // Source-only attributions such as AccessKit's Chromium credits
                // and enum-map's SPDX copyright lines.
                for line in String::from_utf8_lossy(&fs::read(path)?).lines().take(32) {
                    let Some(line) = line.strip_prefix("//").map(str::trim) else {
                        continue;
                    };
                    if line.starts_with("Copyright ") || line.starts_with("SPDX-FileCopyrightText:")
                    {
                        rights.insert(line.to_owned());
                    }
                }
            }
        }
    }
    Ok(())
}

fn text(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    let content = fs::read_to_string(path)?;
    if content.trim().is_empty() {
        return Err(format!("Empty notice {}", path.display()).into());
    }
    Ok(content.trim_start_matches('\u{feff}').replace("\r\n", "\n"))
}

fn source(pkg: &Value) -> Result<&Path> {
    Path::new(string(&pkg["manifest_path"])?)
        .parent()
        .ok_or("Missing registry source directory".into())
}

// These reviewed archives omit their root text. Choose the declared Apache
// alternative where offered. A future missing package must be checked again.
fn supplement(key: &str, license: &str) -> Result<&'static str> {
    match (key, license) {
        ("clipboard-win@5.5.0", "BSL-1.0") => Ok("BSL-1.0"),
        (
            "accesskit@0.25.2"
            | "accesskit_consumer@0.39.3"
            | "accesskit_windows@0.35.3"
            | "accesskit_winit@0.34.3"
            | "ecolor@0.38.0"
            | "eframe@0.38.0"
            | "egui@0.38.0"
            | "egui-winit@0.38.0"
            | "egui_extras@0.38.0"
            | "egui_glow@0.38.0"
            | "egui_system_font_provider@0.38.0"
            | "emath@0.38.0"
            | "enum-map@3.1.0"
            | "enum-map-derive@1.0.1"
            | "epaint@0.38.0"
            | "epaint_default_fonts@0.38.0"
            | "gl_generator@0.14.0"
            | "khronos_api@3.1.0"
            | "profiling@1.0.18",
            "MIT OR Apache-2.0"
            | "Apache-2.0"
            | "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0",
        ) => Ok("Apache-2.0"),
        _ => Err(format!("{key} is missing a reviewed root license text ({license})").into()),
    }
}

fn fonts(gui: &Path, fallback: &Path, dest: &Path, exe: &[u8]) -> Result<()> {
    fs::create_dir(dest)?;
    let bundled = gui.join("assets/fonts");
    let original = text(bundled.join("README"))?;
    for (dir, files) in [
        (
            bundled.as_path(),
            &["README", "Inter-OFL.txt", "JetBrainsMono-OFL.txt"][..],
        ),
        (
            fallback,
            &[
                "Hack-Regular.txt",
                "UFL.txt",
                "OFL.txt",
                "egui-icons.txt",
                "emoji-icon-font-mit-license.txt",
            ][..],
        ),
    ] {
        for file in files {
            text(dir.join(file))?;
            fs::copy(dir.join(file), dest.join(file))?;
        }
    }
    let mut report = String::from("file\tembedded\tsha256\tnotice\n");
    for (file, notice, required) in [
        ("Inter-Regular.ttf", "Inter-OFL.txt", true),
        ("Inter-SemiBold.ttf", "Inter-OFL.txt", true),
        ("JetBrainsMonoNL-Regular.ttf", "JetBrainsMono-OFL.txt", true),
        ("JetBrainsMonoNL-Bold.ttf", "JetBrainsMono-OFL.txt", true),
        ("Hack-Regular.ttf", "Hack-Regular.txt", true),
        ("Ubuntu-Light.ttf", "UFL.txt", true),
        ("egui-icons.ttf", "emoji-icon-font-mit-license.txt", true),
        ("NotoEmoji-Regular.ttf", "OFL.txt", false),
        (
            "emoji-icon-font.ttf",
            "emoji-icon-font-mit-license.txt",
            false,
        ),
    ] {
        let local = bundled.join(file);
        let app = local.is_file();
        let bytes = fs::read(if app { local } else { fallback.join(file) })?;
        let digest = format!("{:x}", Sha256::digest(&bytes));
        if bytes.is_empty() || (app && !original.contains(&format!("{digest}  {file}"))) {
            return Err(format!("{file} does not match the bundled font record.").into());
        }
        let embedded = exe.windows(bytes.len()).any(|window| window == bytes);
        if required && !embedded {
            return Err(format!("Missing expected font bytes for {file}.").into());
        }
        writeln!(report, "{file}\t{embedded}\t{digest}\t{notice}")?;
    }
    fs::write(dest.join("inventory.tsv"), report)?;
    Ok(())
}

fn package(dest: &Path) -> Result<()> {
    let gui = Path::new(GUI);
    let rust = run("rustc", &["-vV"])?;
    if !rust.lines().any(|line| line == format!("host: {TARGET}"))
        || env::var("CARGO_BUILD_TARGET").is_ok_and(|target| target != TARGET)
    {
        return Err(format!("Use the stable {TARGET} toolchain.").into());
    }
    let meta: Value = serde_json::from_str(&run(
        "cargo",
        &[
            "metadata",
            "--locked",
            "--offline",
            "--format-version",
            "1",
            "--filter-platform",
            TARGET,
        ],
    )?)?;
    let (exe, ids) = release(string(&meta["resolve"]["root"])?)?;
    let mut packages = BTreeMap::new();
    for pkg in meta["packages"]
        .as_array()
        .ok_or("No packages in metadata.")?
    {
        if ids.contains(string(&pkg["id"])?) {
            let key = format!("{}@{}", string(&pkg["name"])?, string(&pkg["version"])?);
            packages.insert(key, pkg);
        }
    }
    if packages.len() != ids.len() {
        return Err("Build and metadata disagree on dependency identities.".into());
    }
    let bytes = fs::read(exe)?;
    verify_release::check(&bytes)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    fs::write(dest.join("zword-gui.exe"), &bytes)?;
    fs::copy(gui.join("NOTICES.md"), dest.join("NOTICES.md"))?;
    fs::copy(gui.join("../LICENSE"), dest.join("LICENSE"))?;
    let sysroot = run("rustc", &["--print", "sysroot"])?;
    let library = Path::new(sysroot.trim()).join("share/doc/rust/COPYRIGHT-library.html");
    if !text(&library)?.contains("Copyright notices for The Rust Standard Library") {
        return Err("Install rust-docs for this build toolchain.".into());
    }
    fs::copy(library, dest.join("COPYRIGHT-library.html"))?;
    let find = |key: &str| -> Result<&Path> {
        source(
            packages
                .get(key)
                .ok_or_else(|| format!("Review the changed dependency {key}."))?,
        )
    };
    fonts(
        gui,
        &find("epaint_default_fonts@0.38.0")?.join("fonts"),
        &dest.join("fonts"),
        &bytes,
    )?;
    let apache = text(gui.join("../LICENSE"))?;
    let boost = text(find("error-code@3.4.0")?.join("LICENSE"))?;
    if !apache.contains("Apache License")
        || !boost.starts_with("Boost Software License - Version 1.0")
    {
        return Err("Review changed license texts.".into());
    }
    let mut notices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut list = String::from("crate\tversion\tcargo_license\ttext_source\trepository\n");
    let mut header = format!(
        "Zword GUI • Windows GNU release\nTarget {TARGET}\nExecutable SHA-256 {digest}\n{rust}\n"
    );
    writeln!(
        header,
        "{} third-party packages, including build tools. Full texts shared by multiple crates appear once.\n",
        packages.len()
    )?;
    let mut supplemental = 0;
    for (key, pkg) in &packages {
        let root = source(pkg)?;
        let mut files = BTreeSet::new();
        let mut rights = BTreeSet::new();
        collect(root, &mut files, &mut rights)?;
        if let Some(file) = pkg["license_file"].as_str() {
            let file = root.join(file);
            if !file.canonicalize()?.starts_with(root.canonicalize()?) {
                return Err(format!("{key} license file leaves its package.").into());
            }
            files.insert(file);
        }
        let license = string(&pkg["license"])?;
        let mut origin = "crate";
        let has_root_text = files.iter().any(|file| {
            let Some(name) = file.file_name() else {
                return false;
            };
            let name = name.to_string_lossy().to_ascii_lowercase();
            file.parent() == Some(root)
                && ["license", "licence", "unlicense", "copying"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        });
        if !has_root_text {
            origin = supplement(key, license)?;
            supplemental += 1;
            let body = if origin == "BSL-1.0" { &boost } else { &apache };
            notices
                .entry(body.clone())
                .or_default()
                .insert(format!("{key} • supplemental {origin}"));
        }
        for file in files {
            let rel = file
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            notices
                .entry(text(&file)?)
                .or_default()
                .insert(format!("{key} • {rel}"));
        }
        if key.starts_with("accesskit") {
            notices
                .entry(text(gui.join("licenses/AccessKit-LICENSE.chromium"))?)
                .or_default()
                .insert(format!("{key} • LICENSE.chromium"));
        }
        if key == "khronos_api@3.1.0" {
            for (file, from, to) in [
                ("api_egl/api/egl.xml", "<!--", "-->"),
                ("api/xml/wgl.xml", "<comment>", "--------"),
            ] {
                let xml = text(root.join(file))?;
                let body = xml
                    .split_once(from)
                    .and_then(|(_, b)| b.split_once(to))
                    .map(|(b, _)| b.trim())
                    .filter(|b| b.contains("Copyright"))
                    .ok_or("Khronos registry header changed.")?;
                notices
                    .entry(body.into())
                    .or_default()
                    .insert(format!("{key} • {file}"));
            }
        }
        writeln!(
            list,
            "{}\t{}\t{license}\t{origin}\t{}",
            string(&pkg["name"])?,
            string(&pkg["version"])?,
            pkg["repository"].as_str().unwrap_or("")
        )?;
        writeln!(header, "{key}    {license}")?;
        for author in pkg["authors"].as_array().into_iter().flatten() {
            writeln!(header, "  Cargo author    {}", string(author)?)?;
        }
        for line in rights {
            writeln!(header, "  {line}")?;
        }
    }
    for (body, labels) in notices {
        header.push_str("\n----------------------------------------------------------------\n");
        for label in labels {
            writeln!(header, "{label}")?;
        }
        writeln!(header, "\n{body}")?;
    }
    fs::write(dest.join("THIRD-PARTY-NOTICES.txt"), header)?;
    fs::write(dest.join("DEPENDENCIES.tsv"), list)?;
    println!(
        "{} packages, {supplemental} reviewed supplements. Executable SHA-256 {digest}",
        packages.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    if cfg!(feature = "qa") {
        return Err("Refusing to package with the qa feature enabled.".into());
    }
    let mut args = env::args_os().skip(1);
    let out = PathBuf::from(args.next().ok_or("Give a new output directory.")?);
    if args.next().is_some() || !out.is_absolute() || out.try_exists()? {
        return Err("Give one new absolute directory. Existing files are never replaced.".into());
    }
    let parent = out.parent().ok_or("Missing parent folder.")?;
    let temp = tempfile::Builder::new()
        .prefix(".zword-package-")
        .tempdir_in(parent)?;
    package(temp.path())?;
    fs::rename(temp.path(), &out)?;
    let _ = temp.keep();
    println!("Ready in {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filename_matching_covers_nested_notices_and_skips_program_sources() {
        for n in [
            "license-apache-2.0",
            "LICENSE.md",
            "COPYING",
            "LICENSE-LIBM-MIT",
            "NOTICE",
            "AUTHORS",
            "THIRD_PARTY_NOTICES.txt",
        ] {
            assert!(legal(n), "{n}");
        }
        for n in ["licensed.rs", "copyrights", "author.rs", "readme.md"] {
            assert!(!legal(n), "{n}");
        }
    }
    #[test]
    fn new_license_gaps_are_not_silently_filled() {
        assert_eq!(
            supplement("egui@0.38.0", "MIT OR Apache-2.0").unwrap(),
            "Apache-2.0"
        );
        assert!(supplement("egui@9.0.0", "MIT OR Apache-2.0").is_err());
        assert!(supplement("egui@0.38.0", "MIT").is_err());
    }
}
