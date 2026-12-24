#[cfg(target_os = "macos")]
mod work_session;
use sha2::{Digest, Sha256};
#[cfg(target_os = "macos")]
mod feth_acceptance;
mod linux_abi;
#[cfg(target_os = "linux")]
mod linux_acceptance;
#[cfg(any(target_os = "macos", test))]
mod network_acceptance;
mod notices;
mod package_manifest;
mod package_privacy;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod runner_setup;
#[cfg(windows)]
#[path = "runner_setup_windows.rs"]
mod runner_setup;
#[cfg(any(target_os = "macos", test))]
mod single_target_acceptance;
#[cfg(windows)]
mod windows_acceptance;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    if !status.success() {
        return Err(format!("{cmd:?} failed: {status}").into());
    }
    Ok(())
}
fn text(cmd: &mut Command) -> Result<String> {
    let o = cmd.output()?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).into_owned().into());
    }
    Ok(String::from_utf8(o.stdout)?.trim().into())
}
fn digest(path: &Path) -> Result<String> {
    Ok(sha256_hex(&fs::read(path)?))
}
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn main() -> Result<()> {
    let task = std::env::args().nth(1).unwrap_or("build".into());
    #[cfg(windows)]
    let packaged = std::env::current_exe()?
        .file_name()
        .is_some_and(|n| n == "studio-tools.exe");
    #[cfg(not(windows))]
    let packaged = false;
    if packaged
        && (!matches!(
            task.as_str(),
            "prepare-runner" | "verify-installed-runner" | "probe-windows-authorization"
        ) || std::env::args().nth(2).is_none())
    {
        return Err("Usage: studio-tools.exe prepare-runner PATH | verify-installed-runner HASH | probe-windows-authorization HASH".into());
    }
    // Resolve the supplied package path from the caller's directory and keep
    // source checkout paths out of these standalone package evidence commands.
    if task == "verify-linux-abi" {
        return linux_abi::main_entry();
    }
    if task == "verify-package-privacy" {
        return package_privacy::main_entry();
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_owned();
    let root = if packaged {
        std::env::current_dir()?
    } else {
        root
    };
    std::env::set_current_dir(&root)?;
    match task.as_str() {
        #[cfg(target_os = "macos")]
        "work-session" => work_session::main_entry(&root)?,
        #[cfg(any(target_os = "macos", test))]
        "network-acceptance" => network_acceptance::main_entry()?,
        #[cfg(any(target_os = "macos", test))]
        "single-target-acceptance" => single_target_acceptance::main_entry()?,
        #[cfg(any(target_os="macos", target_os="linux", windows))]
        "prepare-runner" => runner_setup::prepare(&root)?,
        #[cfg(windows)]
        "verify-installed-runner" => runner_setup::verify_installed()?,
        #[cfg(windows)]
        "verify-windows-installation" => runner_setup::verify_ci(&root)?,
        #[cfg(windows)]
        "probe-windows-token" => windows_acceptance::token_probe()?,
        #[cfg(windows)]
        "verify-windows-elevated-entry" => windows_acceptance::guard_probe(&root)?,
        #[cfg(windows)]
        "smoke-windows-package" => windows_acceptance::package_smoke()?,
        #[cfg(windows)]
        "verify-windows-uac" => windows_acceptance::verify_uac(&root)?,
        #[cfg(windows)]
        "prepare-windows-uac-tests" => windows_acceptance::package_tests(&root)?,
        #[cfg(windows)]
        "windows-uac-cancel-fixture" => windows_acceptance::cancel_fixture()?,
        #[cfg(windows)]
        "windows-uac-fixture" | "probe-windows-authorization" => windows_acceptance::uac_fixture()?,
        #[cfg(windows)]
        "windows-limited-token-fixture" => windows_acceptance::token_fixture()?,
        #[cfg(target_os = "macos")]
        "feth-acceptance" => {
            let code = feth_acceptance::main_entry()?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        #[cfg(any(target_os="macos", target_os="linux"))]
        "install-runner" => runner_setup::install()?,
        #[cfg(any(target_os="macos", target_os="linux"))]
        "probe-authorization" => runner_setup::probe()?,
        #[cfg(target_os="linux")]
        "verify-linux-authorization" => linux_acceptance::verify(&root)?,
        #[cfg(target_os="linux")]
        "linux-authorization-owner-fixture" => linux_acceptance::owner_fixture()?,
        "test" => {
            #[cfg(windows)]
            if studio_platform::windows::Process::open(std::process::id())?.elevation()?.elevated {
                if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
                    return Err("Run application tests from an ordinary terminal, not as Administrator".into());
                }
                return windows_acceptance::limited(&["test"]);
            }
            run(Command::new("cargo").args(["test", "--locked", "--workspace", "--all-targets", "--no-fail-fast"]))?;
            run(Command::new("cargo").args([
                "clippy",
                "--locked",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]))?;
            run(Command::new("cargo").args(["fmt", "--all", "--check"]))?;
        }
        "build" | "package" => {
            let release = std::env::args().any(|a| a == "--release");
            let mut cmd = Command::new("cargo");
            cmd.args([
                "build",
                "--locked",
                "-p",
                "studio-ui",
                "-p",
                "studio-runner",
                "-p",
                "studio-inspection",
            ]);
            // Privileged helper installation and the working-session tooling
            // require executables to depend only on system libraries.
            #[cfg(target_os = "macos")]
            cmd.env("SQLITE3_STATIC", "1");
            if release {
                cmd.arg("--release");
                // The standalone Windows tool must use the same profile as the
                // other packaged binaries, even when cargo xtask is debug.
                if cfg!(windows) {
                    cmd.args(["-p", "xtask"]);
                }
            }
            run(&mut cmd)?;
            let target = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| root.join("target"))
                .join(if release { "release" } else { "debug" });
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis();
            let dist = root.join("dist").join(format!("build-{stamp}"));
            fs::create_dir_all(&dist)?;
            let source_commit = text(Command::new("git").args(["rev-parse", "HEAD"]))?;
            let dirty = !text(Command::new("git").args(["status", "--porcelain"]))?.is_empty();
            // Before any copy or signature: the macOS bundle signature must cover these files.
            notices::install(
                &root,
                &notices::directory(&dist, cfg!(target_os = "macos")),
                notices::packages(cfg!(windows)),
                &source_commit,
                dirty,
            )?;
            if cfg!(target_os = "macos") {
                let bundle = dist.join("Masscan Studio.app");
                let macos = bundle.join("Contents/MacOS");
                fs::create_dir_all(&macos)?;
                for name in ["studio-launcher", "studio-ui", "studio-runner", "studio-inspect"] {
                    let dst = macos.join(name);
                    fs::copy(target.join(name), &dst)?;
                }
                fs::write(
                    bundle.join("Contents/Info.plist"),
                    r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>CFBundleExecutable</key><string>studio-launcher</string><key>CFBundleIdentifier</key><string>dev.masscanstudio.rust</string><key>CFBundleName</key><string>Masscan Studio</string><key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>0.1.0</string><key>CFBundlePackageType</key><string>APPL</string><key>LSMinimumSystemVersion</key><string>14.0</string><key>NSHighResolutionCapable</key><true/></dict></plist>"#,
                )?;
                let deps = text(Command::new("otool").arg("-L").arg(macos.join("studio-ui")))?;
                if let Some(sqlite) = deps
                    .lines()
                    .filter_map(|l| l.split_whitespace().next())
                    .find(|p| p.contains("libsqlite3") && !p.starts_with("/usr/lib/"))
                {
                    let framework = bundle.join("Contents/Frameworks");
                    fs::create_dir_all(&framework)?;
                    let dest = framework.join("libsqlite3.0.dylib");
                    fs::copy(sqlite, &dest)?;
                    run(Command::new("install_name_tool")
                        .args(["-id", "@rpath/libsqlite3.0.dylib"])
                        .arg(&dest))?;
                    run(Command::new("install_name_tool")
                        .args([
                            "-change",
                            sqlite,
                            "@executable_path/../Frameworks/libsqlite3.0.dylib",
                        ])
                        .arg(macos.join("studio-ui")))?;
                    run(Command::new("codesign")
                        .args(["--force", "--sign", "-", "--timestamp=none"])
                        .arg(&dest))?;
                }
                // Fresh copies/inodes and signing only after every Mach-O change avoid taskgated's stale signatures.
                for name in ["studio-runner", "studio-inspect", "studio-ui", "studio-launcher"] {
                    run(Command::new("codesign")
                        .args(["--force", "--sign", "-", "--timestamp=none"])
                        .arg(macos.join(name)))?;
                }
                run(Command::new("codesign")
                    .args(["--force", "--sign", "-", "--timestamp=none"])
                    .arg(&bundle))?;
                run(Command::new("codesign")
                    .args(["--verify", "--deep", "--strict", "--verbose=2"])
                    .arg(&bundle))?;
                #[cfg(target_os = "macos")]
                runner_setup::validate_package(&macos)?;
                println!("App: {}", bundle.display());
            } else {
                for name in ["studio-ui", "studio-runner", "studio-inspect"] {
                    let name = format!("{name}{}", std::env::consts::EXE_SUFFIX);
                    let dst = dist.join(&name);
                    fs::copy(target.join(&name), &dst)?;
                }
                if cfg!(windows) {
                    let dir = std::env::var_os("SQLITE3_LIB_DIR").ok_or(
                        "Set SQLITE3_LIB_DIR to the verified external SQLite DLL/import library",
                    )?;
                    let dest = dist.join("sqlite3.dll");
                    fs::copy(PathBuf::from(dir).join("sqlite3.dll"), &dest)?;
                    // Standalone installation/probe utility: does not need Cargo
                    // or the source checkout on the acceptance machine.
                    let tool = dist.join("studio-tools.exe");
                    let source = if release {
                        target.join("xtask.exe")
                    } else {
                        std::env::current_exe()?
                    };
                    fs::copy(source, &tool)?;
                }
            }
            // Inventory the finished package, including Info.plist and code
            // signature resources created after the executable copies.
            let file_hashes = package_manifest::inventory(&dist)?;
            let provenance = serde_json::json!({
                "schema_version": 2,
                "version": env!("CARGO_PKG_VERSION"),
                "protocol_version": studio_protocol::VERSION,
                "raw_profiles": studio_protocol::RAW_PROFILES,
                "source_commit": source_commit,
                "dirty": dirty,
                "cargo_lock_sha256": digest(&root.join("Cargo.lock"))?,
                "platform": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "profile": if release { "release" } else { "debug" },
                "signing": if cfg!(target_os = "macos") { "ad-hoc" } else { "unsigned" },
                "notarized": false,
                "files": file_hashes,
            });
            fs::write(
                dist.join("manifest.json"),
                serde_json::to_vec_pretty(&provenance)?,
            )?;
            package_manifest::verify(&dist)?;
            notices::verify(&dist)?;
            println!("Artifacts: {}", dist.display());
        }
        "third-party-notices" => notices::main_entry(&root)?,
        "verify-package" => {
            let dist = std::env::args_os().nth(2).map(PathBuf::from)
                .ok_or("Usage: cargo xtask verify-package DIR")?;
            let count = package_manifest::verify(&dist)?;
            notices::verify(&dist)?;
            #[cfg(target_os = "macos")]
            if dist.join("Masscan Studio.app").is_dir() {
                run(Command::new("codesign")
                    .args(["--verify", "--deep", "--strict", "--verbose=2"])
                    .arg(dist.join("Masscan Studio.app")))?;
                runner_setup::validate_package(&dist.join("Masscan Studio.app/Contents/MacOS"))?;
            }
            println!("Verified {count} package files: {}", dist.display());
        }
        _ => return Err("Usage: cargo xtask build [--release] | package [--release] | verify-package DIR | third-party-notices FILE [TARGET] | verify-package-privacy DIR [--reviewed-file PATH=SHA256=COUNT] | verify-linux-abi PACKAGE_DIR --max-glibc MAJOR.MINOR[.PATCH] | test | prepare-runner [PATH] | install-runner DIR | probe-authorization PATH (macOS/Linux) | feth-acceptance --out DIR --app APP --lab LAB [--manual] [--dry-run] (macOS) | verify-installed-runner HASH (Windows; install via reviewed install.ps1)".into()),
    }
    Ok(())
}
