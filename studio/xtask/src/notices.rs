//! Licence texts, third-party notices and the source pointer of a finished package.
use crate::{Result, text};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const REPOSITORY: &str = "https://github.com/disclaimer8/masscan-studio";
const LICENSE: &str = "LICENSE";
const NOTICE: &str = "NOTICE";
const ENGINE_NOTICE: &str = "NOTICE-rmasscan";
const THIRD_PARTY: &str = "THIRD-PARTY-NOTICES.txt";
const STANDARD_LIBRARY: &str = "RUST-STANDARD-LIBRARY-NOTICES.html";
const SOURCE: &str = "SOURCE.txt";
const PROJECT_LICENCE: &str = "AGPL-3.0-only";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// A shorter file is a pointer ("see ../LICENSE"), not a licence.
const MIN_LICENCE_BYTES: usize = 400;

/// Crates published without a licence file, and the reviewed copies in `studio/licences`.
/// The declared licence is part of the key: a changed one needs a new review.
struct Reviewed {
    crates: &'static [&'static str],
    licence: &'static str,
    files: &'static [&'static str],
}

const OBJC2: &[&str] = &["objc2/LICENSE.md", "objc2/LICENSE-MIT.txt"];
const REVIEWED: &[Reviewed] = &[
    Reviewed {
        crates: &[
            "accesskit",
            "accesskit_atspi_common",
            "accesskit_consumer",
            "accesskit_macos",
            "accesskit_unix",
            "accesskit_windows",
        ],
        licence: "MIT OR Apache-2.0",
        files: &[
            "accesskit/AUTHORS.txt",
            "accesskit/LICENSE-APACHE.txt",
            "accesskit/LICENSE-CHROMIUM.txt",
            "accesskit/LICENSE-MIT.txt",
        ],
    },
    Reviewed {
        crates: &["accesskit_winit"],
        licence: "Apache-2.0",
        files: &["accesskit/AUTHORS.txt", "accesskit/LICENSE-APACHE.txt"],
    },
    Reviewed {
        crates: &[
            "block2",
            "objc-sys",
            "objc2",
            "objc2-app-kit",
            "objc2-encode",
            "objc2-foundation",
        ],
        licence: "MIT",
        files: OBJC2,
    },
    Reviewed {
        crates: &[
            "dispatch2",
            "objc2-app-kit",
            "objc2-core-foundation",
            "objc2-core-graphics",
            "objc2-core-text",
            "objc2-quartz-core",
            "objc2-uniform-type-identifiers",
        ],
        licence: "Zlib OR Apache-2.0 OR MIT",
        files: OBJC2,
    },
    Reviewed {
        crates: &["dispatch"],
        licence: "MIT",
        files: &["dispatch/NOTE.txt", "objc2/LICENSE-MIT.txt"],
    },
    Reviewed {
        crates: &["lyon_algorithms", "lyon_extra", "lyon_geom", "lyon_path"],
        licence: "MIT OR Apache-2.0",
        files: &["lyon/LICENSE-APACHE.txt", "lyon/LICENSE-MIT.txt"],
    },
    Reviewed {
        crates: &["clipboard-win"],
        licence: "BSL-1.0",
        files: &["clipboard-win/LICENSE.txt"],
    },
    Reviewed {
        crates: &["rspolib"],
        licence: "MIT",
        files: &["rspolib/LICENSE.txt"],
    },
    Reviewed {
        crates: &["taffy"],
        licence: "MIT",
        files: &["taffy/LICENSE.txt"],
    },
];

/// Add every licence file to `dir`. On macOS this must run before code signing.
pub(crate) fn install(
    root: &Path,
    dir: &Path,
    binaries: &[&str],
    commit: &str,
    dirty: bool,
) -> Result<()> {
    fs::create_dir_all(dir)?;
    let repository = root.parent().ok_or("Studio has no repository root")?;
    for (source, name) in [
        (repository.join("LICENSE"), LICENSE),
        (root.join("NOTICE"), NOTICE),
        (repository.join("rmasscan/NOTICE"), ENGINE_NOTICE),
        (standard_library_notices(root)?, STANDARD_LIBRARY),
    ] {
        fs::write(dir.join(name), read_text(&source)?)?;
    }
    fs::write(
        dir.join(THIRD_PARTY),
        third_party(root, &host(root)?, binaries)?,
    )?;
    fs::write(dir.join(SOURCE), source_pointer(commit, dirty))?;
    Ok(())
}

/// Require the licence files and a source pointer that matches the manifest.
pub(crate) fn verify(dist: &Path) -> Result<()> {
    let manifest: Value = serde_json::from_slice(&fs::read(dist.join("manifest.json"))?)?;
    let dir = directory(dist, manifest["platform"] == "macos");
    let read = |name: &str| -> Result<String> {
        let body = read_text(&dir.join(name))
            .map_err(|e| format!("Package licence file {name} is missing or unreadable: {e}"))?;
        if body.trim().is_empty() {
            return Err(format!("Package licence file {name} is empty").into());
        }
        Ok(body)
    };
    for (name, marker) in [
        (LICENSE, "GNU AFFERO GENERAL PUBLIC LICENSE"),
        (NOTICE, "Masscan Studio"),
        (ENGINE_NOTICE, "Robert David Graham"),
        (THIRD_PARTY, "\nslint "),
        (STANDARD_LIBRARY, "Rust Standard Library"),
    ] {
        if !read(name)?.contains(marker) {
            return Err(format!("Package licence file {name} has unexpected contents").into());
        }
    }
    let commit = manifest["source_commit"]
        .as_str()
        .filter(|commit| !commit.is_empty())
        .ok_or("Package manifest has no source commit")?;
    if read(SOURCE)? != source_pointer(commit, manifest["dirty"] != false) {
        return Err(format!("{SOURCE} does not match the package manifest").into());
    }
    Ok(())
}

/// The directory of the licence files inside a finished package.
pub(crate) fn directory(dist: &Path, macos: bool) -> PathBuf {
    if macos {
        dist.join("Masscan Studio.app/Contents/Resources")
    } else {
        dist.to_owned()
    }
}

/// `cargo xtask third-party-notices FILE [TARGET]`: review the notices of one target.
pub(crate) fn main_entry(root: &Path) -> Result<()> {
    let args = std::env::args().skip(2).collect::<Vec<_>>();
    let (file, target) = match args.as_slice() {
        [file] => (file, host(root)?),
        [file, target] => (file, target.clone()),
        _ => return Err("Usage: cargo xtask third-party-notices FILE [TARGET]".into()),
    };
    let body = third_party(root, &target, packages(target.contains("windows")))?;
    fs::write(file, body)?;
    println!("Third-party notices for {target}: {file}");
    Ok(())
}

/// Cargo packages whose executables are shipped.
pub(crate) fn packages(windows: bool) -> &'static [&'static str] {
    // xtask is shipped as studio-tools.exe.
    if windows {
        &["studio-ui", "studio-runner", "studio-inspection", "xtask"]
    } else {
        &["studio-ui", "studio-runner", "studio-inspection"]
    }
}

fn source_pointer(commit: &str, dirty: bool) -> String {
    let mut out = format!(
        "Corresponding source of this Masscan Studio package\n\n\
         Repository: {REPOSITORY}\n\
         Commit:     {commit}\n\
         Browse:     {REPOSITORY}/tree/{commit}\n\n\
         studio/PACKAGING.md in that revision describes the build. studio/Cargo.lock pins\n\
         every third-party crate; their sources are published on https://crates.io.\n"
    );
    if dirty {
        out.push_str(
            "\nWARNING: the worktree had uncommitted changes. The commit above does not fully\n\
             describe this package. Do not distribute it.\n",
        );
    }
    out
}

fn host(root: &Path) -> Result<String> {
    text(Command::new("rustc").arg("-vV").current_dir(root))?
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or("rustc does not report its host target".into())
}

/// The toolchain ships the notices of the standard library that it links statically.
fn standard_library_notices(root: &Path) -> Result<PathBuf> {
    let sysroot = text(
        Command::new("rustc")
            .args(["--print", "sysroot"])
            .current_dir(root),
    )?;
    Ok(Path::new(&sysroot).join("share/doc/rust/COPYRIGHT-library.html"))
}

fn third_party(root: &Path, target: &str, binaries: &[&str]) -> Result<String> {
    // `cargo tree` resolves features exactly like the package build. `cargo metadata`
    // unifies them over the whole workspace, so it supplies only paths and licences.
    let mut tree = Command::new("cargo");
    tree.current_dir(root).args([
        "tree", "--locked", "--quiet", "--edges", "normal", "--prefix", "none", "--format", "{p}",
        "--target", target,
    ]);
    for package in binaries {
        tree.args(["-p", package]);
    }
    let mut metadata = Command::new("cargo");
    metadata
        .current_dir(root)
        .args(["metadata", "--locked", "--quiet", "--format-version", "1"]);
    // Macro crates are built for the host, so a review of another target needs every platform.
    if target == host(root)? {
        metadata.args(["--filter-platform", target]);
    }
    render(
        target,
        &parse_tree(&text(&mut tree)?)?,
        &serde_json::from_str(&text(&mut metadata)?)?,
        &root.join("licences"),
    )
}

/// Lines look like `name v1.2.3 (proc-macro) (*)`; name and version identify the package.
fn parse_tree(tree: &str) -> Result<BTreeSet<(String, String)>> {
    let mut selected = BTreeSet::new();
    for line in tree.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.split_whitespace();
        let (Some(name), Some(version)) = (
            words.next(),
            words.next().and_then(|word| word.strip_prefix('v')),
        ) else {
            return Err(format!("Unexpected cargo tree line: {line}").into());
        };
        selected.insert((name.to_owned(), version.to_owned()));
    }
    if selected.is_empty() {
        return Err("The package has no dependencies to describe".into());
    }
    Ok(selected)
}

fn render(
    target: &str,
    selected: &BTreeSet<(String, String)>,
    metadata: &Value,
    reviewed: &Path,
) -> Result<String> {
    let mut known: BTreeMap<(String, String), &Value> = BTreeMap::new();
    for package in metadata["packages"]
        .as_array()
        .ok_or("Cargo metadata has no packages")?
    {
        let key = (
            string(package, "name")?.to_owned(),
            string(package, "version")?.to_owned(),
        );
        if selected.contains(&key) && known.insert(key.clone(), package).is_some() {
            return Err(format!("Two packages are named {} {}", key.0, key.1).into());
        }
    }
    let mut listed = String::new();
    let mut count = 0;
    let mut texts: Vec<String> = Vec::new();
    let mut problems = Vec::new();
    for key @ (name, version) in selected {
        let package = known
            .get(key)
            .ok_or_else(|| format!("Cargo metadata does not describe {name} {version}"))?;
        let licence = package["license"].as_str().unwrap_or("(not declared)");
        let Some(source) = package["source"].as_str() else {
            // A path dependency is a part of this repository.
            if licence != PROJECT_LICENCE {
                problems.push(format!("{name} {version}: local crate under {licence}"));
            }
            continue;
        };
        let directory = Path::new(string(package, "manifest_path")?)
            .parent()
            .ok_or("Crate manifest has no directory")?;
        let Some(files) = licence_files(directory, name, licence, reviewed)? else {
            problems.push(format!("{name} {version}: no licence text for {licence}"));
            continue;
        };
        count += 1;
        writeln!(listed, "{name} {version}")?;
        writeln!(listed, "  Licence: {licence}")?;
        if source == CRATES_IO {
            writeln!(
                listed,
                "  Source:  https://crates.io/crates/{name}/{version}"
            )?;
        } else {
            writeln!(listed, "  Source:  {source}")?;
        }
        for (file, body) in files {
            let number = match texts.iter().position(|known| *known == body) {
                Some(index) => index + 1,
                None => {
                    texts.push(body);
                    texts.len()
                }
            };
            writeln!(listed, "  Text {number}: {file}")?;
        }
        listed.push('\n');
    }
    if !problems.is_empty() {
        return Err(format!(
            "Third-party notices are incomplete; review these crates and studio/licences:\n  {}",
            problems.join("\n  ")
        )
        .into());
    }
    let rule = "=".repeat(80);
    let mut out = format!(
        "THIRD-PARTY NOTICES\n\n\
         Masscan Studio for {target}\n\n\
         The executables of this package use the {count} Rust crates listed below. Compile-time\n\
         macro crates are included. Each entry gives the licence declared by the crate and the\n\
         numbers of the licence and notice texts reproduced after the list. Where a crate offers\n\
         a choice of licences, listing the texts does not make that choice.\n\n\
         {}\n\n{rule}\n\n{listed}",
        sqlite(target)
    );
    for (index, body) in texts.iter().enumerate() {
        write!(out, "{rule}\nText {}\n{rule}\n\n{}\n\n", index + 1, body)?;
    }
    Ok(out)
}

fn sqlite(target: &str) -> &'static str {
    if target.contains("windows") {
        "The package also contains sqlite3.dll, the unmodified official SQLite library. SQLite is\n\
         in the public domain (https://sqlite.org/copyright.html)."
    } else if target.contains("apple") {
        "The executables also contain the SQLite library. SQLite is in the public domain\n\
         (https://sqlite.org/copyright.html)."
    } else {
        "SQLite and the other system libraries are not part of this package."
    }
}

/// Licence and notice texts of one crate, or None when a reviewed copy is needed but absent.
fn licence_files(
    directory: &Path,
    name: &str,
    licence: &str,
    reviewed: &Path,
) -> Result<Option<Vec<(String, String)>>> {
    let mut found = Vec::new();
    collect(directory, "", &mut found)?;
    found.sort();
    let mut files = Vec::new();
    let mut complete = false;
    for relative in found {
        let body = read_text(&directory.join(&relative))?;
        complete |= is_own_licence(&relative) && body.len() >= MIN_LICENCE_BYTES;
        files.push((relative, body));
    }
    if complete {
        return Ok(Some(files));
    }
    let Some(entry) = REVIEWED
        .iter()
        .find(|entry| entry.licence == licence && entry.crates.contains(&name))
    else {
        return Ok(None);
    };
    for file in entry.files {
        files.push((
            format!("{file} (from the crate's repository)"),
            read_text(&reviewed.join(file))?,
        ));
    }
    Ok(Some(files))
}

/// Relative `/` paths of licence and notice files. Fixtures of the crate's own tests,
/// examples and benchmarks are not compiled into the executables.
fn collect(directory: &Path, prefix: &str, found: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Crate file name is not UTF-8")?;
        let relative = format!("{prefix}{name}");
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if !matches!(name.as_str(), "tests" | "examples" | "benches" | ".git") {
                collect(&entry.path(), &format!("{relative}/"), found)?;
            }
        } else if kind.is_file() && (is_licence(&relative) || is_notice(&name)) {
            found.push(relative);
        }
    }
    Ok(())
}

fn is_licence(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    let (directory, name) = lower.rsplit_once('/').unwrap_or(("", &lower));
    if name.ends_with(".rs") {
        return false;
    }
    let directory = directory.rsplit('/').next().unwrap_or_default();
    matches!(directory, "licenses" | "licences")
        || ["license", "licence", "copying", "unlicense"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// A text for the whole crate. One beside vendored code covers only that code.
fn is_own_licence(relative: &str) -> bool {
    let directory = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
    is_licence(relative)
        && matches!(
            directory.to_ascii_lowercase().as_str(),
            "" | "licenses" | "licences"
        )
}

fn is_notice(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.ends_with(".rs")
        && ["notice", "copyright", "authors"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Text with LF line endings, so that every host writes the same bytes.
fn read_text(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    let body = String::from_utf8(bytes).map_err(|_| "Licence file is not UTF-8")?;
    Ok(body.replace("\r\n", "\n"))
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("Cargo metadata has no {key}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "studio-notices-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn write(&self, name: &str, body: &str) {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        fn package(&self, name: &str, licence: &str, source: Option<&str>) -> Value {
            self.write(&format!("{name}/Cargo.toml"), "");
            json!({
                "name": name, "version": "1.0.0", "license": licence, "source": source,
                "manifest_path": self.0.join(name).join("Cargo.toml"),
            })
        }
        fn render(&self, packages: Vec<Value>) -> Result<String> {
            let selected = packages
                .iter()
                .map(|p| (p["name"].as_str().unwrap().into(), "1.0.0".into()))
                .collect();
            render(
                "x86_64-unknown-linux-gnu",
                &selected,
                &json!({ "packages": packages }),
                &root().join("licences"),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_owned()
    }

    fn body(marker: &str) -> String {
        format!("{marker}\n{}\n", "terms ".repeat(MIN_LICENCE_BYTES / 6 + 1))
    }

    #[test]
    fn tree_lines_give_unique_packages_and_reject_other_output() {
        let tree = "a v1.2.3 (/src/a)\nb v0.1.0+x (proc-macro)\n\na v1.2.3 (*)\n";
        let expected = [("a", "1.2.3"), ("b", "0.1.0+x")]
            .map(|(name, version)| (name.to_owned(), version.to_owned()));
        assert_eq!(parse_tree(tree).unwrap(), BTreeSet::from(expected));
        assert!(parse_tree("warning: something").is_err());
        assert!(parse_tree("\n").is_err());
    }

    #[test]
    fn identical_texts_are_printed_once_with_lf_endings() {
        let f = Fixture::new();
        let shared = body("shared licence");
        f.write("a/LICENSE", &shared);
        f.write("b/LICENSES/MIT.txt", &shared.replace('\n', "\r\n"));
        f.write("b/src/vendored/COPYING", &body("vendored licence"));
        f.write("b/NOTICE", "short notice\n");
        f.write("b/tests/fonts/LICENSE", &body("fixture licence"));
        f.write("b/src/license.rs", "code");
        let packages = vec![
            f.package("a", "MIT", Some(CRATES_IO)),
            f.package("b", "MIT", Some("git+https://example.org/b#0")),
        ];
        let out = f.render(packages.clone()).unwrap();
        assert_eq!(out.matches("shared licence").count(), 1);
        assert_eq!(out.matches("vendored licence").count(), 1);
        assert_eq!(out.matches("short notice").count(), 1);
        assert!(!out.contains("fixture licence") && !out.contains("license.rs"));
        assert!(!out.contains('\r'));
        assert!(out.contains("https://crates.io/crates/a/1.0.0"));
        assert!(out.contains("git+https://example.org/b#0"));
        let reversed = packages.into_iter().rev().collect();
        assert_eq!(f.render(reversed).unwrap(), out);
    }

    #[test]
    fn crate_without_a_text_needs_a_reviewed_entry_for_the_same_licence() {
        let f = Fixture::new();
        f.write("unknown/LICENSE", "see ../LICENSE");
        let error = f
            .render(vec![
                f.package("unknown", "MIT", Some(CRATES_IO)),
                f.package("taffy", "GPL-3.0-only", Some(CRATES_IO)),
            ])
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown 1.0.0") && error.contains("taffy 1.0.0"));
        let out = f
            .render(vec![f.package("taffy", "MIT", Some(CRATES_IO))])
            .unwrap();
        assert!(out.contains("Taffy Authors"));
    }

    #[test]
    fn licence_of_vendored_code_does_not_cover_the_crate_itself() {
        let f = Fixture::new();
        f.write("outer/src/vendored/LICENSE", &body("vendored licence"));
        let package = f.package("outer", "MIT", Some(CRATES_IO));
        let error = f.render(vec![package.clone()]).unwrap_err().to_string();
        assert!(error.contains("outer 1.0.0"));
        f.write("outer/LICENSES/MIT.txt", &body("own licence"));
        let out = f.render(vec![package]).unwrap();
        assert!(out.contains("own licence") && out.contains("vendored licence"));
    }

    #[test]
    fn local_crates_are_not_third_party_but_must_keep_the_project_licence() {
        let f = Fixture::new();
        let out = f
            .render(vec![f.package("studio-x", PROJECT_LICENCE, None)])
            .unwrap();
        assert!(!out.contains("studio-x"));
        assert!(f.render(vec![f.package("studio-x", "MIT", None)]).is_err());
    }

    #[test]
    fn reviewed_copies_exist_and_the_two_project_licence_files_agree() {
        for entry in REVIEWED {
            for file in entry.files {
                assert!(
                    !read_text(&root().join("licences").join(file))
                        .unwrap()
                        .is_empty()
                );
            }
        }
        let repository = root().parent().unwrap().to_owned();
        assert_eq!(
            read_text(&repository.join("LICENSE")).unwrap(),
            read_text(&repository.join("rmasscan/LICENSE")).unwrap()
        );
    }

    #[test]
    fn installed_files_match_the_real_lockfile_and_verification_requires_each_one() {
        for macos in [false, true] {
            let f = Fixture::new();
            let dir = directory(&f.0, macos);
            install(&root(), &dir, packages(cfg!(windows)), "abc123", false).unwrap();
            let manifest = |commit: &str, dirty: bool| {
                let platform = if macos { "macos" } else { "linux" };
                f.write(
                    "manifest.json",
                    &json!({"platform": platform, "source_commit": commit, "dirty": dirty})
                        .to_string(),
                );
            };
            manifest("abc123", true);
            assert!(verify(&f.0).unwrap_err().to_string().contains(SOURCE));
            manifest("def456", false);
            assert!(verify(&f.0).is_err());
            manifest("abc123", false);
            verify(&f.0).unwrap();
            let notices = read_text(&dir.join(THIRD_PARTY)).unwrap();
            assert!(notices.contains("SixtyFPS") && !notices.contains("\nstudio-ui "));
            for name in [
                LICENSE,
                NOTICE,
                ENGINE_NOTICE,
                THIRD_PARTY,
                STANDARD_LIBRARY,
                SOURCE,
            ] {
                let saved = fs::read(dir.join(name)).unwrap();
                fs::write(dir.join(name), "").unwrap();
                assert!(verify(&f.0).unwrap_err().to_string().contains(name));
                fs::remove_file(dir.join(name)).unwrap();
                assert!(verify(&f.0).unwrap_err().to_string().contains(name));
                fs::write(dir.join(name), saved).unwrap();
            }
            verify(&f.0).unwrap();
        }
    }
}
