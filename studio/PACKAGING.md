# Studio packages

Run these commands from `studio/`:

```sh
cargo xtask package --release
cargo xtask verify-package dist/build-<timestamp>
```

`build` and `package` remain aliases. Omitting `--release` produces a debug
package. Every build gets a fresh `dist/build-<timestamp>` directory. The release
profile optimizes the binaries; it does not enable publisher signing or submit
anything to an external service.

On macOS, install Homebrew SQLite and supply its static library directory:

```sh
SQLITE3_LIB_DIR="$(brew --prefix sqlite)/lib" cargo xtask package --release
```

The package build forces `SQLITE3_STATIC=1` for its child Cargo invocation.
Both the GUI and runner must pass the existing working-session library policy:
only system dynamic dependencies are allowed. A bundled SQLite dylib can let
the GUI launch but cannot accompany the executable into the protected helper
directory. Static SQLite keeps the selected SQLite implementation inside the
signed executable. Packaging and `verify-package` now check this admission
policy as well as signatures. Building a separate xtask for `work-session
start` likewise requires `SQLITE3_STATIC=1` when using Homebrew SQLite.

The manifest records the commit, dirty-worktree flag, Cargo.lock hash, platform,
architecture, application/IPC versions, enabled raw profiles, build profile,
signing status and SHA-256 for every regular file
in the finished package. On macOS this includes `Info.plist`, bundled SQLite when
needed, and `_CodeSignature/CodeResources`. The manifest excludes itself. Schema
version 2 uses sorted paths with `/` separators on every platform.

`verify-package` rejects changed, missing, extra or symlinked files and malformed
inventories. It enumerates files below the package directory; it never opens a
path supplied by the manifest. On macOS it also runs
`codesign --verify --deep --strict` for the application and returns failure if
that check fails. Older manifests with only selected binaries cannot establish
complete package coverage; rebuild those packages to use this command. A hash
manifest establishes consistency with the accompanying manifest, not publisher
authenticity or native scan acceptance. `verify-package` also requires the
licence files below, so it rejects packages built before they were added.

## Platform contents produced by the package command

| Platform | Contents | Distribution status |
| --- | --- | --- |
| macOS | `Masscan Studio.app` with launcher, UI, runner and inspector; SQLite linked statically | Ad-hoc signed for local acceptance; not notarized |
| Windows | UI, runner, inspector, external `sqlite3.dll`, standalone `studio-tools.exe` | Unsigned directory bundle; release builds compile the tools with the release profile |
| Linux | UI, runner and inspector | Unsigned directory bundle; runtime system libraries remain prerequisites. The release script also makes a `.deb` |

The Windows build requires `SQLITE3_LIB_DIR` pointing to the verified external
SQLite DLL/import library. See `scripts/windows-sqlite.ps1`. Building on one host
does not validate native installation, authorization or packet delivery on the
other platforms.

## Licence files

Every package contains these files, in the package root on Windows and Linux and
in `Contents/Resources` on macOS, where they are written before code signing:

| File | Content |
| --- | --- |
| `LICENSE` | AGPL-3.0, the licence of Studio and the engine |
| `NOTICE` | Studio notice: masscan attribution and Slint |
| `NOTICE-rmasscan` | Copy of `rmasscan/NOTICE` |
| `THIRD-PARTY-NOTICES.txt` | Crates of the shipped executables with their licence texts |
| `RUST-STANDARD-LIBRARY-NOTICES.html` | Notices of the standard library, copied from the pinned toolchain |
| `SOURCE.txt` | Repository and exact commit; warns when the worktree was dirty |

The third-party list follows the normal dependencies that `cargo tree` resolves
for the package target. The same lockfile, toolchain and target give the same bytes.
A crate without a licence text stops the build until its text is reviewed and added
to [licences](licences/README.md). To review a target without packaging it:

```sh
cargo xtask third-party-notices /tmp/notices.txt x86_64-pc-windows-msvc
```

Slint is offered under GPL-3.0-only, the Slint Royalty-free License 2.0 or the Slint
Software License 3.0. The project owner chose GPL-3.0-only on 2026-12-24, and `NOTICE`
records it. Section 13 of the GPL-3.0 and of the AGPL-3.0 permits the combination with
this project. A published package must come with access to its complete corresponding
source: publish the revision named in `SOURCE.txt` next to it.

## Linux baseline release

For the extracted x86-64 archive on an Ubuntu 24.04 X11 desktop, install the
[runtime packages](scripts/ubuntu-24.04-x11-packages.txt). Save the linked text file,
then run these commands from its directory.

```sh
sudo apt-get update
xargs -a ubuntu-24.04-x11-packages.txt sudo apt-get install -y --no-install-recommends
```

The X11 keyboard backend loads `libxkbcommon-x11-0` at startup. A missing copy
can cause an immediate exit even when `ldd studio-ui` resolves every library.
Release CI extracts the archive in a fresh Ubuntu container, installs the same
list plus Xvfb and xauth, and runs all three Simulation checks as an ordinary user.
For native helper requirements see [Scanner setup](README.md#scanner-setup).

From a clean repository root, with Docker available:

```sh
bash studio/scripts/package-linux-baseline.sh /tmp/studio-linux-release
```

The output directory must be new. The script clones the exact source commit and
builds with pinned Rust 1.100.1 and Ubuntu 24.04 images in neutral directories.
Compilation and simulation acceptance run as an ordinary container user. The
default limits are four CPUs, four Cargo jobs and 6 GiB of memory; the
`STUDIO_BUILD_CPUS`, `STUDIO_BUILD_JOBS` and `STUDIO_BUILD_MEMORY` environment
variables can override these limits.

The release gate verifies the complete package inventory, clean source
provenance, direct ELF GLIBC requirements at or below 2.39, runtime library
resolution, and the packaged UI's pause/resume and stop-race simulation smokes
under Xvfb/X11 with the software renderer. Accelerated rendering and Wayland
are not exercised by this gate.
It scans uncompressed package contents with the inventory-backed home-path
checker and `rmasscan-lab privacy-scan`, checks evidence logs for home-path
prefixes, creates an archive with numeric neutral ownership, then extracts
and verifies that archive again. Artifacts are exported only after every gate
passes. The `Studio Linux release` workflow runs this same command.

The same run wraps the verified files in `masscan-studio_<version>_amd64.deb`
(`scripts/package-deb.sh`). It installs to `/usr/lib/masscan-studio` with the files
unchanged, and adds the `masscan-studio` command, a menu entry and an icon. CI
installs, launches and removes it on clean Ubuntu 24.04 and 26.04 containers with
`scripts/verify-deb.sh`. The package is unsigned and has no apt repository, so it does
not update itself. Removing it keeps the scan history and any scanner helper copies in
`/usr/local/libexec/masscan-studio`.

To inspect an existing Linux package using GNU binutils:

```sh
cd studio
cargo xtask verify-linux-abi dist/build-<timestamp> --max-glibc 2.39
```

The JSON report covers direct executable GLIBC requirements. It does not
establish compatibility with every distribution or cover all transitive system
libraries. Ubuntu 24.04 simulation acceptance does not establish desktop polkit
interaction or native packet delivery.

## Source and privacy provenance

Release builds must use neutral physical paths for the checkout, Cargo cache,
Rust toolchain and build output. Rust debug and panic data, build scripts and
embedded environment strings can preserve source paths inside binaries.
Manifest verification alone does not detect these leaks. Scan the actual
uncompressed deliverable and publishable logs before archiving; inspect archive
metadata separately. `privacy-scan` does not decompress archives or decode
UTF-16 strings. Run the additional package check on every platform:

```sh
cargo xtask verify-package-privacy dist/build-<timestamp>
```

This checks complete home paths in UTF-8 and UTF-16LE/BE, while allowing bare
prefix constants used by the application's redaction code. It does not detect
every kind of private data; supply known private account/host tokens directly
to `rmasscan-lab privacy-scan` for a separate check before publishing evidence.
Do not put those token values in recorded command lines or tracked scripts.

A vendor binary can contain its publisher's build path. Pass a reviewed one as
`--reviewed-file PATH=SHA256=COUNT`: the exact package path, file hash and number of
matches. The report still lists it, marked `reviewed`, and `free_of_home_paths`
stays `false`; any other finding fails the command. Keep the strict finding
visible, verify the binary against the pinned upstream artifact, and record any
reviewed exception by exact file hash. Do not edit a vendor DLL to remove a debug
path or describe a package with an exception as having zero home-path matches.

After a source-history rewrite, rebuild from the new commit. Historical
packages retain their original provenance; editing their manifest or renaming
them cannot establish that they were built from the rewritten commit.

## Windows release package

The `Studio Windows release` workflow builds the unsigned x64 package with the
release profile in neutral directories, checks its inventory, licence files,
provenance and home paths, and repeats the inventory and home-path checks on the
extracted ZIP. The only exception is the DLL extracted in the same run from the
reviewed SQLite archive. The ZIP, its checksum and the source commit are a CI
artifact, not a published release.

The workflow also runs the three Simulation smokes with the software renderer from a
restricted token. They must pass; their output is kept in `evidence/smoke.txt`. UAC,
packet delivery and publisher signing are outside this workflow.

## Public macOS distribution

Apple requires Developer ID signing, hardened runtime and secure timestamps for
notarization. The current package command deliberately records `signing: ad-hoc`
and `notarized: false`. Switching to an optimized profile does not satisfy these
requirements. See [Apple's notarization documentation](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).

The arm64 candidate archive for `6d64cabc` was subsequently signed with
Developer ID, notarized by Apple and stapled. The final archive passed inventory,
strict signature and Gatekeeper checks after extraction. For future candidates,
repeat those steps on the new package and regenerate the manifest after stapling.
