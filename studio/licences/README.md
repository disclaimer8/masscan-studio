# Licence texts missing from published crates

Some crates are published without the licence file that their repository holds.
`cargo xtask package` takes texts from the crate sources and falls back to these
copies only for the crates listed in `REVIEWED` in `xtask/src/notices.rs`. A crate
without a text and without an entry there stops the package build.

Every file is an unmodified copy from the revision below, except `dispatch/NOTE.txt`,
which was written here because that repository has no licence file. Crates of one
repository record different revisions in `.cargo_vcs_info.json`; the `accesskit` and
`lyon` texts are the same in all of them.

| Files | Repository and revision |
| --- | --- |
| `accesskit/` | `AccessKit/accesskit` at `6d0a5fef47a2b4a4395b8689eb6db9d35874f7f8` |
| `clipboard-win/` | `DoumanAsh/clipboard-win` at `ed27008ae5d1f10cfbb266de039f0fb35fd05a56` |
| `lyon/` | `nical/lyon` at `db98d26a1a90076a7a894262dcb51117eef643c8` |
| `objc2/LICENSE.md` | `madsmtm/objc2` at `7b1abfd750a2cacaea71d6a56ecfb83cb7de560b` |
| `objc2/LICENSE-MIT.txt` | `madsmtm/objc2` at `4fc083f1c6d6784577e38b0ee8dbd344481e2fd2` (`LICENSE.txt`; later revisions replaced it with `LICENSE.md`, which only links to the MIT text) |
| `rspolib/` | `mondeja/rspolib` at `8170d99ebad29d894712ccb3dc6d0be2198d3055` |
| `taffy/` | `DioxusLabs/taffy` at `0064bd54cbe38bf1d8bcd6ec6ab0704d45fb048a` |

An entry matches a crate by name and declared licence. When a dependency update
changes the declared licence, review the new terms and update both places.
