//! Файл возобновления `paused.conf` (AGPL-3.0). Скан обычно идёт от root, а рабочий каталог бывает общим (`/tmp`),
//! поэтому C-поведение (`fopen("paused.conf", "wt")`, `main-conf.c:395-416`) здесь не повторяется: оно пишет сквозь
//! чужую ссылку и в чужой файл, а `--resume` потом верит его содержимому.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// Пишет `content` в новый файл рядом с `path` (`create_new`, на Unix режим 0600: внутри бывают cookie и заголовки
/// HTTP) и переименовывает его поверх `path`. Прежний файл или ссылка заменяется, а не открывается. `nonce` делает
/// имя временного файла непредсказуемым.
pub fn write(path: &Path, content: &str, nonce: u64) -> Result<(), String> {
    let mut name = path.file_name().ok_or("no file name")?.to_os_string();
    name.push(format!(".{nonce:016x}.tmp"));
    let tmp = path.with_file_name(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    // Проверка до записи: наследованный ACL позволил бы другому пользователю уже держать файл открытым.
    let written = refuse_acl(&file)
        .and_then(|()| file.write_all(content.as_bytes()))
        .and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
}

/// Читает файл `--resume`. На Unix отказывает, если его мог подготовить другой пользователь: владелец не `euid` и не
/// root, либо писать могут группа или остальные, либо (macOS) у файла есть ACL. Проверяется уже открытый файл, поэтому подмена имени не помогает.
pub fn read(path: &Path, euid: u32) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    check_trusted(&file, euid)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok(text)
}

fn refuse_acl(file: &File) -> std::io::Result<()> {
    if rmasscan_net::file_acl::has_acl(file)? {
        return Err(std::io::Error::other(
            "refusing a resume file with an access control list; it can let other users write \
             (check the file and its directory with ls -le)",
        ));
    }
    Ok(())
}

/// FAT и часть подключённых дисков владельца и режим не хранят: chown и chmod там не помогут.
#[cfg(unix)]
const NO_OWNERS: &str =
    " (on a filesystem without owners and modes, such as FAT, copy it to one that has them)";

#[cfg(unix)]
fn check_trusted(file: &File, euid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if m.uid() != euid && m.uid() != 0 {
        return Err(format!(
            "refusing a resume file owned by uid {}; check it, then chown it to the user that runs the scan{NO_OWNERS}",
            m.uid()
        ));
    }
    if m.mode() & 0o022 != 0 {
        return Err(format!(
            "refusing a resume file that other users can write (mode {:04o}); check it, then chmod 600{NO_OWNERS}",
            m.mode() & 0o7777
        ));
    }
    refuse_acl(file).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn check_trusted(_file: &File, _euid: u32) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::scratch::Scratch;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn uid_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().uid()
    }

    #[test]
    fn write_replaces_a_planted_link_and_leaves_its_target_alone() {
        let dir = Scratch::new();
        let victim = dir.write("victim", b"keep me");
        let conf = victim.with_file_name("paused.conf");
        symlink(&victim, &conf).unwrap();
        write(&conf, "seed = 1\n", 7).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert!(std::fs::symlink_metadata(&conf).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), "seed = 1\n");
    }

    #[test]
    fn write_does_not_reuse_an_existing_file_and_is_private() {
        let dir = Scratch::new();
        let conf = dir.write("paused.conf", b"planted, and longer than the new text");
        std::fs::set_permissions(&conf, PermissionsExt::from_mode(0o666)).unwrap();
        // Дескриптор, открытый до записи, остаётся у старого файла.
        let planted = File::open(&conf).unwrap().metadata().unwrap().ino();
        let _held = File::open(&conf).unwrap();
        write(&conf, "seed = 1\n", 7).unwrap();
        let m = std::fs::metadata(&conf).unwrap();
        assert_ne!(m.ino(), planted);
        assert_eq!(m.mode() & 0o777, 0o600);
        assert_eq!(read(&conf, m.uid()).unwrap(), "seed = 1\n");
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file() {
        let dir = Scratch::new();
        let conf = dir.write("x", b"").with_file_name("paused.conf");
        std::fs::create_dir(&conf).unwrap();
        assert!(write(&conf, "seed = 1\n", 7).is_err());
        let left: Vec<_> = std::fs::read_dir(conf.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Каталог может передать новому файлу ACL, которого не видно в битах режима.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_macos_acl_is_refused_on_write_and_on_read() {
        let chmod = |acl: &str, p: &Path| {
            let s = std::process::Command::new("/bin/chmod")
                .args(["+a", acl])
                .arg(p)
                .status();
            assert!(s.unwrap().success());
        };
        let dir = Scratch::new();
        let conf = dir.write("paused.conf", b"seed = 1\n");
        let me = uid_of(&conf);
        assert!(read(&conf, me).is_ok());
        chmod("everyone allow write", &conf);
        assert!(read(&conf, me).unwrap_err().contains("access control list"));

        chmod("everyone allow write,file_inherit", dir.dir());
        let fresh = dir.path("fresh.conf");
        let e = write(&fresh, "seed = 1\n", 7).unwrap_err();
        assert!(e.contains("access control list"), "{e}");
        assert!(!fresh.exists());
        assert!(!dir.path("fresh.conf.0000000000000007.tmp").exists());
    }

    #[test]
    fn read_refuses_a_file_another_user_could_have_prepared() {
        let dir = Scratch::new();
        let conf = dir.write("paused.conf", b"seed = 1\n");
        let me = uid_of(&conf);
        for (mode, ok) in [(0o600, true), (0o644, true), (0o664, false), (0o646, false)] {
            std::fs::set_permissions(&conf, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(read(&conf, me).is_ok(), ok, "{mode:o}");
        }
        std::fs::set_permissions(&conf, PermissionsExt::from_mode(0o600)).unwrap();
        if me != 0 {
            let e = read(&conf, me + 1).unwrap_err();
            assert!(e.contains(&format!("owned by uid {me}")), "{e}");
            assert!(e.contains("copy it to one that has them"), "{e}");
        }
    }
}
