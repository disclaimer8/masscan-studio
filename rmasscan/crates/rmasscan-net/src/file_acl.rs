//! Есть ли у открытого файла расширенный список доступа macOS (AGPL-3.0). Он даёт права помимо битов режима и
//! наследуется от каталога. На Linux такой вызов не нужен: маска POSIX ACL видна в битах группы.

/// `Ok(true)`, если у файла есть хотя бы одна запись ACL. Вне macOS всегда `Ok(false)`.
#[cfg(target_os = "macos")]
pub fn has_acl(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;

    // `<sys/acl.h>`: `acl_type_t ACL_TYPE_EXTENDED = 0x00000100`. В крейте libc этих объявлений нет.
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_free(obj: *mut libc::c_void) -> libc::c_int;
    }

    // SAFETY: fd открыт, пока заимствован `file`; функция возвращает NULL или свой объект.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let e = std::io::Error::last_os_error();
        return match e.raw_os_error() {
            // ENOENT: списка нет; ENOTSUP: файловая система списков не знает.
            Some(libc::ENOENT | libc::ENOTSUP) => Ok(false),
            _ => Err(e),
        };
    }
    // SAFETY: `acl` только что вернула acl_get_fd_np, освобождается один раз и дальше не используется.
    unsafe { acl_free(acl) };
    Ok(true)
}

#[cfg(not(target_os = "macos"))]
pub fn has_acl(_file: &std::fs::File) -> std::io::Result<bool> {
    Ok(false)
}
