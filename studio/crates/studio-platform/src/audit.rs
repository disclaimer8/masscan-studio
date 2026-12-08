//! macOS socket peer identity without privileged PROC_PIDTBSDINFO access.
//! LOCAL_PEERTOKEN is kernel-supplied; proc_pidpath_audittoken compares PID
//! incarnation in the kernel (PIF_COMPARE_IDVERSION), not merely a numeric PID.
use std::{
    io,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, net::UnixStream},
    },
    path::PathBuf,
};
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuditToken {
    val: [u32; 8],
}
#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidpath_audittoken(
        token: *mut AuditToken,
        buffer: *mut libc::c_void,
        size: u32,
    ) -> libc::c_int;
}
unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        operation: libc::c_uint,
        output: *mut libc::c_void,
        size: libc::size_t,
    ) -> libc::c_int;
    fn csops_audittoken(
        pid: libc::pid_t,
        operation: libc::c_uint,
        output: *mut libc::c_void,
        size: libc::size_t,
        token: *mut AuditToken,
    ) -> libc::c_int;
}

/// Kernel identity of the loaded Mach-O slice, not a hash of its current path.
/// Only compare to a known process whose installed bytes were already verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIdentity([u8; 20]);
impl CodeIdentity {
    pub fn current() -> Result<Self, String> {
        code_identity(0, None)
    }
}

fn code_query(
    pid: libc::pid_t,
    operation: u32,
    output: &mut [u8],
    token: Option<AuditToken>,
) -> Result<(), String> {
    // SAFETY: these read-only operations receive exact-sized initialized output
    // buffers. The optional audit token has the SDK C layout and remains alive
    // for the syscall; XNU checks both PID and idversion before accessing code.
    let rc = unsafe {
        if let Some(mut token) = token {
            csops_audittoken(
                pid,
                operation,
                output.as_mut_ptr().cast(),
                output.len(),
                &mut token,
            )
        } else {
            csops(pid, operation, output.as_mut_ptr().cast(), output.len())
        }
    };
    if rc != 0 {
        return Err(format!(
            "Cannot inspect loaded peer code: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn code_identity(pid: libc::pid_t, token: Option<AuditToken>) -> Result<CodeIdentity, String> {
    // XNU bsd/sys/codesign.h: CS_OPS_STATUS=0, CS_OPS_CDHASH=5.
    // The CDHash comes from the process's retained executable vnode/slice;
    // renaming its pathname to a FIFO or another executable cannot redirect it.
    // https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c
    let valid = || -> Result<(), String> {
        let mut status = [0; 4];
        code_query(pid, 0, &mut status, token)?;
        if u32::from_ne_bytes(status) & 1 == 0 {
            // CS_VALID
            return Err("Loaded peer code signature is not valid".into());
        }
        Ok(())
    };
    valid()?;
    let mut hash = [0; 20]; // CS_CDHASH_LEN
    code_query(pid, 5, &mut hash, token)?;
    valid()?;
    if hash == [0; 20] {
        return Err("Loaded peer code identity is missing".into());
    }
    Ok(CodeIdentity(hash))
}
#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_pid(token: AuditToken) -> libc::pid_t;
    fn audit_token_to_euid(token: AuditToken) -> libc::uid_t;
}
fn socket_token(stream: &UnixStream) -> io::Result<AuditToken> {
    let mut token = AuditToken { val: [0; 8] };
    let mut size = std::mem::size_of::<AuditToken>() as libc::socklen_t;
    // SAFETY: socket remains borrowed/alive; token and size are correctly sized
    // writable C-layout outputs. Reject a short/failed write before use.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            0,
            libc::LOCAL_PEERTOKEN,
            (&mut token as *mut AuditToken).cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of::<AuditToken>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incomplete peer audit token",
        ));
    }
    Ok(token)
}
fn path(mut token: AuditToken) -> io::Result<PathBuf> {
    let mut bytes = [0u8; 4096];
    // SAFETY: token matches SDK audit_token_t layout; path buffer is writable
    // for declared size. API available since macOS 11, below our macOS 14 floor.
    let n = unsafe {
        proc_pidpath_audittoken(&mut token, bytes.as_mut_ptr().cast(), bytes.len() as u32)
    };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n >= bytes.len() || bytes[n] != 0 || bytes[..n].contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid audited process path",
        ));
    }
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..n])))
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub pid: u32,
    pub uid: u32,
    pub executable: PathBuf,
    token: AuditToken,
}
impl Peer {
    /// Read the kernel's code identity using this socket's process incarnation.
    /// No file in the caller's writable namespace is opened or hashed.
    pub fn code_identity(&self) -> Result<CodeIdentity, String> {
        code_identity(self.pid as libc::pid_t, Some(self.token))
    }
    pub fn from_stream(stream: &UnixStream) -> Result<Self, String> {
        let token = socket_token(stream).map_err(|e| e.to_string())?;
        // SAFETY: by-value SDK-compatible initialized audit token. Accessors
        // avoid depending on the private field meanings for UID/PID extraction.
        let (pid, uid) = unsafe { (audit_token_to_pid(token), audit_token_to_euid(token)) };
        if pid <= 0 {
            return Err("Invalid audited peer PID".into());
        }
        let executable = path(token).map_err(|e| format!("Cannot resolve audited peer: {e}"))?;
        if token != socket_token(stream).map_err(|e| e.to_string())? {
            return Err("Socket peer changed during inspection".into());
        }
        Ok(Self {
            pid: pid as u32,
            uid,
            executable,
            token,
        })
    }
    pub fn verify(&self, stream: &UnixStream) -> Result<(), String> {
        if Self::from_stream(stream)? != *self {
            return Err("Audited peer changed".into());
        }
        Ok(())
    }
    pub fn is_alive(&self) -> Result<bool, String> {
        match path(self.token) {
            Ok(p) => Ok(p == self.executable),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(false),
            Err(e) => Err(format!("Cannot establish audited process exit: {e}")),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_pid_incarnation_is_rejected_by_kernel() {
        let endpoint = crate::unix::Endpoint::create().unwrap();
        let stream = UnixStream::connect(endpoint.path()).unwrap();
        let token = socket_token(&stream).unwrap();
        assert!(path(token).is_ok());
        let mut stale = token;
        // XNU's proc_pidpath_audittoken implementation identifies val[7] as
        // idversion; perturb only that value to keep a real, live numeric PID.
        stale.val[7] ^= 1;
        assert!(
            path(stale).is_err(),
            "reused numeric PID must not authenticate"
        );
        let peer = Peer::from_stream(&stream).unwrap();
        assert_eq!(
            peer.code_identity().unwrap(),
            CodeIdentity::current().unwrap()
        );
        assert!(code_identity(peer.pid as libc::pid_t, Some(stale)).is_err());
    }
}
