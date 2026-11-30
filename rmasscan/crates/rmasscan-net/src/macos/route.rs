//! Darwin read-only routing observations. PF_ROUTE handles are nonblocking;
//! one absolute <=1s deadline covers writes, readiness, EINTR and foreign replies.
use super::ifinfo;
use crate::adapter_common::errno_msg;
use crate::network_plan::{InterfaceObservation, check_observation};
use crate::route_parse::{
    LO0, RtReply, lookup_from_rt, lookup6_from_rt, merge_defaults_rt, merge_defaults6_rt,
    parse_rt_reply, rt_get_request, rt_get_request6,
};
use crate::unix_sys::{last_errno, poll_one, socket};
use crate::{
    NetError,
    discover::{Iface, Interfaces, Route, RouteTable, RouteV6},
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
const BUF_LEN: usize = 4096;
/// `NET_RT_DUMP2` (`sys/socket.h` Darwin): дамп таблицы маршрутов, включая scoped-маршруты (`RTF_IFSCOPE`).
const NET_RT_DUMP2: libc::c_int = 7;
static SEQ: AtomicI32 = AtomicI32::new(1);
fn sys(op: &str, e: i32) -> NetError {
    NetError::System(errno_msg(op, e))
}
/// Сокет `PF_ROUTE` с фильтром семейства `family` (`AF_INET` или `AF_INET6`).
/// Без `SOCK_CLOEXEC`: `FD_CLOEXEC` не ставится, а `O_NONBLOCK` ставит `fcntl` после открытия.
fn route_socket(family: libc::c_int) -> Result<OwnedFd, NetError> {
    let fd =
        socket(libc::PF_ROUTE, libc::SOCK_RAW, family).map_err(|e| sys("socket(PF_ROUTE)", e))?;
    // SAFETY: valid owned descriptor; F_GETFL has no pointer argument.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(sys("fcntl(F_GETFL)", last_errno()));
    }
    // SAFETY: valid owned descriptor; setting O_NONBLOCK preserves its other flags.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(sys("fcntl(O_NONBLOCK)", last_errno()));
    }
    Ok(fd)
}
fn ready(fd: &OwnedFd, event: libc::c_short, wait: Duration) -> Result<bool, NetError> {
    // Floor to milliseconds; a sub-ms residual becomes a nonblocking poll.
    let millis = libc::c_int::try_from(wait.as_millis().min(50)).unwrap_or(libc::c_int::MAX);
    let (n, revents) = match poll_one(fd.as_fd(), event, millis) {
        Ok(r) => r,
        Err(libc::EINTR) => return Ok(false),
        Err(e) => return Err(sys("poll(PF_ROUTE)", e)),
    };
    if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(NetError::System("route socket readiness error".into()));
    }
    Ok(n > 0 && revents & event != 0)
}
fn retry_until<T>(
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
    now: impl Fn() -> Instant,
    mut step: impl FnMut(Duration) -> Result<Option<T>, NetError>,
) -> Result<T, NetError> {
    let check = || {
        if cancelled() {
            return Err(NetError::System("network observation cancelled".into()));
        }
        let n = now();
        if n >= deadline {
            return Err(NetError::System(
                "route observation deadline expired".into(),
            ));
        }
        Ok(n)
    };
    loop {
        let n = check()?;
        let result = step((deadline - n).min(Duration::from_millis(50)))?;
        check()?;
        if let Some(value) = result {
            return Ok(value);
        }
    }
}
fn rt_get(
    dst: Ipv4Addr,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<RtReply>, NetError> {
    exchange(
        libc::AF_INET,
        |seq, pid| rt_get_request(seq, pid, dst),
        deadline,
        cancelled,
    )
}
/// `RTM_GET` для IPv6 `dst` (`sockaddr_in6`); `None`, если маршрута нет. Тот же предел 1 с, что у IPv4.
fn rt_get6(dst: Ipv6Addr) -> Result<Option<RtReply>, NetError> {
    exchange(
        libc::AF_INET6,
        |seq, pid| rt_get_request6(seq, pid, dst),
        Instant::now() + Duration::from_secs(1),
        &|| false,
    )
}
/// Запрос `request(seq, pid)` в новый `PF_ROUTE`-сокет семейства `family` и ответ с этими `seq`/`pid`.
fn exchange(
    family: libc::c_int,
    request: impl FnOnce(i32, i32) -> Vec<u8>,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<RtReply>, NetError> {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(1));
    check_observation(deadline, cancelled)?;
    let fd = route_socket(family)?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id().cast_signed();
    let req = request(seq, pid);
    let sent = retry_until(deadline, cancelled, Instant::now, |wait| {
        if !ready(&fd, libc::POLLOUT, wait)? {
            return Ok(None);
        }
        check_observation(deadline, cancelled)?;
        // SAFETY: request pointer and length refer to one live slice, fd is owned/nonblocking.
        let n = unsafe { libc::write(fd.as_raw_fd(), req.as_ptr().cast(), req.len()) };
        match usize::try_from(n) {
            Ok(n) if n == req.len() => Ok(Some(true)),
            Ok(_) => Err(NetError::System("route socket short write".into())),
            Err(_) => match last_errno() {
                libc::EINTR | libc::EAGAIN => Ok(None),
                libc::ESRCH | libc::ENETUNREACH => Ok(Some(false)),
                e => Err(sys("write(RTM_GET)", e)),
            },
        }
    })?;
    if !sent {
        return Ok(None);
    }
    let mut buf = [0u8; BUF_LEN];
    retry_until(deadline, cancelled, Instant::now, |wait| {
        if !ready(&fd, libc::POLLIN, wait)? {
            return Ok(None);
        }
        check_observation(deadline, cancelled)?;
        // SAFETY: writable live buffer, capacity matches length, fd is owned/nonblocking.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let n = match usize::try_from(n) {
            Ok(0) => return Err(NetError::System("route socket closed".into())),
            Ok(n) => n,
            Err(_) => {
                return match last_errno() {
                    libc::EINTR | libc::EAGAIN => Ok(None),
                    e => Err(sys("read(PF_ROUTE)", e)),
                };
            }
        };
        parse_rt_reply(&buf[..n], seq, pid)
            .map_err(|e| NetError::System(format!("route socket: {e}")))
    })
    .map(Some)
}
/// Дамп таблицы маршрутов семейства `family` через `sysctl([CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP2, 0])`:
/// без привилегий, возвращает в том числе привязанные к интерфейсу маршруты (`RTF_IFSCOPE`, например `default` на
/// `en0` при активном VPN на `utun`). При росте таблицы между двумя вызовами повторяет до 4 раз.
fn sysctl_rt_dump2(family: libc::c_int) -> Result<Vec<u8>, NetError> {
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, family, NET_RT_DUMP2, 0];
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: `mib` — живой массив из 6 `c_int`; `oldp == NULL` запрашивает требуемый размер в `len`.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                std::ptr::null_mut(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc < 0 {
            return Err(sys("sysctl(NET_RT_DUMP2 size)", last_errno()));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut actual = len.saturating_add(len / 4).saturating_add(256);
        let mut buf = vec![0u8; actual];
        // SAFETY: `mib` живой (6 элементов); `buf` имеет длину `actual`, ядро пишет не более `actual` байт и
        // обновляет `actual` фактической длиной.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut actual,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual);
            return Ok(buf);
        }
        let e = last_errno();
        if e != libc::ENOMEM {
            return Err(sys("sysctl(NET_RT_DUMP2)", e));
        }
    }
    Err(sys("sysctl(NET_RT_DUMP2)", libc::ENOMEM))
}

fn iface_names() -> BTreeMap<u32, String> {
    ifinfo::iface_list()
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.index, i.name))
        .collect()
}

pub(crate) struct OsRoutes;
impl RouteTable for OsRoutes {
    fn lookup(&self, dst: Ipv4Addr) -> Result<Option<Route>, NetError> {
        self.lookup_until(dst, Instant::now() + Duration::from_secs(1), &|| false)
    }
    fn lookup_until(
        &self,
        dst: Ipv4Addr,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Route>, NetError> {
        let ifaces = ifinfo::observe(deadline, cancelled)?
            .into_iter()
            .map(|observation| observation.iface)
            .collect::<Vec<_>>();
        let reply = rt_get(dst, deadline, cancelled)?;
        check_observation(deadline, cancelled)?;
        Ok(lookup_from_rt(reply.as_ref(), dst, &ifaces))
    }
    fn default_routes(&self) -> Result<Vec<Route>, NetError> {
        let primary = rt_get(
            Ipv4Addr::UNSPECIFIED,
            Instant::now() + Duration::from_secs(1),
            &|| false,
        )?;
        let dump = sysctl_rt_dump2(libc::AF_INET)?;
        let names = iface_names();
        merge_defaults_rt(primary.as_ref(), &dump, |idx| {
            names
                .get(&idx)
                .cloned()
                .unwrap_or_else(|| format!("ifindex {idx}"))
        })
        .map_err(|e| NetError::System(format!("route dump: {e}")))
    }

    /// `RTM_GET` к IPv6 `dst` (шлюз link-local без KAME-зоны); адрес любого интерфейса это адрес хоста через `lo0`.
    fn lookup_v6(&self, dst: Ipv6Addr) -> Result<Option<RouteV6>, NetError> {
        let reply = rt_get6(dst)?;
        let own = ifinfo::all_ipv6_addrs().map_err(|e| sys("getifaddrs", e))?;
        let lo0 = OsIfaces
            .list()?
            .iter()
            .find(|i| i.name == LO0)
            .map_or(0, |i| i.index);
        Ok(lookup6_from_rt(reply.as_ref(), dst, &own, lo0))
    }

    /// Маршруты IPv6 по умолчанию: основной (`RTM_GET ::`) плюс дополнительные (включая `RTF_IFSCOPE`) из `NET_RT_DUMP2`.
    fn default_routes_v6(&self) -> Result<Vec<RouteV6>, NetError> {
        let primary = rt_get6(Ipv6Addr::UNSPECIFIED)?;
        let dump = sysctl_rt_dump2(libc::AF_INET6)?;
        let names = iface_names();
        merge_defaults6_rt(primary.as_ref(), &dump, |idx| {
            names
                .get(&idx)
                .cloned()
                .unwrap_or_else(|| format!("ifindex {idx}"))
        })
        .map_err(|e| NetError::System(format!("route dump: {e}")))
    }
}
pub(crate) struct OsIfaces;
impl Interfaces for OsIfaces {
    fn list(&self) -> Result<Vec<Iface>, NetError> {
        ifinfo::iface_list().map_err(|e| sys("getifaddrs", e))
    }
    fn observe(
        &self,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<InterfaceObservation>, NetError> {
        ifinfo::observe(deadline, cancelled)
    }

    fn ipv6_addrs(&self, iface: &Iface) -> Result<Vec<Ipv6Addr>, NetError> {
        ifinfo::ipv6_addrs(&iface.name).map_err(|e| sys("getifaddrs", e))
    }
}
#[cfg(test)]
mod bounded_tests {
    use super::*;
    use std::{
        cell::Cell,
        time::{Duration, Instant},
    };
    #[test]
    fn route_socket_keeps_its_flags() {
        use std::os::fd::AsFd;
        let fd = route_socket(libc::AF_INET).unwrap();
        let (status, cloexec) = crate::unix_fd_tests::fd_flags(fd.as_fd());
        assert_ne!(status & libc::O_NONBLOCK, 0, "route_socket sets O_NONBLOCK");
        assert!(!cloexec, "route_socket does not set FD_CLOEXEC");
    }
    #[test]
    fn network_plan_foreign_replies_and_eintr_keep_original_deadline() {
        let start = Instant::now();
        let time = Cell::new(start);
        let calls = Cell::new(0);
        let r = retry_until::<()>(
            start + Duration::from_secs(1),
            &|| false,
            || time.get(),
            |slice| {
                assert!(slice <= Duration::from_millis(50));
                calls.set(calls.get() + 1);
                time.set(time.get() + slice);
                Ok(None)
            },
        );
        assert!(r.unwrap_err().to_string().contains("deadline"));
        assert_eq!(calls.get(), 20);
        assert_eq!(time.get() - start, Duration::from_secs(1));
    }
    #[test]
    fn network_plan_cancel_during_blocked_route_lookup_is_seen_after_one_slice() {
        let start = Instant::now();
        let time = Cell::new(start);
        let cancelled = Cell::new(false);
        let calls = Cell::new(0);
        let r = retry_until::<()>(
            start + Duration::from_secs(10),
            &|| cancelled.get(),
            || time.get(),
            |slice| {
                calls.set(calls.get() + 1);
                time.set(time.get() + slice);
                cancelled.set(true);
                Ok(None)
            },
        );
        assert!(r.unwrap_err().to_string().contains("cancelled"));
        assert_eq!(calls.get(), 1);
        assert_eq!(time.get() - start, Duration::from_millis(50));
    }
    #[test]
    fn network_plan_late_success_or_cancelled_success_is_not_accepted() {
        for cancel in [false, true] {
            let start = Instant::now();
            let time = Cell::new(start);
            let c = Cell::new(false);
            let r = retry_until(
                start + Duration::from_millis(5),
                &|| c.get(),
                || time.get(),
                |_| {
                    time.set(start + Duration::from_millis(5));
                    c.set(cancel);
                    Ok(Some(42))
                },
            );
            assert!(r.is_err());
        }
    }

    #[test]
    fn sysctl_rt_dump2_reads_kernel_defaults_without_privileges() {
        let v4 = OsRoutes.default_routes().unwrap();
        let v6 = OsRoutes.default_routes_v6().unwrap();
        // На живом хосте вызов без привилегий не падает; если есть маршруты, ни один не помечен local.
        assert!(v4.iter().all(|r| !r.local), "{v4:?}");
        assert!(v6.iter().all(|r| !r.local), "{v6:?}");
    }
}
