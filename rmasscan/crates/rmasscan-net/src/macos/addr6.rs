//! Состояние адресов IPv6 на Darwin: раскладка `struct in6_ifreq`, номер `SIOCGIFAFLAG_IN6`, флаги `IN6_IFF_*` и
//! правило пригодных адресов источника (то же, что у Linux, `route_parse::usable_addrs6`). Модуль без `unsafe` и без
//! `libc`, поэтому собирается и проверяется в тестах на любой ОС; сам ioctl делает `ifinfo`, а раскладку сверяет с
//! `libc` `tests/layout_tests.rs` на macOS.

use std::net::Ipv6Addr;

use super::Errno;

/// `IN6_IFF_*` (netinet6/in6_var.h).
pub(crate) const IN6_IFF_TENTATIVE: u32 = 0x0002;
pub(crate) const IN6_IFF_DUPLICATED: u32 = 0x0004;
pub(crate) const IN6_IFF_DEPRECATED: u32 = 0x0010;

/// `AF_INET6` Darwin (sys/socket.h).
const AF_INET6_DARWIN: u8 = 30;
/// `sizeof(struct sockaddr_in6)`.
const SOCKADDR_IN6_LEN: u8 = 28;
/// `IFNAMSIZ`.
const NAME_LEN: usize = 16;
/// Размер `ifr_ifru`: наибольший член это `struct icmp6_ifstat`, 34 счётчика `u_quad_t`.
const IFRU_LEN: usize = 34 * 8;

/// `struct in6_ifreq` как байты: имя и объединение `ifr_ifru` (выравнивание 8 от `ifru_data` и счётчиков). Любой
/// битовый образ допустим.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct In6Ifreq {
    pub name: [u8; NAME_LEN],
    pub ifru: [u8; IFRU_LEN],
}

/// `_IOWR('i', 73, struct in6_ifreq)` (netinet6/in6_var.h).
pub(crate) const SIOCGIFAFLAG_IN6: u32 = 0xc120_6949;

// Размер в номере запроса (биты 16..29) это размер структуры: иначе ядро прочитало бы чужую память.
const _: () = assert!(((SIOCGIFAFLAG_IN6 >> 16) & 0x1fff) as usize == size_of::<In6Ifreq>());

impl In6Ifreq {
    /// Запрос об адресе `ip` интерфейса `name`: `ifru_addr` это `sockaddr_in6`. Зона не нужна: для link-local ядро
    /// подставляет индекс интерфейса само. `None`, если имя пустое, с NUL внутри или не помещается с завершающим NUL.
    pub(crate) fn for_addr(name: &str, ip: Ipv6Addr) -> Option<In6Ifreq> {
        let src = name.as_bytes();
        if src.is_empty() || src.contains(&0) {
            return None;
        }
        let mut req = In6Ifreq {
            name: [0; NAME_LEN],
            ifru: [0; IFRU_LEN],
        };
        req.name[..NAME_LEN - 1]
            .get_mut(..src.len())?
            .copy_from_slice(src);
        req.ifru[0] = SOCKADDR_IN6_LEN;
        req.ifru[1] = AF_INET6_DARWIN;
        req.ifru[8..24].copy_from_slice(&ip.octets());
        Some(req)
    }

    /// `ifru_flags6` ответа (`int` в начале объединения).
    pub(crate) fn flags6(&self) -> u32 {
        let [a, b, c, d, ..] = self.ifru;
        u32::from_ne_bytes([a, b, c, d])
    }
}

/// Пригодные адреса источника в порядке `addrs`: без tentative (DAD ещё идёт) и duplicated (DAD не прошёл), deprecated
/// после остальных. Адрес, о котором ОС не ответила, остаётся на своём месте: отказ запроса не отнимает источник.
pub(crate) fn usable_addrs6(
    addrs: Vec<Ipv6Addr>,
    flags: impl Fn(Ipv6Addr) -> Result<u32, Errno>,
) -> Vec<Ipv6Addr> {
    let mut v: Vec<(bool, Ipv6Addr)> = addrs
        .into_iter()
        .filter_map(|ip| {
            let f = flags(ip).unwrap_or(0);
            (f & (IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED) == 0)
                .then_some((f & IN6_IFF_DEPRECATED != 0, ip))
        })
        .collect();
    v.sort_by_key(|&(deprecated, _)| deprecated);
    v.into_iter().map(|(_, ip)| ip).collect()
}
