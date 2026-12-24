//! Правило адресов источника IPv6 и байты `in6_ifreq`: без ОС, на любой платформе.

use std::cell::Cell;
use std::net::Ipv6Addr;

use crate::macos::addr6::*;

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn tentative_and_duplicated_are_dropped_and_deprecated_goes_last() {
    let table = [
        ("fe80::1", 0),
        ("2001:db8::1", IN6_IFF_DEPRECATED),
        ("2001:db8::2", IN6_IFF_TENTATIVE),
        ("2001:db8::3", IN6_IFF_DUPLICATED),
        ("2001:db8::4", IN6_IFF_DEPRECATED | IN6_IFF_DUPLICATED),
        // AUTOCONF | TEMPORARY | SECURED: прочие флаги адрес не портят.
        ("2001:db8::5", 0x0040 | 0x0080 | 0x0400),
        ("2001:db8::6", IN6_IFF_DEPRECATED | 0x0040),
        ("2001:db8::7", 0),
    ];
    let got = usable_addrs6(table.iter().map(|(a, _)| v6(a)).collect(), |ip| {
        Ok(table.iter().find(|(a, _)| v6(a) == ip).unwrap().1)
    });
    let want = [
        "fe80::1",
        "2001:db8::5",
        "2001:db8::7",
        "2001:db8::1",
        "2001:db8::6",
    ];
    assert_eq!(got, want.map(v6));
}

#[test]
fn a_failed_query_keeps_the_address_in_place() {
    let all: Vec<Ipv6Addr> = ["2001:db8::1", "2001:db8::2", "2001:db8::3"]
        .map(v6)
        .to_vec();
    let asked = Cell::new(0);
    let failing = |_| {
        asked.set(asked.get() + 1);
        Err(49)
    };
    assert_eq!(usable_addrs6(all.clone(), failing), all);
    assert_eq!(asked.get(), 3);
    // Отказ по одному адресу не мешает фильтру остальных.
    let mixed = |ip| match ip {
        _ if ip == all[0] => Ok(IN6_IFF_TENTATIVE),
        _ if ip == all[1] => Err(49),
        _ => Ok(0),
    };
    assert_eq!(usable_addrs6(all.clone(), mixed), all[1..]);
}

#[test]
fn request_bytes_hold_the_name_and_a_darwin_sockaddr_in6() {
    let r = In6Ifreq::for_addr("en0", v6("2001:db8::9")).unwrap();
    assert_eq!(&r.name[..4], b"en0\0");
    assert_eq!(r.ifru[..8], [28, 30, 0, 0, 0, 0, 0, 0]);
    assert_eq!(r.ifru[8..24], v6("2001:db8::9").octets());
    assert!(r.ifru[24..].iter().all(|b| *b == 0), "no scope id");
    assert!(In6Ifreq::for_addr(&"n".repeat(15), v6("::1")).is_some());
    for bad in ["", "e\0n", &"n".repeat(16), &"n".repeat(300)] {
        assert_eq!(In6Ifreq::for_addr(bad, v6("::1")), None, "{bad:?}");
    }
}

#[test]
fn reply_flags_are_the_first_int_of_the_union() {
    let mut r = In6Ifreq::for_addr("lo0", v6("::1")).unwrap();
    r.ifru[..4].copy_from_slice(&0x0412_u32.to_ne_bytes());
    assert_eq!(r.flags6(), 0x0412);
    assert_eq!(size_of::<In6Ifreq>(), 288);
    // _IOWR('i', 73, struct in6_ifreq).
    assert_eq!(
        SIOCGIFAFLAG_IN6,
        0xc000_0000 | (288 << 16) | (u32::from(b'i') << 8) | 73
    );
}
