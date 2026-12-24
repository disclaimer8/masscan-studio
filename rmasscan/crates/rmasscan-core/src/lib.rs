#![forbid(unsafe_code)]
//! Порт ядра masscan (AGPL-3.0). Источник: masscan © Robert David Graham,
//! github.com/robertdavidgraham/masscan, HEAD 8e6b3b0.

pub mod arp;
pub mod banner;
pub mod benchmark;
pub mod blackrock;
pub mod blackrock2;
mod bytes;
pub mod checksum;
pub mod config;
pub mod cookie;
pub mod fxhash;
#[cfg(test)]
mod ipv6_c_vectors;
pub mod massip;
pub mod ndp;
pub mod packet;
pub mod payloads;
pub mod probe;
pub mod ranges;
pub mod ranges6;
pub mod receive;
pub mod scan;
pub mod stack;
pub mod targets;
pub mod tcp_frame;
pub mod throttle;
pub mod top_ports;
#[cfg(test)]
mod udp_c_vectors;

/// Версия masscan, с которой сверяется порт.
pub const ORACLE_MASSCAN_VERSION: &str = "1.3.9-integration";

/// Регрессионные проверки `--selftest`/`--regress` (`Operation_Selftest`,
/// main.c:1816-1862): детерминированное подмножество проверок C на публичных
/// API ядра — BlackRock (перестановка и round-trip), IPv6-исключения из
/// `massip_selftest` (счёт 12), контрольная сумма IPv6 по вектору C и
/// SYN-cookie по значению C. Полная карта 31 self-теста C —
/// `tests/selftest_parity.rs`; здесь только то, что бинарник может честно
/// прогнать сам. `false` — хоть одна проверка не сошлась.
pub fn selftest() -> bool {
    // blackrock_selftest (crypto-blackrock.c:373): перестановка и обратная на 1000.
    let br = blackrock::BlackRock::new(1000, 0, 4);
    let mut seen = [false; 1000];
    for i in 0..1000u64 {
        let s = br.shuffle(i);
        if s >= 1000 || seen[s as usize] || br.unshuffle(s) != i {
            return false;
        }
        seen[s as usize] = true;
    }
    // massip_selftest (massip.c:112-145): после исключений остаётся 12 адресов IPv6.
    let mut t = massip::MassIp::new();
    if t.add_target_string("2607:f8b0:4002:801::2004/124,1111::1")
        .is_err()
    {
        return false;
    }
    t.ports_mut().add_range(80, 80);
    let mut ex = massip::MassIp::new();
    if ex
        .add_target_string("2607:f8b0:4002:801::2004/126,1111::/16")
        .is_err()
    {
        return false;
    }
    t.apply_excludes(&mut ex);
    t.optimize();
    if t.count_ipv6s() != 12 {
        return false;
    }
    // checksum_selftest (util-checksum.c:196-236): вектор UDP поверх IPv6.
    let udp: [u8; 50] = [
        0x02, 0x22, 0x02, 0x23, 0x00, 0x32, 0x09, 0xe3, 0x0b, 0x15, 0x18, 0x54, 0x00, 0x06, 0x00,
        0x0a, 0x00, 0x17, 0x00, 0x18, 0x00, 0x38, 0x00, 0x1f, 0x00, 0x0e, 0x00, 0x01, 0x00, 0x0e,
        0x00, 0x02, 0x00, 0x00, 0xab, 0x11, 0xfd, 0xb3, 0xae, 0xbb, 0xe6, 0x57, 0x00, 0x5c, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x00,
    ];
    let src = u128::from_be_bytes([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x07, 0x32, 0xff, 0xfe, 0x42, 0x5e, 0x35,
    ]);
    let dst = u128::from_be_bytes([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x02,
    ]);
    if checksum::checksum_ipv6(src, dst, 17, &udp) != 0x09e3 {
        return false;
    }
    // siphash24/syn-cookie (syn-cookie.c:135): значение, напечатанное C.
    if cookie::syn_cookie_ipv4(0x3f90be80, 16381, 0xc865b4c2, 3883, 0xfecee737556609f5)
        != 0xc848fad24e7fea49
    {
        return false;
    }
    // templ_payloads_selftest: ровно 28 встроенных нагрузок C.
    payloads::PayloadTable::builtin().len() == 28
}

#[cfg(test)]
mod selftest_tests {
    #[test]
    fn selftest_passes() {
        assert!(super::selftest());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_constant_matches_oracle() {
        assert_eq!(super::ORACLE_MASSCAN_VERSION, "1.3.9-integration");
    }
}
