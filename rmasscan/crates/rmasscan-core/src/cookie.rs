//! SYN-cookie (AGPL-3.0). Порт `syn_cookie_ipv4` из `src/syn-cookie.c:135`,
//! masscan © Robert David Graham (github.com/robertdavidgraham/masscan,
//! HEAD 8e6b3b0). SipHash-2-4 берётся из крейта `siphasher`; C-референс
//! `crypto-siphash24.c` (Aumasson/Bernstein, CC0) использован только как
//! источник тестовых векторов.

use siphasher::sip::SipHasher24;

/// SipHash-2-4 с ключом `k0, k1` (в C ключ - `uint64_t[2]`, crypto-siphash24.c:128).
pub fn siphash24(data: &[u8], k0: u64, k1: u64) -> u64 {
    SipHasher24::new_with_keys(k0, k1).hash(data)
}

/// Один раунд SipHash-2-4 (crypto-siphash24.c:44-53).
#[inline(always)]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

/// SipHash-2-4 для входа фиксированной длины `N` (кратно 8 или нет): все полные 8-байтные
/// блоки идут циклом, последний блок содержит остаток и длину в старшем байте, как в C
/// (crypto-siphash24.c:59-101). Результат побитово равен [`siphash24`].
#[inline(always)]
fn siphash24_fixed<const N: usize>(data: &[u8; N], k0: u64, k1: u64) -> u64 {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (chunks, rem) = data.as_chunks::<8>();
    for c in chunks {
        let m = u64::from_le_bytes(*c);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
    }
    let mut last = (N as u64) << 56;
    for (i, &b) in rem.iter().enumerate() {
        last |= u64::from(b) << (8 * i);
    }
    v[3] ^= last;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// syn-cookie.c:135-151.
pub fn syn_cookie_ipv4(
    ip_them: u32,
    port_them: u32,
    ip_me: u32,
    port_me: u32,
    entropy: u64,
) -> u64 {
    // Порты - `unsigned` (syn-cookie.c:135-136): передающий путь подаёт
    // `(unsigned)(i>>32)` (main.c:379-381), значения бывают >= 0x10000.
    // `unsigned data[4]` в C хэшируется как есть, в порядке байтов хоста;
    // все целевые платформы - LE, поэтому пишем `to_le_bytes` явно.
    let mut data = [0u8; 16];
    data[0..4].copy_from_slice(&ip_them.to_le_bytes());
    data[4..8].copy_from_slice(&port_them.to_le_bytes());
    data[8..12].copy_from_slice(&ip_me.to_le_bytes());
    data[12..16].copy_from_slice(&port_me.to_le_bytes());
    // x[0] = x[1] = entropy (syn-cookie.c:142-143).
    siphash24_fixed(&data, entropy, entropy)
}

/// syn-cookie.c:155-171. SipHash-2-4 по `uint64_t data[5]` (LE хоста, 40 байт):
/// `[ip_them.hi, ip_them.lo, ip_me.hi, ip_me.lo, port_them << 16 | port_me]`, ключ `k0 = k1 = entropy`.
///
/// `hi` это СТАРШИЕ 64 бита адреса (первые 8 байт в сетевом порядке, massip-addr.h `struct ipv6address {hi; lo}`,
/// proto-preprocess.c:234-262 собирает `hi` из `px[offset+8..16]`), поэтому `u128 >> 64` это `hi`. Слово портов
/// в C вычисляется в `unsigned` (`port_them << 16ULL`: тип результата это тип левого операнда после
/// повышения, 32 бита), затем расширяется до `uint64_t`; здесь то же самое через `u32`, биты выше 16-го
/// `port_them` теряются так же, как в C.
pub fn syn_cookie_ipv6(
    ip_them: u128,
    port_them: u32,
    ip_me: u128,
    port_me: u32,
    entropy: u64,
) -> u64 {
    let mut data = [0u8; 40];
    data[0..8].copy_from_slice(&((ip_them >> 64) as u64).to_le_bytes());
    data[8..16].copy_from_slice(&(ip_them as u64).to_le_bytes());
    data[16..24].copy_from_slice(&((ip_me >> 64) as u64).to_le_bytes());
    data[24..32].copy_from_slice(&(ip_me as u64).to_le_bytes());
    let ports = (port_them << 16) | port_me;
    data[32..40].copy_from_slice(&u64::from(ports).to_le_bytes());
    siphash24_fixed(&data, entropy, entropy)
}

/// Cookie `[id|seq]` ICMP Echo: `syn_cookie(ip_them, Templ_ICMP_echo, ip_me, 0, entropy)` с `port_me = 0`,
/// templ-pkt.c:1065-1072 (передача) и proto-icmp.c:200-205 (приём). В C это значение затирает `seqno` вызывающего
/// потока, поэтому исходный порт (`--source-port`) в cookie не входит.
pub fn icmp_echo_cookie(ip_them: u32, ip_me: u32, entropy: u64) -> u32 {
    syn_cookie_ipv4(ip_them, crate::targets::TEMPL_ICMP_ECHO, ip_me, 0, entropy) as u32
}

/// Cookie `[id|seq]` ICMPv6 Echo: `syn_cookie_ipv6(ip_them, Templ_ICMP_echo, ip_me, 0, entropy)`, templ-pkt.c:839-852
/// (передача) и proto-icmp.c:206-211 (приём). Сдвиг порта у [`syn_cookie_ipv6`] 32-битный, как в C, и смещение
/// `Templ_ICMP_echo` из него выпадает: значение то же, что у порта 0.
pub fn icmp6_echo_cookie(ip_them: u128, ip_me: u128, entropy: u64) -> u32 {
    syn_cookie_ipv6(ip_them, crate::targets::TEMPL_ICMP_ECHO, ip_me, 0, entropy) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    // crypto-siphash24.c:150-218 (vectors[]), байт в байт.
    const VECTORS: [[u8; 8]; 64] = [
        [0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72],
        [0xfd, 0x67, 0xdc, 0x93, 0xc5, 0x39, 0xf8, 0x74],
        [0x5a, 0x4f, 0xa9, 0xd9, 0x09, 0x80, 0x6c, 0x0d],
        [0x2d, 0x7e, 0xfb, 0xd7, 0x96, 0x66, 0x67, 0x85],
        [0xb7, 0x87, 0x71, 0x27, 0xe0, 0x94, 0x27, 0xcf],
        [0x8d, 0xa6, 0x99, 0xcd, 0x64, 0x55, 0x76, 0x18],
        [0xce, 0xe3, 0xfe, 0x58, 0x6e, 0x46, 0xc9, 0xcb],
        [0x37, 0xd1, 0x01, 0x8b, 0xf5, 0x00, 0x02, 0xab],
        [0x62, 0x24, 0x93, 0x9a, 0x79, 0xf5, 0xf5, 0x93],
        [0xb0, 0xe4, 0xa9, 0x0b, 0xdf, 0x82, 0x00, 0x9e],
        [0xf3, 0xb9, 0xdd, 0x94, 0xc5, 0xbb, 0x5d, 0x7a],
        [0xa7, 0xad, 0x6b, 0x22, 0x46, 0x2f, 0xb3, 0xf4],
        [0xfb, 0xe5, 0x0e, 0x86, 0xbc, 0x8f, 0x1e, 0x75],
        [0x90, 0x3d, 0x84, 0xc0, 0x27, 0x56, 0xea, 0x14],
        [0xee, 0xf2, 0x7a, 0x8e, 0x90, 0xca, 0x23, 0xf7],
        [0xe5, 0x45, 0xbe, 0x49, 0x61, 0xca, 0x29, 0xa1],
        [0xdb, 0x9b, 0xc2, 0x57, 0x7f, 0xcc, 0x2a, 0x3f],
        [0x94, 0x47, 0xbe, 0x2c, 0xf5, 0xe9, 0x9a, 0x69],
        [0x9c, 0xd3, 0x8d, 0x96, 0xf0, 0xb3, 0xc1, 0x4b],
        [0xbd, 0x61, 0x79, 0xa7, 0x1d, 0xc9, 0x6d, 0xbb],
        [0x98, 0xee, 0xa2, 0x1a, 0xf2, 0x5c, 0xd6, 0xbe],
        [0xc7, 0x67, 0x3b, 0x2e, 0xb0, 0xcb, 0xf2, 0xd0],
        [0x88, 0x3e, 0xa3, 0xe3, 0x95, 0x67, 0x53, 0x93],
        [0xc8, 0xce, 0x5c, 0xcd, 0x8c, 0x03, 0x0c, 0xa8],
        [0x94, 0xaf, 0x49, 0xf6, 0xc6, 0x50, 0xad, 0xb8],
        [0xea, 0xb8, 0x85, 0x8a, 0xde, 0x92, 0xe1, 0xbc],
        [0xf3, 0x15, 0xbb, 0x5b, 0xb8, 0x35, 0xd8, 0x17],
        [0xad, 0xcf, 0x6b, 0x07, 0x63, 0x61, 0x2e, 0x2f],
        [0xa5, 0xc9, 0x1d, 0xa7, 0xac, 0xaa, 0x4d, 0xde],
        [0x71, 0x65, 0x95, 0x87, 0x66, 0x50, 0xa2, 0xa6],
        [0x28, 0xef, 0x49, 0x5c, 0x53, 0xa3, 0x87, 0xad],
        [0x42, 0xc3, 0x41, 0xd8, 0xfa, 0x92, 0xd8, 0x32],
        [0xce, 0x7c, 0xf2, 0x72, 0x2f, 0x51, 0x27, 0x71],
        [0xe3, 0x78, 0x59, 0xf9, 0x46, 0x23, 0xf3, 0xa7],
        [0x38, 0x12, 0x05, 0xbb, 0x1a, 0xb0, 0xe0, 0x12],
        [0xae, 0x97, 0xa1, 0x0f, 0xd4, 0x34, 0xe0, 0x15],
        [0xb4, 0xa3, 0x15, 0x08, 0xbe, 0xff, 0x4d, 0x31],
        [0x81, 0x39, 0x62, 0x29, 0xf0, 0x90, 0x79, 0x02],
        [0x4d, 0x0c, 0xf4, 0x9e, 0xe5, 0xd4, 0xdc, 0xca],
        [0x5c, 0x73, 0x33, 0x6a, 0x76, 0xd8, 0xbf, 0x9a],
        [0xd0, 0xa7, 0x04, 0x53, 0x6b, 0xa9, 0x3e, 0x0e],
        [0x92, 0x59, 0x58, 0xfc, 0xd6, 0x42, 0x0c, 0xad],
        [0xa9, 0x15, 0xc2, 0x9b, 0xc8, 0x06, 0x73, 0x18],
        [0x95, 0x2b, 0x79, 0xf3, 0xbc, 0x0a, 0xa6, 0xd4],
        [0xf2, 0x1d, 0xf2, 0xe4, 0x1d, 0x45, 0x35, 0xf9],
        [0x87, 0x57, 0x75, 0x19, 0x04, 0x8f, 0x53, 0xa9],
        [0x10, 0xa5, 0x6c, 0xf5, 0xdf, 0xcd, 0x9a, 0xdb],
        [0xeb, 0x75, 0x09, 0x5c, 0xcd, 0x98, 0x6c, 0xd0],
        [0x51, 0xa9, 0xcb, 0x9e, 0xcb, 0xa3, 0x12, 0xe6],
        [0x96, 0xaf, 0xad, 0xfc, 0x2c, 0xe6, 0x66, 0xc7],
        [0x72, 0xfe, 0x52, 0x97, 0x5a, 0x43, 0x64, 0xee],
        [0x5a, 0x16, 0x45, 0xb2, 0x76, 0xd5, 0x92, 0xa1],
        [0xb2, 0x74, 0xcb, 0x8e, 0xbf, 0x87, 0x87, 0x0a],
        [0x6f, 0x9b, 0xb4, 0x20, 0x3d, 0xe7, 0xb3, 0x81],
        [0xea, 0xec, 0xb2, 0xa3, 0x0b, 0x22, 0xa8, 0x7f],
        [0x99, 0x24, 0xa4, 0x3c, 0xc1, 0x31, 0x57, 0x24],
        [0xbd, 0x83, 0x8d, 0x3a, 0xaf, 0xbf, 0x8d, 0xb7],
        [0x0b, 0x1a, 0x2a, 0x32, 0x65, 0xd5, 0x1a, 0xea],
        [0x13, 0x50, 0x79, 0xa3, 0x23, 0x1c, 0xe6, 0x60],
        [0x93, 0x2b, 0x28, 0x46, 0xe4, 0xd7, 0x06, 0x66],
        [0xe1, 0x91, 0x5f, 0x5c, 0xb1, 0xec, 0xa4, 0x6c],
        [0xf3, 0x25, 0x96, 0x5c, 0xa1, 0x6d, 0x62, 0x9f],
        [0x57, 0x5f, 0xf2, 0x8e, 0x60, 0x38, 0x1b, 0xe5],
        [0x72, 0x45, 0x06, 0xeb, 0x4c, 0x32, 0x8a, 0x95],
    ];

    #[test]
    fn siphash24_reference_vectors() {
        // crypto-siphash24.c:224-244: k = 00..0f, in = 00..(i-1), i in 0..64.
        // Каждая запись vectors[i] - 8 байт вывода в LE (U64TO8_LE).
        let k: Vec<u8> = (0u8..16).collect();
        let k0 = u64::from_le_bytes(k[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(k[8..].try_into().unwrap());
        assert_eq!((k0, k1), (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908));
        for (i, v) in VECTORS.iter().enumerate() {
            let input: Vec<u8> = (0..i as u8).collect();
            assert_eq!(siphash24(&input, k0, k1), u64::from_le_bytes(*v), "len {i}");
        }
        // Явные значения из брифа.
        assert_eq!(siphash24(&[], k0, k1), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(&[0x00], k0, k1), 0x74f8_39c5_93dc_67fd);
    }

    #[test]
    fn syn_cookie_assembles_four_u32_le() {
        let (ip_them, port_them, ip_me, port_me, e) =
            (0x0102_0304u32, 80u32, 0x0a00_0001u32, 40000u32, 42u64);
        let mut buf = Vec::new();
        buf.extend_from_slice(&ip_them.to_le_bytes());
        buf.extend_from_slice(&port_them.to_le_bytes());
        buf.extend_from_slice(&ip_me.to_le_bytes());
        buf.extend_from_slice(&port_me.to_le_bytes());
        assert_eq!(
            syn_cookie_ipv4(ip_them, port_them, ip_me, port_me, e),
            siphash24(&buf, e, e)
        );
    }

    #[test]
    fn syn_cookie_matches_c_values() {
        // C-значения (harness h2.c, syn-cookie.c:135).
        assert_eq!(
            syn_cookie_ipv4(0x3f90be80, 16381, 0xc865b4c2, 3883, 0xfecee737556609f5),
            0xc848fad24e7fea49
        );
        // Порты > 0xFFFF не усекаются.
        assert_eq!(
            syn_cookie_ipv4(0x0a000001, 0x12345, 0x0a000002, 0x1ffff, 42),
            0xd6a80d10620028da
        );
    }

    /// Значения напечатаны настоящим C: `syn_cookie_ipv6` из `syn-cookie.c:155-171`, собранный вместе с
    /// `crypto-siphash24.c` и вызванный с теми же аргументами (harness вне репозитория, как `h2.c` выше).
    /// Раскладка `hi/lo` и упаковка портов проверяются этими числами, а не реализацией.
    #[test]
    fn syn_cookie_ipv6_matches_c_bytes() {
        const THEM: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0001;
        const ME: u128 = 0xfd00_0000_0000_0000_0000_0000_0000_0002;
        let e = 0x0123_4567_89ab_cdef;
        assert_eq!(
            syn_cookie_ipv6(THEM, 80, ME, 40000, e),
            0x8eda_c6d1_824e_4617
        );
        assert_eq!(
            syn_cookie_ipv6(
                0x2606_4700_0000_0000_0000_0000_0000_1111,
                443,
                0x2001_db80_0000_0001_dead_beef_cafe_f00d,
                61000,
                1
            ),
            0x4061_b968_1023_75a1
        );
        // hi и lo различимы (каждое слово разное), порт 0 и порт 65535, энтропия из одних единиц.
        assert_eq!(
            syn_cookie_ipv6(
                0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
                65535,
                0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
                0,
                u64::MAX
            ),
            0xa220_19cc_04e9_6948
        );
        // `port_them << 16ULL` в C считается в `unsigned` (32 бита): бит 16 порта теряется. Для TCP порта
        // (<= 0xFFFF) разницы нет, но функция принимает `unsigned`, и значение обязано усекаться так же.
        assert_eq!(
            syn_cookie_ipv6(THEM, 0x10005, ME, 40000, e),
            0x033f_6ac8_4499_0fed
        );
    }

    /// Независимая сборка 40 байт `uint64_t data[5]` (LE хоста): `[them.hi, them.lo, me.hi, me.lo, port word]`.
    /// Берётся `siphash24`, уже сверенный с C-векторами выше, а не реализация `syn_cookie_ipv6`.
    #[test]
    fn syn_cookie_ipv6_is_five_u64_le_words() {
        let them: u128 = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f;
        let me: u128 = 0xf0f1_f2f3_f4f5_f6f7_f8f9_fafb_fcfd_fefe;
        let (pt, pm, e) = (0x1234u32, 0x9abcu32, 0xdead_beef_0bad_f00d_u64);
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x0001_0203_0405_0607u64.to_le_bytes());
        buf.extend_from_slice(&0x0809_0a0b_0c0d_0e0fu64.to_le_bytes());
        buf.extend_from_slice(&0xf0f1_f2f3_f4f5_f6f7u64.to_le_bytes());
        buf.extend_from_slice(&0xf8f9_fafb_fcfd_fefeu64.to_le_bytes());
        buf.extend_from_slice(&0x1234_9abcu64.to_le_bytes());
        assert_eq!(buf.len(), 40);
        assert_eq!(syn_cookie_ipv6(them, pt, me, pm, e), siphash24(&buf, e, e));
    }
}
