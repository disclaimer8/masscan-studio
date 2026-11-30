//! Микро-бенч горячих компонентов генерации (временный, для оптимизации).
#![allow(dead_code)]

use std::hint::black_box;
use std::time::Instant;

use rmasscan_core::blackrock::BlackRock;
use rmasscan_core::cookie::syn_cookie_ipv4;
use rmasscan_core::massip::MassIp;
use rmasscan_core::packet::{LinkType, TcpSynTemplate};
use rmasscan_core::targets::{add_target_string, parse_ports};

fn bench<F: FnMut(u64) -> u64>(name: &str, iters: u64, mut f: F) {
    // прогрев
    black_box(f(iters / 10 + 1));
    let start = Instant::now();
    let sink = f(iters);
    let secs = start.elapsed().as_secs_f64();
    println!(
        "{name}: {iters} ops in {secs:.3} s = {:.1} Mops/s (sink {sink})",
        iters as f64 / secs / 1e6
    );
}

fn main() {
    extra();
    const N: u64 = 4_000_000;

    let br = BlackRock::new(1 << 28, 1, 14);
    bench("blackrock.shuffle x1", N, |k| {
        let mut s = 0u64;
        for i in 0..k {
            s = s.wrapping_add(br.shuffle(i.wrapping_mul(2654435761)));
        }
        s
    });

    bench("syn_cookie_ipv4", N, |k| {
        let mut s = 0u64;
        for i in 0..k {
            s = s.wrapping_add(syn_cookie_ipv4(
                (i as u32).wrapping_mul(2654435761),
                80,
                0x0aff0001,
                40000,
                1,
            ));
        }
        s
    });

    let tmpl = TcpSynTemplate::new([0; 6], [1; 6], LinkType::Ethernet);
    bench("build_syn", N, |k| {
        let mut frame = Vec::with_capacity(64);
        let mut s = 0u64;
        for i in 0..k {
            tmpl.build_syn(
                (i as u32).wrapping_mul(2654435761),
                80,
                0x0aff0001,
                40000,
                i as u32,
                &mut frame,
            );
            s = s.wrapping_add(u64::from(frame[53]));
        }
        s
    });

    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), "0.0.0.0/4").unwrap();
    parse_ports(m.ports_mut(), "80").unwrap();
    m.optimize();
    bench("massip.pick", N, |k| {
        let mut s = 0u64;
        for i in 0..k {
            let (ip, port) = m.pick(i % (1 << 28));
            s = s.wrapping_add(u64::from(ip) + u64::from(port));
        }
        s
    });
}

// --- эксперимент: sbox_mix против SBOX-пар ---
use rmasscan_core::blackrock::SBOX;

#[inline(always)]
fn sbox_mix_orig(x: u64) -> u64 {
    let s = |n: u32| -> u64 { SBOX[((x >> (n * 8)) & 0xFF) as usize] as u64 };
    let r0 = s(0) | (s(1) << 8);
    let r1 = ((s(2) << 16) | (s(3) << 24)) & 0xffff_ffff;
    let r2 = s(4) | (s(5) << 8);
    let r3 = ((s(6) << 16) | (s(7) << 24)) & 0xffff_ffff;
    r0 ^ r1 ^ r2.wrapping_shl(23) ^ r3.wrapping_shl(33)
}

static SBOX2: std::sync::LazyLock<[u32; 65536]> = std::sync::LazyLock::new(|| {
    let mut t = [0u32; 65536];
    for i in 0..65536usize {
        t[i] = u32::from(SBOX[i & 0xFF]) | (u32::from(SBOX[i >> 8]) << 8);
    }
    t
});

#[inline(always)]
fn sbox_mix_pairs(x: u64) -> u64 {
    let s = |n: u32| -> u64 { u64::from(SBOX2[((x >> (n * 16)) & 0xFFFF) as usize]) };
    let r0 = s(0);
    let r1 = (s(1) << 16) & 0xffff_ffff;
    let r2 = s(2);
    let r3 = (s(3) << 16) & 0xffff_ffff;
    r0 ^ r1 ^ r2.wrapping_shl(23) ^ r3.wrapping_shl(33)
}

pub fn extra() {
    const N: u64 = 8_000_000;
    bench("sbox_mix_orig", N, |k| {
        let mut s = 0u64;
        for i in 0..k {
            s ^= sbox_mix_orig(i.wrapping_mul(0x9e3779b97f4a7c15));
        }
        s
    });
    bench("sbox_mix_pairs", N, |k| {
        let mut s = 0u64;
        for i in 0..k {
            s ^= sbox_mix_pairs(i.wrapping_mul(0x9e3779b97f4a7c15));
        }
        s
    });
}
