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
