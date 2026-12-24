//! Курсор probe и ReadyPlan (AGPL-3.0, masscan © Robert David Graham).
//! Эталон считается здесь независимо из `transmit_scan` и формулы
//! main.c:373-393; курсор обязан дать те же байты.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use rmasscan_core::config::{EffectiveConfig, Operation, ScanConfig, validate};
use rmasscan_core::cookie::syn_cookie_ipv4;
use rmasscan_core::massip::MassIp;
use rmasscan_core::packet::{LinkType, TcpSynTemplate};
use rmasscan_core::probe::{
    AdapterBinding, NicBinding, PlanError, Probe, ProbeCursor, ReadyPlan, for_each_probe,
};
use rmasscan_core::scan::{Shard, transmit_scan};
use rmasscan_core::targets::{add_target_string, parse_ports};

const IP_ME: u32 = 0x0aff_0001;
const MAC_ME: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const MAC_NH: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

fn destination_map() -> BTreeMap<u32, [u8; 6]> {
    [
        (0x0a00_0001, [2, 1, 2, 3, 4, 5]),
        (0x0a00_0002, [2, 1, 2, 3, 4, 6]),
    ]
    .into()
}

#[test]
fn mapped_on_link_targets_keep_probe_order_and_ip_tcp_bytes() {
    let e = eff(&config("10.0.0.1-10.0.0.2", "80,443", 5, 100.0));
    let destinations = destination_map();
    let plan = ReadyPlan::with_destinations(e.clone(), binding(40000, 40015), destinations.clone())
        .unwrap();
    assert_eq!(plan.destinations(), Some(&destinations));
    let legacy = ReadyPlan::new(e, binding(40000, 40015)).unwrap();
    assert_eq!(legacy.destinations(), None);
    let actual = drain(&mut ProbeCursor::new(&plan, 0).unwrap());
    let expected = drain(&mut ProbeCursor::new(&legacy, 0).unwrap());
    for (a, b) in actual.iter().zip(&expected) {
        assert_eq!(
            (&a.0, &a.1, &a.2, &a.3, &a.4),
            (&b.0, &b.1, &b.2, &b.3, &b.4)
        );
        assert_eq!(&a.5[..6], &destinations[&a.1]);
        assert_eq!(&a.5[6..], &b.5[6..]);
    }
    assert_eq!(actual.len(), 4);
    for n in 0..=actual.len() {
        assert_eq!(
            drain(&mut ProbeCursor::new(&plan, n as u64).unwrap()),
            actual[n..]
        );
    }
}

#[test]
fn mapped_routed_targets_can_share_a_gateway_mac() {
    let e = eff(&config("10.0.0.1-10.0.0.2", "80", 5, 100.0));
    let destinations = [(0x0a00_0001, MAC_NH), (0x0a00_0002, MAC_NH)].into();
    let plan =
        ReadyPlan::with_destinations(e.clone(), binding(40000, 40000), destinations).unwrap();
    assert_eq!(
        drain(&mut ProbeCursor::new(&plan, 0).unwrap()),
        reference(&e, 40000, 40000)
    );
}

#[test]
fn mapped_studio_plans_remain_tcp_only_after_cli_protocol_expansion() {
    for ports in ["U:53", "S:2905", "I:0", "I:2", "80,U:53"] {
        let e = eff(&config("10.0.0.1-10.0.0.2", ports, 5, 100.0));
        let legacy = ReadyPlan::new(e.clone(), binding(40000, 40000)).unwrap_err();
        let mapped =
            ReadyPlan::with_destinations(e, binding(40000, 40000), destination_map()).unwrap_err();
        assert!(matches!(mapped, PlanError::PortNotTcp(_)), "{ports}");
        assert_eq!(mapped, legacy, "{ports}");
    }
}

#[test]
fn mapped_plan_requires_exactly_the_effective_target_keys() {
    let mut c = config("10.0.0.1-10.0.0.3", "80,443", 5, 100.0);
    c.excludes = massip("10.0.0.3", "443");
    let e = eff(&c);
    ReadyPlan::with_destinations(e.clone(), binding(40000, 40000), destination_map()).unwrap();
    for (keys, expected) in [
        (
            vec![],
            PlanError::DestinationCountMismatch {
                expected: 2,
                actual: 0,
            },
        ),
        (
            vec![0x0a00_0001],
            PlanError::DestinationCountMismatch {
                expected: 2,
                actual: 1,
            },
        ),
        (
            vec![0x0a00_0001, 0x0a00_0002, 0x0a00_0003],
            PlanError::DestinationCountMismatch {
                expected: 2,
                actual: 3,
            },
        ),
        (
            vec![0x0a00_0001, 0x0a00_0003],
            PlanError::UnexpectedDestination(0x0a00_0003),
        ),
    ] {
        let map = keys.into_iter().map(|ip| (ip, MAC_NH)).collect();
        assert_eq!(
            ReadyPlan::with_destinations(e.clone(), binding(40000, 40000), map).unwrap_err(),
            expected
        );
    }
}

#[test]
fn mapped_plan_rejects_invalid_destination_macs() {
    let e = eff(&config("10.0.0.1-10.0.0.2", "80", 5, 100.0));
    for mac in [[0; 6], [0xff; 6], [1, 2, 3, 4, 5, 6]] {
        let mut map = destination_map();
        map.insert(0x0a00_0002, mac);
        assert_eq!(
            ReadyPlan::with_destinations(e.clone(), binding(40000, 40000), map).unwrap_err(),
            PlanError::InvalidDestinationMac {
                ip: 0x0a00_0002,
                mac
            }
        );
    }
}

#[test]
fn mapped_plan_rejects_non_ethernet_links() {
    let e = eff(&config("10.0.0.1-10.0.0.2", "80", 5, 100.0));
    for link_type in [LinkType::Raw, LinkType::Null] {
        let b = AdapterBinding {
            link_type,
            ..binding(40000, 40000)
        };
        assert_eq!(
            ReadyPlan::with_destinations(e.clone(), b, destination_map()).unwrap_err(),
            PlanError::DestinationsRequireEthernet
        );
    }
}

#[test]
fn mapped_plan_checks_cardinality_without_enumerating_huge_ranges() {
    let e = eff(&config("10.0.0.0/8", "80", 5, 100.0));
    assert_eq!(
        ReadyPlan::with_destinations(e, binding(40000, 40000), destination_map()).unwrap_err(),
        PlanError::DestinationCountMismatch {
            expected: 1 << 24,
            actual: 2
        }
    );
}

fn massip(targets: &str, ports: &str) -> MassIp {
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), targets).unwrap();
    parse_ports(m.ports_mut(), ports).unwrap();
    m
}

fn config(targets: &str, ports: &str, seed: u64, rate: f64) -> ScanConfig {
    ScanConfig {
        targets: massip(targets, ports),
        seed,
        max_rate: rate,
        ..ScanConfig::default()
    }
}

fn eff(cfg: &ScanConfig) -> EffectiveConfig {
    validate(cfg, Operation::Scan).unwrap()
}

fn binding(first: u16, last: u16) -> AdapterBinding {
    AdapterBinding {
        interface_id: "test0".to_string(),
        link_type: LinkType::Ethernet,
        source_ipv4: IP_ME,
        source_mac: MAC_ME,
        next_hop_mac: MAC_NH,
        source_ports: (first, last),
    }
}

/// (index, ip_them, port_them, port_me, seqno, frame)
type Row = (u64, u32, u16, u16, u32, Vec<u8>);

fn reference(e: &EffectiveConfig, first: u16, last: u16) -> Vec<Row> {
    let mask = u32::from(last - first);
    let tmpl = TcpSynTemplate::new(MAC_ME, MAC_NH, LinkType::Ethernet);
    let mut rows = Vec::new();
    transmit_scan(
        e.massip(),
        e.seed(),
        e.blackrock_rounds(),
        e.shard(),
        1,
        0,
        0,
        None,
        0,
        e.max_rate(),
        |i, repeats, xxx, ip, port| {
            let n = i.wrapping_add(repeats);
            let port_me = if mask != 0 {
                let ck = syn_cookie_ipv4(
                    n as u32,
                    (n >> 32) as u32,
                    xxx as u32,
                    (xxx >> 32) as u32,
                    e.seed(),
                );
                u32::from(first).wrapping_add(ck as u32 & mask)
            } else {
                u32::from(first)
            };
            let seq = syn_cookie_ipv4(ip, port, IP_ME, port_me, e.seed()) as u32;
            let mut frame = Vec::new();
            tmpl.build_syn(ip, port as u16, IP_ME, port_me as u16, seq, &mut frame);
            rows.push((i, ip, port as u16, port_me as u16, seq, frame));
        },
    )
    .unwrap();
    rows
}

fn row(p: &rmasscan_core::probe::Probe) -> Row {
    (
        p.index,
        p.ip_them,
        p.port_them,
        p.port_me,
        p.seqno,
        p.frame.clone(),
    )
}

fn drain(cur: &mut ProbeCursor) -> Vec<Row> {
    let mut v = Vec::new();
    while let Some(p) = cur.current() {
        v.push(row(p));
        cur.advance_sent();
    }
    v
}

#[test]
fn current_repeats_until_advance_and_position_counts_sent() {
    let e = eff(&config("10.0.0.0/29", "80,443", 5, 100.0));
    let plan = ReadyPlan::new(e, binding(40000, 40000)).unwrap();
    let mut cur = ProbeCursor::new(&plan, 0).unwrap();
    assert_eq!(cur.position(), 0);
    let a = row(cur.current().unwrap());
    let b = row(cur.current().unwrap());
    assert_eq!(a, b);
    assert_eq!(cur.position(), 0, "current must not advance");
    for n in 1..=5u64 {
        cur.advance_sent();
        assert_eq!(cur.position(), n);
        // the next current is a different probe, repeated calls agree
        let c = row(cur.current().unwrap());
        assert_eq!(c, row(cur.current().unwrap()));
        assert_eq!(c.0, n);
    }
}

#[test]
fn full_trace_matches_reference_across_matrix() {
    let seeds = [1u64, 5, u64::MAX];
    let rates = [1.0, 100.0, 10_000_000.0];
    let ports = [(40000u16, 40000u16), (40000, 40015)];
    // range = 8 ips * 2 ports = 16; also range = 1.
    for (targets, pl) in [("10.0.0.0/29", "80,443"), ("10.0.0.1", "80")] {
        for &seed in &seeds {
            for &rate in &rates {
                for &(f, l) in &ports {
                    let e = eff(&config(targets, pl, seed, rate));
                    let want = reference(&e, f, l);
                    let plan = ReadyPlan::new(e, binding(f, l)).unwrap();
                    let got = drain(&mut ProbeCursor::new(&plan, 0).unwrap());
                    assert_eq!(got, want, "{targets} seed {seed} rate {rate} ports {f}-{l}");
                    assert_eq!(got.len() as u64, plan.range());
                }
            }
        }
    }
}

#[test]
fn sixteen_wide_range_uses_several_source_ports() {
    let e = eff(&config("10.0.0.0/28", "80", 5, 100.0));
    let plan = ReadyPlan::new(e, binding(40000, 40015)).unwrap();
    let rows = drain(&mut ProbeCursor::new(&plan, 0).unwrap());
    let ports: std::collections::HashSet<u16> = rows.iter().map(|r| r.3).collect();
    assert!(ports.len() > 1);
    assert!(ports.iter().all(|p| (40000..=40015).contains(p)));
}

#[test]
fn restart_at_n_reproduces_exact_suffix() {
    for (f, l) in [(40000u16, 40000u16), (40000, 40003)] {
        let e = eff(&config("10.0.0.0/29", "80,443", u64::MAX, 7.0));
        let want = reference(&e, f, l);
        let plan = ReadyPlan::new(e, binding(f, l)).unwrap();
        for n in 0..=want.len() as u64 {
            let mut cur = ProbeCursor::new(&plan, n).unwrap();
            assert_eq!(cur.position(), n);
            assert_eq!(drain(&mut cur), want[n as usize..], "restart at {n}");
            assert_eq!(cur.position(), want.len() as u64);
        }
    }
}

#[test]
fn index_boundaries() {
    let e = eff(&config("10.0.0.0/30", "80", 9, 1.0));
    let want = reference(&e, 40000, 40000);
    let range = want.len() as u64;
    let plan = ReadyPlan::new(e, binding(40000, 40000)).unwrap();
    // range - 1: exactly the last probe
    let mut cur = ProbeCursor::new(&plan, range - 1).unwrap();
    assert_eq!(row(cur.current().unwrap()), want[range as usize - 1]);
    cur.advance_sent();
    assert!(cur.current().is_none());
    assert_eq!(cur.position(), range);
    // range: the end, nothing left, not an error
    let mut cur = ProbeCursor::new(&plan, range).unwrap();
    assert!(cur.current().is_none());
    cur.advance_sent(); // no probe: must not move past the end
    assert_eq!(cur.position(), range);
    // range + 1: error
    assert!(matches!(
        ProbeCursor::new(&plan, range + 1),
        Err(PlanError::NextIndexBeyondRange { next_index, limit: r }) if next_index == range + 1 && r == range
    ));
    assert!(matches!(
        ProbeCursor::new(&plan, u64::MAX),
        Err(PlanError::NextIndexBeyondRange { .. })
    ));
}

#[test]
fn break_after_three_probes_stops_a_huge_range() {
    // 10.0.0.0/8 x 65535 ports is about 1.1e12 probes: walking to the end hangs.
    let e = eff(&config("10.0.0.0/8", "1-65535", 5, 100.0));
    let mut seen = 0u32;
    let r = for_each_probe(&e, &binding(40000, 40015), |_| {
        seen += 1;
        if seen == 3 {
            ControlFlow::Break("stop")
        } else {
            ControlFlow::Continue(())
        }
    })
    .unwrap();
    assert_eq!(r, ControlFlow::Break("stop"));
    assert_eq!(seen, 3);
}

#[test]
fn callback_error_after_three_probes_stops_a_huge_range() {
    let e = eff(&config("10.0.0.0/8", "1-65535", 5, 100.0));
    let mut seen = 0u32;
    let r: ControlFlow<String> = for_each_probe(&e, &binding(40000, 40000), |_| {
        seen += 1;
        if seen == 3 {
            ControlFlow::Break("sink failed".to_string())
        } else {
            ControlFlow::Continue(())
        }
    })
    .unwrap();
    assert_eq!(r, ControlFlow::Break("sink failed".to_string()));
    assert_eq!(seen, 3);
}

#[test]
fn legacy_stream_keeps_retries_and_matches_cookie_formula() {
    // The CLI oracle path supports retries; the runtime plan does not.
    let mut c = config("10.0.0.0/30", "80,443", 5, 100.0);
    c.retries = 1;
    let e = eff(&c);
    let mut n = 0u32;
    let r = for_each_probe(&e, &binding(40000, 40003), |p| {
        assert_eq!(p.ip_me, IP_ME);
        assert_eq!(&p.frame[34..36], &p.port_me.to_be_bytes());
        n += 1;
        ControlFlow::<()>::Continue(())
    })
    .unwrap();
    assert_eq!(r, ControlFlow::Continue(()));
    assert_eq!(n, 32); // 8 targets * (retries+1)^2
}

fn plan_err(c: &ScanConfig, b: AdapterBinding) -> PlanError {
    ReadyPlan::new(eff(c), b).unwrap_err()
}

#[test]
fn plan_rejects_legacy_resume_fields() {
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.resume_index = 3;
    assert!(matches!(
        plan_err(&c, binding(40000, 40000)),
        PlanError::ResumeIndexNotAllowed(3)
    ));
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.resume_count = Some(2);
    assert!(matches!(
        plan_err(&c, binding(40000, 40000)),
        PlanError::ResumeCountNotAllowed(2)
    ));
    // "no limit" spellings stay accepted
    for rc in [None, Some(0)] {
        let mut c = config("10.0.0.0/30", "80", 5, 100.0);
        c.resume_count = rc;
        ReadyPlan::new(eff(&c), binding(40000, 40000)).unwrap();
    }
}

#[test]
fn plan_rejects_unsupported_runtime_settings() {
    let b = || binding(40000, 40000);
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.retries = 1;
    assert!(matches!(
        plan_err(&c, b()),
        PlanError::UnsupportedRetries(1)
    ));
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.shard = rmasscan_core::scan::Shard { one: 1, of: 2 };
    assert!(matches!(
        plan_err(&c, b()),
        PlanError::UnsupportedShard { one: 1, of: 2 }
    ));
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.blackrock_rounds = 15;
    assert!(matches!(
        plan_err(&c, b()),
        PlanError::UnsupportedRounds(15)
    ));
}

#[test]
fn plan_rejects_echo_job_and_bad_source_ports_and_non_tcp_ports() {
    let c = config("10.0.0.0/30", "80", 5, 100.0);
    let echo = validate(&c, Operation::Echo).unwrap();
    assert!(matches!(
        ReadyPlan::new(echo, binding(40000, 40000)),
        Err(PlanError::NotScanOperation(_))
    ));
    let list = validate(&c, Operation::List).unwrap();
    assert!(matches!(
        ReadyPlan::new(list, binding(40000, 40000)),
        Err(PlanError::NotScanOperation(_))
    ));
    for (f, l) in [(0u16, 0u16), (40001, 40000), (40000, 40002), (0, 15)] {
        assert!(
            matches!(
                plan_err(&c, binding(f, l)),
                PlanError::InvalidSourcePorts { .. }
            ),
            "{f}-{l}"
        );
    }
    let mut c = config("10.0.0.0/30", "80", 5, 100.0);
    c.targets.ports_mut().add_range(70000, 70000);
    assert!(matches!(
        plan_err(&c, binding(40000, 40000)),
        PlanError::PortNotTcp(70000)
    ));
}

// ---- batched access: preload / advance_sent_n ----

fn preload_rows(cur: &mut ProbeCursor, n: usize) -> Vec<Row> {
    cur.preload(n).iter().map(row).collect()
}

#[test]
fn preload_then_advance_n_matches_single_steps() {
    let e = eff(&config("10.0.0.0/29", "80,443", 7, 100.0));
    let plan = ReadyPlan::new(e, binding(40000, 40015)).unwrap();
    let want = drain(&mut ProbeCursor::new(&plan, 0).unwrap());
    for chunk in [1usize, 2, 3, 5, 16, 40] {
        let mut cur = ProbeCursor::new(&plan, 0).unwrap();
        let mut got = Vec::new();
        loop {
            let rows = preload_rows(&mut cur, chunk);
            if rows.is_empty() {
                break;
            }
            let k = rows.len();
            got.extend(rows);
            cur.advance_sent_n(k);
        }
        assert_eq!(got, want, "chunk {chunk}");
        assert_eq!(cur.position(), plan.range());
    }
}

#[test]
fn preload_is_capped_by_the_range() {
    let e = eff(&config("10.0.0.0/30", "80", 9, 1.0));
    let plan = ReadyPlan::new(e, binding(40000, 40000)).unwrap();
    let range = plan.range() as usize;
    let mut cur = ProbeCursor::new(&plan, 0).unwrap();
    assert_eq!(cur.preload(range + 100).len(), range);
    assert_eq!(cur.preload(0).len(), 0);
    // the loaded probes are still the front of the cursor
    assert_eq!(cur.current().unwrap().index, 0);
    let mut cur = ProbeCursor::new(&plan, range as u64 - 1).unwrap();
    assert_eq!(cur.preload(8).len(), 1);
    let mut cur = ProbeCursor::new(&plan, range as u64).unwrap();
    assert!(cur.preload(8).is_empty());
}

#[test]
fn advance_n_beyond_loaded_is_rejected_by_debug_assert_and_saturates() {
    let e = eff(&config("10.0.0.0/29", "80,443", 7, 100.0));
    let plan = ReadyPlan::new(e, binding(40000, 40000)).unwrap();
    let mut cur = ProbeCursor::new(&plan, 0).unwrap();
    assert_eq!(cur.preload(3).len(), 3);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cur.advance_sent_n(4)));
    if cfg!(debug_assertions) {
        assert!(r.is_err(), "debug build must reject k > loaded");
    } else {
        assert!(r.is_ok());
        assert_eq!(cur.position(), 3, "release saturates at the loaded count");
    }
}

#[test]
fn position_moves_only_in_advance() {
    let e = eff(&config("10.0.0.0/29", "80,443", 7, 100.0));
    let plan = ReadyPlan::new(e, binding(40000, 40000)).unwrap();
    let mut cur = ProbeCursor::new(&plan, 4).unwrap();
    assert_eq!(cur.preload(5).len(), 5);
    assert_eq!(cur.position(), 4);
    assert_eq!(cur.current().unwrap().index, 4);
    assert_eq!(cur.position(), 4);
    cur.advance_sent_n(0);
    assert_eq!(cur.position(), 4);
    cur.advance_sent_n(2);
    assert_eq!(cur.position(), 6);
    // the rest of the loaded probes is still served, in order, once
    let rows = preload_rows(&mut cur, 5);
    assert_eq!(
        rows.iter().map(|r| r.0).collect::<Vec<_>>(),
        [6, 7, 8, 9, 10]
    );
    assert_eq!(cur.position(), 6);
}

// ---- lookahead: pause, build failure, end of an `--infinite` pass (plan Review Focus 1-3) ----

/// Like `eff` in `tests/native_digests.rs`: IPv4 and IPv6 targets through `MassIp::add_target_string`, seed 42, then `f`.
fn cli_eff(targets: &str, ports: &str, f: impl FnOnce(&mut ScanConfig)) -> EffectiveConfig {
    let mut m = MassIp::new();
    m.add_target_string(targets).unwrap();
    parse_ports(m.ports_mut(), ports).unwrap();
    let mut cfg = ScanConfig {
        targets: m,
        seed: 42,
        ..ScanConfig::default()
    };
    f(&mut cfg);
    eff(&cfg)
}

/// A CLI-plan adapter with one source address `ip` and the source ports `ports` (inclusive).
fn cli_nic(id: &str, ip: u32, ports: (u16, u16)) -> NicBinding {
    NicBinding::from(AdapterBinding {
        interface_id: id.to_string(),
        source_ipv4: ip,
        ..binding(ports.0, ports.1)
    })
}

/// The probes of the cursor one at a time (`preload(1)` + `advance_sent_n(1)`) up to the end of the pass.
fn drain_probes(cur: &mut ProbeCursor) -> Vec<Probe> {
    let mut v = Vec::new();
    while let Some(p) = cur.preload(1).first() {
        v.push(p.clone());
        cur.advance_sent_n(1);
    }
    v
}

/// Review Focus 1: Ctrl-C after any number of confirmed probes, also in the middle of a preloaded batch.
/// `position()` is the index of the first unconfirmed probe, `resume_base()` drops the shard/NIC offset, and a cursor
/// from that base serves the tail from the first probe of that index (the retries of the index go out again, as in C).
/// Batches of 1 and 5 leave pairs in the stream's lookahead while `loaded` is empty; 64 does not.
#[test]
fn pause_at_every_k_resumes_the_exact_suffix() {
    let e = cli_eff("198.18.0.0/27", "80,443", |c| {
        c.retries = 2;
        c.shard = Shard { one: 2, of: 3 };
    });
    let nics = vec![
        cli_nic("test0", 0x0aff_0001, (40000, 40015)),
        cli_nic("test1", 0x0aff_0002, (41000, 41015)),
    ];
    let plan = ReadyPlan::new_cli(e, nics).unwrap();
    assert_eq!(plan.effective_end(1), 192);
    let offset = plan.nic_offset(1);
    assert_eq!(offset, 3);
    let full = drain_probes(&mut plan.cursor_for_nic(1, None).unwrap());
    assert_eq!(full.len(), 96);
    for n in [1usize, 5, 64] {
        for k in 0..=full.len() {
            let mut cur = plan.cursor_for_nic(1, None).unwrap();
            let mut sent = 0;
            while sent < k {
                let got = cur.preload(n).len();
                assert!(
                    got > 0,
                    "batch {n}, pause at {k}: the pass ended after {sent}"
                );
                let step = got.min(k - sent);
                cur.advance_sent_n(step);
                sent += step;
            }
            let index = full.get(k).map_or(192, |p| p.index);
            assert_eq!(cur.position(), index, "batch {n}, pause at {k}: position");
            assert_eq!(
                cur.resume_base(),
                index - offset,
                "batch {n}, pause at {k}: resume_base"
            );
            let first = full
                .iter()
                .position(|p| p.index == index)
                .unwrap_or(full.len());
            let mut resumed = plan.cursor_for_nic(1, Some(cur.resume_base())).unwrap();
            assert_eq!(
                drain_probes(&mut resumed),
                full[first..],
                "batch {n}, pause at {k}: resumed tail"
            );
        }
    }
}

/// `(confirmed, position(), build_error())` after `preload(batch)` + `advance_sent_n(len)` until nothing loads.
fn sent_until_failure(plan: &ReadyPlan, batch: usize) -> (usize, u64, Option<PlanError>) {
    let mut cur = plan.cursor_for_nic(0, None).unwrap();
    let mut sent = 0;
    loop {
        let k = cur.preload(batch).len();
        if k == 0 {
            break;
        }
        cur.advance_sent_n(k);
        sent += k;
    }
    (sent, cur.position(), cur.build_error())
}

/// Review Focus 2: an IPv6 target without `source_ipv6` (and a port without a builder) in the middle of a pass. The
/// scan stops on the same probe, with the same error and position as on the base (the base facts that
/// `native_digests.rs` also pins). The position depends on the batch size: with batch 1 the failure happens in the
/// `preload` after the last `advance_sent_n` and the position stays on the failing index; with batch 64 the
/// `advance_sent_n` after the failure sets it to the next index. The batch sizes are not compared with each other.
#[test]
fn failure_position_matches_base() {
    let one = || vec![cli_nic("test0", IP_ME, (40000, 40000))];
    let e = cli_eff("198.18.0.0/26,2001:db8::10", "80,443", |c| c.seed = 13);
    let plan = ReadyPlan::new_cli(e, one()).unwrap();
    let no_src6 = Some(PlanError::ProbeBuild(Box::new(PlanError::NoSourceIpv6)));
    assert_eq!(
        sent_until_failure(&plan, 1),
        (37, 37, no_src6.clone()),
        "v46_no_src6 preload(1)"
    );
    assert_eq!(
        sent_until_failure(&plan, 64),
        (37, 38, no_src6),
        "v46_no_src6 preload(64)"
    );

    let e = cli_eff("198.18.0.0/26", "80,O:6", |_| {});
    let plan = ReadyPlan::new_cli_without_port_checks(e, one()).unwrap();
    let oproto = Some(PlanError::ProbeBuild(Box::new(PlanError::PortDoesNotFit {
        port_them: 196870,
        port_me: 40000,
    })));
    assert_eq!(
        sent_until_failure(&plan, 1),
        (1, 1, oproto.clone()),
        "bad_oproto preload(1)"
    );
    assert_eq!(
        sent_until_failure(&plan, 64),
        (1, 2, oproto),
        "bad_oproto preload(64)"
    );
}

/// Review Focus 3: `--infinite` at the end of a pass. Confirming one probe at a time, `advance_pass()` refuses while
/// pairs of pass 0 are left in the stream (also in the lookahead while `loaded` is empty) and starts pass 1 only after
/// the last one. Pass 1 has `repeats() == 1` and 256 probes, two per index 0..128; the `infinite/cursor1` digest
/// holds its bytes.
#[test]
fn advance_pass_refused_while_lookahead_holds_pairs() {
    let e = cli_eff("198.18.0.0/26", "80", |c| {
        c.infinite = true;
        c.retries = 1;
        c.max_rate = 102.0;
    });
    let plan = ReadyPlan::new_cli(e, vec![cli_nic("test0", IP_ME, (40000, 40000))]).unwrap();
    assert_eq!(plan.effective_end(0), 128);
    let mut cur = plan.cursor_for_nic(0, None).unwrap();
    for k in 1..=256 {
        assert_eq!(cur.preload(1).len(), 1, "pass 0, probe {k}");
        cur.advance_sent_n(1);
        if k < 256 {
            assert!(
                !cur.advance_pass(),
                "a new pass started after {k} of 256 probes"
            );
            assert_eq!(cur.repeats(), 0);
        }
    }
    assert_eq!(cur.position(), 128);
    assert!(cur.advance_pass(), "the pass after the last probe starts");
    assert_eq!(cur.repeats(), 1);
    let pass1: Vec<u64> = drain_probes(&mut cur).iter().map(|p| p.index).collect();
    assert_eq!(pass1, (0..128).flat_map(|i| [i, i]).collect::<Vec<u64>>());
}

/// Studio plan with a different MAC per target: every IPv4 frame starts with its own target's MAC, all other bytes
/// equal the frame of the same plan without a map.
#[test]
fn mapped_plan_uses_each_targets_own_mac() {
    let c = config("10.0.0.0/26", "80", 7, 100.0);
    let e = eff(&c);
    let map: BTreeMap<u32, [u8; 6]> = (0..64u32)
        .map(|k| {
            let k = k as u8;
            (
                0x0a00_0000 + u32::from(k),
                [2, 0x10 + k, 0x20 ^ k, 0x30 + k, 0x40 ^ k, k],
            )
        })
        .collect();
    let mapped =
        ReadyPlan::with_destinations(e.clone(), binding(40000, 40003), map.clone()).unwrap();
    let plain = ReadyPlan::new(e, binding(40000, 40003)).unwrap();
    let mut a = ProbeCursor::new(&mapped, 0).unwrap();
    let mut b = ProbeCursor::new(&plain, 0).unwrap();
    let pa = a.preload(64).to_vec();
    let pb = b.preload(64).to_vec();
    assert_eq!(pa.len(), 64);
    assert_eq!(pb.len(), 64);
    let mut seen = std::collections::BTreeSet::new();
    for (x, y) in pa.iter().zip(&pb) {
        assert_eq!(x.ip_them, y.ip_them);
        assert_eq!(x.frame[..6], map[&x.ip_them], "{:#x}", x.ip_them);
        assert_eq!(x.frame[6..], y.frame[6..]);
        seen.insert(x.frame[..6].to_vec());
    }
    assert_eq!(seen.len(), 64);
}

/// `with_retries` keeps the checks of the single-MAC and mapped plans, admits retries and walks the sequence of the
/// CLI plan: `(retries + 1)^2` probes per endpoint, each to its own mapped MAC.
#[test]
fn plan_with_retries_follows_the_cli_sequence_with_and_without_a_map() {
    let mut c = config("10.0.0.1-10.0.0.2", "80,443", 5, 100.0);
    let single = eff(&c);
    assert_eq!(
        drain(
            &mut ProbeCursor::new(
                &ReadyPlan::with_retries(single.clone(), binding(40000, 40003), None).unwrap(),
                0
            )
            .unwrap()
        ),
        drain(
            &mut ProbeCursor::new(&ReadyPlan::new(single, binding(40000, 40003)).unwrap(), 0)
                .unwrap()
        )
    );
    c.retries = 2;
    let e = eff(&c);
    let cli = ReadyPlan::new_cli(e.clone(), vec![binding(40000, 40003).into()]).unwrap();
    let want = drain(&mut ProbeCursor::new(&cli, 0).unwrap());
    let plain = ReadyPlan::with_retries(e.clone(), binding(40000, 40003), None).unwrap();
    assert_eq!((plain.range(), plain.effective_end(0)), (4, 12));
    assert_eq!(drain(&mut ProbeCursor::new(&plain, 0).unwrap()), want);
    assert_eq!(want.len(), 4 * 9);

    let map = destination_map();
    let mapped =
        ReadyPlan::with_retries(e.clone(), binding(40000, 40003), Some(map.clone())).unwrap();
    let frames = drain(&mut ProbeCursor::new(&mapped, 0).unwrap());
    assert_eq!(frames.len(), want.len());
    let mut per_endpoint = BTreeMap::new();
    for (a, b) in frames.iter().zip(&want) {
        assert_eq!(&a.5[..6], &map[&a.1]);
        assert_eq!(&a.5[6..], &b.5[6..]);
        // Ethernet 14 + IPv4 20: destination address at 30, destination port at 36.
        let endpoint = (a.5[30..34].to_vec(), a.5[36..38].to_vec());
        *per_endpoint.entry(endpoint).or_insert(0) += 1;
    }
    assert_eq!(per_endpoint.len(), 4);
    assert!(per_endpoint.values().all(|&n| n == 9));

    // The original constructors still refuse retries; the new one still checks the map.
    assert!(matches!(
        ReadyPlan::with_destinations(e.clone(), binding(40000, 40000), map.clone()),
        Err(PlanError::UnsupportedRetries(2))
    ));
    let mut short = map;
    short.remove(&0x0a00_0001);
    assert!(matches!(
        ReadyPlan::with_retries(e, binding(40000, 40000), Some(short)),
        Err(PlanError::DestinationCountMismatch { .. })
    ));
    c.shard = rmasscan_core::scan::Shard { one: 1, of: 2 };
    assert!(matches!(
        ReadyPlan::with_retries(eff(&c), binding(40000, 40000), None),
        Err(PlanError::UnsupportedShard { .. })
    ));
}
