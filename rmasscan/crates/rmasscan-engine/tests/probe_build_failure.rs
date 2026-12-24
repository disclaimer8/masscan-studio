//! Probe, который не построился посреди прохода, это отказ запуска, а не его естественный конец (AGPL-3.0).
//! Офлайн. План строится в обход проверки портов, потому что рабочий вход (`new_cli`) такие порты отклоняет.

mod common;

use common::*;
use rmasscan_core::config::{Operation, ScanConfig, validate};
use rmasscan_core::massip::MassIp;
use rmasscan_core::packet::LinkType;
use rmasscan_core::probe::{AdapterBinding, NicBinding, ReadyPlan};
use rmasscan_core::targets::{add_target_string, parse_ports};
use rmasscan_engine::fake::FakeAdapter;
use rmasscan_engine::{FailReason, Reason};

#[test]
fn unbuildable_port_fails_the_run_instead_of_ending_it_naturally() {
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
    parse_ports(m.ports_mut(), "80,I:1").unwrap();
    let cfg = ScanConfig {
        targets: m,
        seed: SEED,
        max_rate: 1_000_000.0,
        wait_secs: 1,
        ..ScanConfig::default()
    };
    let eff = validate(&cfg, Operation::Scan).unwrap();
    let binding = AdapterBinding {
        interface_id: "fake0".into(),
        link_type: LinkType::Ethernet,
        source_ipv4: IP_ME,
        source_mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
        next_hop_mac: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        source_ports: (40000, 40015),
    };
    let plan = ReadyPlan::new_cli_without_port_checks(
        eff.clone(),
        vec![NicBinding::from(binding.clone())],
    )
    .unwrap();
    // Рабочий вход отклоняет тот же план заранее.
    assert!(ReadyPlan::new_cli(eff, vec![NicBinding::from(binding)]).is_err());
    let fake = FakeAdapter::new();
    let h = start_real(&plan, &fake);
    wait_for("outcome", || h.outcome().is_some());
    let (out, _events) = h.join_drain().unwrap();
    let Reason::Failed(FailReason::ProbeBuild(msg)) = out.reason else {
        panic!("expected Failed(ProbeBuild), got {:?}", out.reason);
    };
    assert!(msg.contains("does not fit TCP"), "{msg}");
    // 16 probe (8 адресов x 2 порта): не все ушли
    assert!(out.progress.sent < 16, "sent {}", out.progress.sent);
}

/// Цель IPv6 без `source_ipv6` посреди прохода: возобновление начинается с отказавшего индекса при любом размере
/// пачки адаптера. Каждый индекс это один кадр, поэтому индекс отказа равен числу отправленных кадров.
#[test]
fn checkpoint_stays_on_the_failing_index_for_every_batch_size() {
    let mut m = MassIp::new();
    m.add_target_string("10.0.0.0/19,2001:db8::10").unwrap();
    parse_ports(m.ports_mut(), "80").unwrap();
    let cfg = ScanConfig {
        targets: m,
        seed: SEED,
        max_rate: 10_000_000.0,
        wait_secs: 0,
        ..ScanConfig::default()
    };
    let eff = validate(&cfg, Operation::Scan).unwrap();
    let binding = AdapterBinding {
        interface_id: "fake0".into(),
        link_type: LinkType::Ethernet,
        source_ipv4: IP_ME,
        source_mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
        next_hop_mac: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
        source_ports: (40000, 40015),
    };
    let plan = ReadyPlan::new_cli(eff, vec![NicBinding::from(binding)]).unwrap();
    let mut seen = Vec::new();
    for max_batch in [1, 64] {
        let fake = FakeAdapter::new();
        fake.set_max_batch(max_batch);
        let h = start_real(&plan, &fake);
        wait_for("outcome", || h.outcome().is_some());
        let (out, _events) = h.join_drain().unwrap();
        assert!(
            matches!(out.reason, Reason::Failed(FailReason::ProbeBuild(_))),
            "{:?}",
            out.reason
        );
        assert_eq!(
            out.progress.next_index, out.progress.sent,
            "max_batch {max_batch}"
        );
        if max_batch > 1 {
            assert!(fake.batch_sizes().iter().any(|&n| n > 1), "no real batch");
        }
        seen.push(out.progress.next_index);
    }
    assert_eq!(seen[0], seen[1]);
    assert!(seen[0] > 0 && seen[0] < plan.range() - 1, "{seen:?}");
}
