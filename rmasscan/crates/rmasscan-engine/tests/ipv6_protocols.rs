//! Сканы не TCP поверх IPv6 через engine на фиктивном адаптере и `ManualClock` (AGPL-3.0). Только офлайн: ни один кадр
//! не уходит в сеть. Адреса документационные (`2001:db8::/32`).

mod common;

use common::*;
use rmasscan_core::config::{Operation, ScanConfig, validate};
use rmasscan_core::massip::MassIp;
use rmasscan_core::ndp::encode_neighbor_solicitation;
use rmasscan_core::packet::LinkType;
use rmasscan_core::probe::{AdapterBinding, NicBinding, ReadyPlan};
use rmasscan_core::receive::{PortStatus, Reply, ReplyIpv6};
use rmasscan_core::targets::parse_ports;
use rmasscan_engine::fake::{
    FakeAdapter, ManualClock, reply_to_echo6, reply_to_sctp6, reply_to_udp6,
};
use rmasscan_engine::{Outcome, Reason};

const NET: u128 = 0x2001_0db8_0009_0000_0000_0000_0000_0000;
const ME: u128 = 0x2001_0db8_0001_0000_0000_0000_0000_0005;

/// План CLI `ports` на четыре адреса `2001:db8:9::/126` с одним портом источника.
fn plan6(ports: &str) -> ReadyPlan {
    let mut m = MassIp::new();
    m.add_target_string("2001:db8:9::/126").unwrap();
    parse_ports(m.ports_mut(), ports).unwrap();
    let cfg = ScanConfig {
        targets: m,
        seed: SEED,
        max_rate: 100_000.0,
        wait_secs: 1,
        ..ScanConfig::default()
    };
    ReadyPlan::new_cli(
        validate(&cfg, Operation::Scan).unwrap(),
        vec![NicBinding {
            source_ipv6: Some(ME),
            next_hop_mac_ipv6: Some([0x02, 0xaa, 0, 0, 0, 6]),
            ..NicBinding::from(AdapterBinding {
                interface_id: "fake0".into(),
                link_type: LinkType::Ethernet,
                source_ipv4: 0,
                source_mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
                next_hop_mac: [0; 6],
                source_ports: (40000, 40000),
            })
        }],
    )
    .unwrap()
}

/// Скан плана с ответчиком: ответы по адресу и порту, кадры зондов и итог.
fn run(
    plan: &ReadyPlan,
    responder: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> (Vec<Reply>, Vec<Vec<u8>>, Outcome) {
    let clock = ManualClock::new();
    let fake = FakeAdapter::new().with_clock(clock.clone());
    fake.set_responder(responder);
    let h = start_manual(plan, &fake, &clock, no_stall_opts());
    let events = drain_to_finished(&h);
    let outcome = h.join().unwrap();
    assert_eq!(outcome.reason, Reason::Completed);
    let mut replies = all_replies(&events);
    replies.sort_by_key(|r| (r.ip6.map(|a| a.remote), r.remote_port));
    (replies, fake.sent_frames(), outcome)
}

fn last_octet(f: &[u8]) -> u8 {
    f[53]
}

fn reply(host: u8, status: PortStatus, ip_proto: u8, port: u16, local_port: u16) -> Reply {
    Reply {
        remote_ip: 0,
        remote_port: port,
        local_ip: 0,
        local_port,
        status,
        tcp_flags: 0,
        ttl: 64,
        ip_proto,
        mac: None,
        ip6: Some(ReplyIpv6 {
            remote: NET + u128::from(host),
            local: ME,
        }),
    }
}

/// UDP: каждая цель и порт получает ровно свой зонд, ответившие цели дают `open`, протокол 17; повтор датаграммы
/// отсекает дедупликация, молчащие цели записи не дают.
#[test]
fn udp6_scan_reports_open_once_per_answering_target() {
    let p = plan6("U:53,U:59999");
    let (replies, frames, outcome) = run(&p, |f| {
        if last_octet(f) == 3 {
            return vec![];
        }
        vec![reply_to_udp6(f, b"pong").unwrap(); 2]
    });
    assert_eq!(frames, reference_frames(&p, 8));
    let want: Vec<Reply> = (0..3)
        .flat_map(|h| [53, 59999].map(|port| reply(h, PortStatus::Open, 17, port, 40000)))
        .collect();
    assert_eq!(replies, want);
    assert_eq!(outcome.progress.duplicates, 6);
}

/// SCTP: INIT ACK это `open`, ABORT `closed`; ответ с чужим verification tag и молчание записи не дают.
#[test]
fn sctp6_scan_reports_init_ack_open_and_abort_closed() {
    let p = plan6("S:9");
    let (replies, frames, _) = run(&p, |f| {
        let mut f = f.to_vec();
        let chunk = match last_octet(&f) {
            0 => 2,
            1 => 6,
            2 => {
                f[70] ^= 1; // initiate_tag не наш
                2
            }
            _ => return vec![],
        };
        reply_to_sctp6(&f, chunk).into_iter().collect()
    });
    assert_eq!(frames, reference_frames(&p, 4));
    assert_eq!(
        replies,
        [
            reply(0, PortStatus::Open, 132, 9, 40000),
            reply(1, PortStatus::Closed, 132, 9, 40000),
        ]
    );
}

/// ICMPv6 Echo: ответ с нашим `[id|seq]` это `open`, протокол 1, порт 0; повтор и чужой `[id|seq]` записи не дают. NS о
/// нашем адресе посреди скана получает NA: разбор Echo не отнимает ICMPv6 у ответчика соседей.
#[test]
fn echo6_scan_reports_hosts_and_still_answers_neighbor_solicitations() {
    let p = plan6("I:0");
    let (replies, frames, outcome) = run(&p, |f| {
        if f[54] != 128 {
            return vec![];
        }
        let mut out = match last_octet(f) {
            3 => return vec![],
            2 => vec![reply_to_echo6(f, 1).unwrap()],
            _ => vec![reply_to_echo6(f, 0).unwrap(); 2],
        };
        if last_octet(f) == 0 {
            let router = 0xfe80_0000_0000_0000_0000_0000_0000_0001;
            out.push(encode_neighbor_solicitation([0x02, 0xaa, 0, 0, 0, 6], router, ME).to_vec());
        }
        out
    });
    let (probes, other): (Vec<_>, Vec<_>) = frames.into_iter().partition(|f| f[54] == 128);
    assert_eq!(probes, reference_frames(&p, 4));
    assert_eq!(other.len(), 1);
    assert_eq!(
        (other[0][54], &other[0][62..78]),
        (136, &ME.to_be_bytes()[..])
    );
    assert_eq!(replies, [0, 1].map(|h| reply(h, PortStatus::Open, 1, 0, 0)));
    assert_eq!(outcome.progress.duplicates, 2);
}
