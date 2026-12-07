//! RX-парсер и ARP-кодек на враждебном входе (AGPL-3.0, masscan © Robert David
//! Graham). Кадры строятся здесь независимо от парсера (своя сумма RFC 1071),
//! cookie берётся из `syn_cookie_ipv4` и из `ProbeCursor`.

use proptest::prelude::*;
use rmasscan_core::arp::{
    ARP_FRAME_LEN, ArpError, ArpOp, PendingResolve, decode, encode_reply, encode_request,
};
use rmasscan_core::config::{Operation, ScanConfig, validate};
use rmasscan_core::cookie::syn_cookie_ipv4;
use rmasscan_core::massip::MassIp;
use rmasscan_core::packet::{LinkType, TcpSynTemplate};
use rmasscan_core::probe::{AdapterBinding, ProbeCursor, ReadyPlan};
use rmasscan_core::receive::{
    ChecksumPolicy, MAX_FRAME_LEN, ParseError, PortStatus, Unsupported, link_type_from_dlt,
    parse_reply, parse_reply_with,
};
use rmasscan_core::targets::{add_target_string, parse_ports};

const IP_ME: u32 = 0x0aff_0001;
const IP_THEM: u32 = 0x0a00_0005;
const PORT_THEM: u16 = 80;
const FIRST: u16 = 40000;
const LAST: u16 = 40015;
const PORT_ME: u16 = 40007;
const SEED: u64 = 0x1234_5678_9abc;
const MAC_ME: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const MAC_NH: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

fn plan_for(link: LinkType) -> ReadyPlan {
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
    parse_ports(m.ports_mut(), "80,443").unwrap();
    let cfg = ScanConfig {
        targets: m,
        seed: SEED,
        max_rate: 100.0,
        ..ScanConfig::default()
    };
    let eff = validate(&cfg, Operation::Scan).unwrap();
    ReadyPlan::new(
        eff,
        AdapterBinding {
            interface_id: "t0".into(),
            link_type: link,
            source_ipv4: IP_ME,
            source_mac: MAC_ME,
            next_hop_mac: MAC_NH,
            source_ports: (FIRST, LAST),
        },
    )
    .unwrap()
}

fn cookie(ip_them: u32, port_them: u16, ip_me: u32, port_me: u16) -> u32 {
    syn_cookie_ipv4(
        ip_them,
        u32::from(port_them),
        ip_me,
        u32::from(port_me),
        SEED,
    ) as u32
}

fn rfc1071(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let all: Vec<u8> = parts.concat();
    for c in all.chunks(2) {
        sum += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Описание входящего кадра; поля можно портить до сборки.
#[derive(Clone)]
struct Spec {
    ip_them: u32,
    port_them: u16,
    ip_me: u32,
    port_me: u16,
    ack: u32,
    flags: u8,
    proto: u8,
    ttl: u8,
    ip_options: Vec<u8>,
    tcp_options: Vec<u8>,
}

impl Spec {
    fn synack() -> Spec {
        Spec {
            ip_them: IP_THEM,
            port_them: PORT_THEM,
            ip_me: IP_ME,
            port_me: PORT_ME,
            ack: cookie(IP_THEM, PORT_THEM, IP_ME, PORT_ME).wrapping_add(1),
            flags: 0x12,
            proto: 6,
            ttl: 57,
            ip_options: vec![],
            tcp_options: vec![],
        }
    }
    fn with_flags(mut self, f: u8) -> Spec {
        self.flags = f;
        self
    }

    /// IP + TCP без канального заголовка, с верными суммами.
    fn ip_packet(&self) -> Vec<u8> {
        let ihl = 5 + self.ip_options.len() / 4;
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&self.port_them.to_be_bytes());
        tcp[2..4].copy_from_slice(&self.port_me.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x0badf00du32.to_be_bytes());
        tcp[8..12].copy_from_slice(&self.ack.to_be_bytes());
        tcp[12] = ((5 + self.tcp_options.len() / 4) as u8) << 4;
        tcp[13] = self.flags;
        tcp[14..16].copy_from_slice(&1024u16.to_be_bytes());
        tcp.extend_from_slice(&self.tcp_options);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x40 | ihl as u8;
        ip[2..4].copy_from_slice(&((ihl * 4 + tcp.len()) as u16).to_be_bytes());
        ip[8] = self.ttl;
        ip[9] = self.proto;
        ip[12..16].copy_from_slice(&self.ip_them.to_be_bytes());
        ip[16..20].copy_from_slice(&self.ip_me.to_be_bytes());
        ip.extend_from_slice(&self.ip_options);
        let x = rfc1071(&[&ip]);
        ip[10..12].copy_from_slice(&x.to_be_bytes());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&self.ip_them.to_be_bytes());
        pseudo.extend_from_slice(&self.ip_me.to_be_bytes());
        pseudo.extend_from_slice(&[0, self.proto]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        let x = rfc1071(&[&pseudo, &tcp]);
        tcp[16..18].copy_from_slice(&x.to_be_bytes());
        ip.extend_from_slice(&tcp);
        ip
    }

    fn frame(&self, link: LinkType) -> Vec<u8> {
        wrap(link, &self.ip_packet())
    }
}

fn wrap(link: LinkType, ip: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    match link {
        LinkType::Ethernet => {
            f.extend_from_slice(&MAC_ME);
            f.extend_from_slice(&MAC_NH);
            f.extend_from_slice(&[0x08, 0x00]);
        }
        LinkType::Null => f.extend_from_slice(&2u32.to_ne_bytes()),
        LinkType::Raw => {}
    }
    f.extend_from_slice(ip);
    f
}

const LINKS: [LinkType; 3] = [LinkType::Ethernet, LinkType::Null, LinkType::Raw];

/// Смещение IP-заголовка в кадре.
fn ip_off(link: LinkType) -> usize {
    match link {
        LinkType::Ethernet => 14,
        LinkType::Null => 4,
        LinkType::Raw => 0,
    }
}

fn parse(f: &[u8], link: LinkType) -> Result<Option<rmasscan_core::receive::Reply>, ParseError> {
    parse_reply(f, link, &plan_for(link))
}

// ---------- RED: приём и отказ ----------

#[test]
fn synack_is_open_on_every_link_type() {
    for link in LINKS {
        let r = parse(&Spec::synack().frame(link), link).unwrap().unwrap();
        assert_eq!(r.status, PortStatus::Open, "{link:?}");
        assert_eq!(
            (r.remote_ip, r.remote_port, r.local_ip, r.local_port),
            (IP_THEM, PORT_THEM, IP_ME, PORT_ME)
        );
        assert_eq!((r.tcp_flags, r.ttl), (0x12, 57));
    }
}

#[test]
fn rst_with_valid_cookie_is_closed() {
    // main.c:1054: любой RST, cookie сверяется с ackno.
    for flags in [0x14u8, 0x04, 0x16, 0x17] {
        let r = parse(
            &Spec::synack().with_flags(flags).frame(LinkType::Ethernet),
            LinkType::Ethernet,
        )
        .unwrap()
        .unwrap();
        assert_eq!(r.status, PortStatus::Closed, "flags {flags:#x}");
        assert_eq!(r.tcp_flags, flags);
    }
}

#[test]
fn rst_without_matching_ackno_is_not_a_reply() {
    // RST без ACK несёт ackno 0: cookie не совпадает (main.c:1059).
    let mut s = Spec::synack().with_flags(0x04);
    s.ack = 0;
    assert_eq!(
        parse(&s.frame(LinkType::Ethernet), LinkType::Ethernet),
        Ok(None)
    );
}

#[test]
fn wrong_ack_wrong_tuple_wrong_destination_yield_none() {
    let base = Spec::synack();
    let mut cases: Vec<(&str, Spec)> = Vec::new();
    for (name, d) in [
        ("ack=cookie+2", 2u32),
        ("ack=cookie-1", u32::MAX),
        ("ack=cookie", 0),
        ("ack=cookie+2^31", 0x8000_0000),
    ] {
        let mut s = base.clone();
        s.ack = cookie(IP_THEM, PORT_THEM, IP_ME, PORT_ME).wrapping_add(d);
        cases.push((name, s));
    }
    let mut s = base.clone();
    s.ip_them ^= 1;
    cases.push(("other remote ip (cookie for original)", s));
    let mut s = base.clone();
    s.port_them = 81;
    cases.push(("other remote port", s));
    let mut s = base.clone();
    s.port_me = PORT_ME - 1;
    cases.push(("other local port in range (cookie for original)", s));
    let mut s = base.clone();
    s.ip_me = IP_ME + 1;
    cases.push(("other local ip", s));
    for (port, name) in [
        (FIRST - 1, "below range"),
        (LAST + 1, "above range"),
        (0, "port 0"),
    ] {
        let mut s = base.clone();
        s.port_me = port;
        s.ack = cookie(IP_THEM, PORT_THEM, IP_ME, port).wrapping_add(1);
        cases.push((name, s));
    }
    // ack=cookie без +1 это as is в `cases` с d=0: все должны быть None.
    for (name, s) in cases {
        assert_eq!(
            parse(&s.frame(LinkType::Ethernet), LinkType::Ethernet),
            Ok(None),
            "{name}"
        );
    }
}

#[test]
fn range_edges_are_inclusive() {
    for port in [FIRST, LAST] {
        let mut s = Spec::synack();
        s.port_me = port;
        s.ack = cookie(IP_THEM, PORT_THEM, IP_ME, port).wrapping_add(1);
        assert!(
            parse(&s.frame(LinkType::Raw), LinkType::Raw)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn non_synack_non_rst_flags_yield_none() {
    for flags in [
        0x00u8,
        0x01,
        0x02,
        0x10,
        0x11,
        0x18,
        0x29,
        0x3f & !0x04 & !0x12,
    ] {
        let f = Spec::synack().with_flags(flags).frame(LinkType::Ethernet);
        assert_eq!(parse(&f, LinkType::Ethernet), Ok(None), "flags {flags:#x}");
    }
}

#[test]
fn own_transmitted_syn_yields_none() {
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
    parse_ports(m.ports_mut(), "80").unwrap();
    for link in LINKS {
        let plan = plan_for(link);
        let tmpl = TcpSynTemplate::new(MAC_ME, MAC_NH, link);
        let seq = cookie(IP_THEM, 80, IP_ME, PORT_ME);
        let mut f = Vec::new();
        tmpl.build_syn(IP_THEM, 80, IP_ME, PORT_ME, seq, &mut f);
        assert_eq!(parse_reply(&f, link, &plan), Ok(None), "{link:?}");
    }
}

#[test]
fn udp_icmp_and_other_protocols_yield_none() {
    for proto in [17u8, 1, 132, 2, 0, 255] {
        let mut s = Spec::synack();
        s.proto = proto;
        for link in LINKS {
            assert_eq!(parse(&s.frame(link), link), Ok(None), "proto {proto}");
        }
    }
}

#[test]
fn arp_and_ipv6_ethertype_yield_none() {
    for et in [[0x08u8, 0x06], [0x86, 0xdd], [0x88, 0x47], [0x05, 0xdc]] {
        let mut f = Spec::synack().frame(LinkType::Ethernet);
        f[12..14].copy_from_slice(&et);
        assert_eq!(parse(&f, LinkType::Ethernet), Ok(None));
    }
    // RAW и NULL с IPv6.
    let mut f = Spec::synack().frame(LinkType::Raw);
    f[0] = 0x60;
    assert_eq!(parse(&f, LinkType::Raw), Ok(None));
    let mut f = vec![0x1c, 0, 0, 0];
    f.extend_from_slice(&[0u8; 40]);
    assert_eq!(parse(&f, LinkType::Null), Ok(None));
}

#[test]
fn real_probe_from_cursor_is_answered_by_matching_synack() {
    let plan = plan_for(LinkType::Ethernet);
    let mut cur = ProbeCursor::new(&plan, 0).unwrap();
    let mut seen = 0;
    while let Some(p) = cur.current() {
        let p = p.clone();
        // Собственный SYN не ответ.
        assert_eq!(parse_reply(&p.frame, LinkType::Ethernet, &plan), Ok(None));
        let s = Spec {
            ip_them: p.ip_them,
            port_them: p.port_them,
            ip_me: p.ip_me,
            port_me: p.port_me,
            ack: p.seqno.wrapping_add(1),
            ..Spec::synack()
        };
        let r = parse_reply(&s.frame(LinkType::Ethernet), LinkType::Ethernet, &plan)
            .unwrap()
            .unwrap();
        assert_eq!(
            (r.remote_ip, r.remote_port, r.local_port),
            (p.ip_them, p.port_them, p.port_me)
        );
        assert_eq!(r.status, PortStatus::Open);
        // seqno, а не seqno+2.
        let bad = Spec {
            ack: p.seqno.wrapping_add(2),
            ..s
        };
        assert_eq!(
            parse_reply(&bad.frame(LinkType::Ethernet), LinkType::Ethernet, &plan),
            Ok(None)
        );
        cur.advance_sent();
        seen += 1;
    }
    assert_eq!(seen, plan.range());
}

/// `--adapter-ip A-B` (main.c:829 `is_my_ip` по диапазону): ответ принимается на любой адрес диапазона источника
/// плана, и только на него.
#[test]
fn replies_to_any_address_of_the_source_range_are_accepted() {
    use rmasscan_core::probe::NicBinding;
    const FIRST_IP: u32 = 0xc612_0010; // 198.18.0.16
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
    parse_ports(m.ports_mut(), "80").unwrap();
    let cfg = ScanConfig {
        targets: m,
        seed: SEED,
        ..ScanConfig::default()
    };
    let eff = validate(&cfg, Operation::Scan).unwrap();
    let plan = ReadyPlan::new_cli(
        eff,
        vec![NicBinding {
            binding: AdapterBinding {
                interface_id: "t0".into(),
                link_type: LinkType::Ethernet,
                source_ipv4: FIRST_IP,
                source_mac: MAC_ME,
                next_hop_mac: MAC_NH,
                source_ports: (FIRST, LAST),
            },
            source_ipv4_last: FIRST_IP + 3,
            legacy_c_17_port_mask: false,
            source_ipv6: None,
            next_hop_mac_ipv6: None,
            vlan_id: None,
        }],
    )
    .unwrap();
    let reply_to = |ip_me: u32| {
        let s = Spec {
            ip_me,
            ack: cookie(IP_THEM, PORT_THEM, ip_me, PORT_ME).wrapping_add(1),
            ..Spec::synack()
        };
        parse_reply(&s.frame(LinkType::Ethernet), LinkType::Ethernet, &plan).unwrap()
    };
    for ip in FIRST_IP..=FIRST_IP + 3 {
        assert_eq!(reply_to(ip).map(|r| r.local_ip), Some(ip), "{ip:#x}");
    }
    assert_eq!(reply_to(FIRST_IP - 1), None);
    assert_eq!(reply_to(FIRST_IP + 4), None);
}

// ---------- RED: враждебные длины ----------

#[test]
fn every_strict_prefix_of_a_valid_frame_is_an_error_not_a_panic() {
    for link in LINKS {
        for flags in [0x12u8, 0x14] {
            let f = Spec::synack().with_flags(flags).frame(link);
            assert!(parse(&f, link).unwrap().is_some());
            for n in 0..f.len() {
                assert!(parse(&f[..n], link).is_err(), "{link:?} prefix {n}");
            }
        }
    }
}

#[test]
fn every_strict_prefix_with_options_is_an_error() {
    let mut s = Spec::synack();
    s.ip_options = vec![1, 1, 1, 0];
    s.tcp_options = vec![2, 4, 5, 0xb4];
    for link in LINKS {
        let f = s.frame(link);
        assert!(parse(&f, link).unwrap().is_some());
        for n in 0..f.len() {
            assert!(parse(&f[..n], link).is_err(), "{link:?} prefix {n}");
        }
    }
}

#[test]
fn ethernet_padding_after_total_length_is_ignored() {
    let mut f = Spec::synack().frame(LinkType::Ethernet);
    f.resize(60, 0xaa);
    assert!(parse(&f, LinkType::Ethernet).unwrap().is_some());
}

#[test]
fn frame_longer_than_1514_is_rejected() {
    let mut f = Spec::synack().frame(LinkType::Ethernet);
    f.resize(MAX_FRAME_LEN + 1, 0);
    assert_eq!(
        parse(&f, LinkType::Ethernet),
        Err(ParseError::FrameTooLong(MAX_FRAME_LEN + 1))
    );
    f.truncate(MAX_FRAME_LEN);
    assert!(parse(&f, LinkType::Ethernet).unwrap().is_some());
}

#[test]
fn bad_ihl_never_panics_and_small_ihl_is_rejected() {
    for ihl in 0u8..=15 {
        for link in LINKS {
            let mut f = Spec::synack().frame(link);
            let o = ip_off(link);
            f[o] = 0x40 | ihl;
            let r = parse(&f, link);
            match ihl {
                0..=4 => assert_eq!(r, Err(ParseError::BadIpv4HeaderLength(ihl))),
                5 => assert!(r.unwrap().is_some()),
                // IHL больше фактического заголовка: TCP съезжает, но не паника.
                _ => {
                    let _ = r;
                }
            }
        }
    }
}

#[test]
fn ipv4_options_within_ihl_are_skipped() {
    let mut s = Spec::synack();
    s.ip_options = vec![0x94, 0x04, 0, 0, 1, 1, 1, 0];
    for link in LINKS {
        assert!(parse(&s.frame(link), link).unwrap().is_some());
    }
}

#[test]
fn total_length_below_header_or_beyond_frame_is_rejected() {
    for link in LINKS {
        let f0 = Spec::synack().frame(link);
        let o = ip_off(link);
        for total in [0u16, 1, 19, 20, 21, 39, 40, 58, 65535] {
            let mut f = f0.clone();
            f[o + 2..o + 4].copy_from_slice(&total.to_be_bytes());
            let r = parse(&f, link);
            if total == 40 {
                assert!(r.unwrap().is_some());
            } else if total < 20 {
                assert!(
                    matches!(r, Err(ParseError::TotalLengthBelowHeader { .. })),
                    "{total}"
                );
            } else if total > 40 {
                assert!(
                    matches!(r, Err(ParseError::TotalLengthBeyondFrame { .. })),
                    "{total}"
                );
            } else {
                // 20..39: влезает только часть TCP
                assert!(matches!(r, Err(ParseError::Truncated(_))), "{total}: {r:?}");
            }
        }
    }
}

#[test]
fn bad_tcp_data_offset_is_rejected_without_oob() {
    for link in LINKS {
        let o = ip_off(link) + 20;
        for off in 0u8..=15 {
            let mut f = Spec::synack().frame(link);
            f[o + 12] = off << 4 | (f[o + 12] & 0x0f);
            let r = parse(&f, link);
            match off {
                0..=4 => assert_eq!(r, Err(ParseError::BadTcpDataOffset(off))),
                // Заявлены опции, которых нет в сегменте (checksum тоже не сойдётся).
                6..=15 => assert!(matches!(r, Err(ParseError::Truncated(_))), "{off}: {r:?}"),
                _ => {}
            }
        }
    }
}

#[test]
fn tcp_options_with_matching_data_offset_are_accepted() {
    let mut s = Spec::synack();
    s.tcp_options = vec![2, 4, 5, 0xb4, 1, 1, 1, 0];
    for link in LINKS {
        assert!(parse(&s.frame(link), link).unwrap().is_some());
    }
}

#[test]
fn ipv4_fragments_are_rejected() {
    for (name, v) in [
        ("MF", 0x2000u16),
        ("offset 1", 0x0001),
        ("offset max", 0x1fff),
        ("MF+offset", 0x2005),
    ] {
        let mut f = Spec::synack().frame(LinkType::Ethernet);
        f[14 + 6..14 + 8].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            parse(&f, LinkType::Ethernet),
            Err(ParseError::Fragment),
            "{name}"
        );
    }
    // DF сам по себе фрагментом не является (в C маска 0x3FFF).
    let mut f = Spec::synack().frame(LinkType::Ethernet);
    f[14 + 6..14 + 8].copy_from_slice(&0x4000u16.to_be_bytes());
    let plan = plan_for(LinkType::Ethernet);
    // Сумма заголовка теперь не сходится: смотрим только на фрагментацию.
    let r = parse_reply_with(&f, LinkType::Ethernet, &plan, ChecksumPolicy::TrustHardware);
    assert!(r.unwrap().is_some());
}

#[test]
fn bad_ip_version_is_rejected() {
    for v in [0u8, 1, 3, 5, 6, 15] {
        let mut f = Spec::synack().frame(LinkType::Ethernet);
        f[14] = v << 4 | 5;
        assert_eq!(
            parse(&f, LinkType::Ethernet),
            Err(ParseError::BadIpVersion(v))
        );
    }
}

#[test]
fn vlan_8021q_is_stripped_qinq_is_not() {
    // Тег 802.1Q перед настоящим IPv4 снимается, как `parse_vlan` у C: тот же ответ, что без тега.
    let inner = Spec::synack().frame(LinkType::Ethernet);
    let want = parse(&inner, LinkType::Ethernet);
    let mut tagged = inner[..12].to_vec();
    tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x05]); // TPID + TCI
    tagged.extend_from_slice(&inner[12..]); // ethertype 0800 + IP
    assert_eq!(parse(&tagged, LinkType::Ethernet), want);
    // Вложенный второй тег снимается тем же циклом.
    let mut nested = inner[..12].to_vec();
    nested.extend_from_slice(&[0x81, 0x00, 0x00, 0x05, 0x81, 0x00, 0x00, 0x07]);
    nested.extend_from_slice(&inner[12..]);
    assert_eq!(parse(&nested, LinkType::Ethernet), want);
    // QinQ TPID не снимаются.
    for tpid in [[0x88u8, 0xa8], [0x91, 0x00]] {
        let mut f = inner[..12].to_vec();
        f.extend_from_slice(&tpid);
        f.extend_from_slice(&[0x00, 0x05]); // TCI
        f.extend_from_slice(&inner[12..]); // ethertype 0800 + IP
        assert_eq!(
            parse(&f, LinkType::Ethernet),
            Err(ParseError::Unsupported(Unsupported::Vlan))
        );
    }
    // Кадр, где дальше заголовка тега нет тела.
    let mut short = vec![0u8; 14];
    short[12..14].copy_from_slice(&[0x81, 0x00]);
    assert_eq!(
        parse(&short, LinkType::Ethernet),
        Err(ParseError::Truncated("vlan header"))
    );
}

#[test]
fn unknown_link_types_and_families() {
    assert_eq!(link_type_from_dlt(0), Ok(LinkType::Null));
    assert_eq!(link_type_from_dlt(1), Ok(LinkType::Ethernet));
    assert_eq!(link_type_from_dlt(12), Ok(LinkType::Raw));
    for dlt in [2u32, 113, 127, 119, 0x69, 228, u32::MAX] {
        assert_eq!(
            link_type_from_dlt(dlt),
            Err(ParseError::UnsupportedLinkType(dlt))
        );
    }
    let mut f = vec![0x55, 0x66, 0x77, 0x88];
    f.extend_from_slice(&Spec::synack().ip_packet());
    assert_eq!(
        parse(&f, LinkType::Null),
        Err(ParseError::UnknownNullFamily(0x5566_7788))
    );
    // Оба порядка байт AF_INET принимаются.
    let mut f = vec![0x02, 0, 0, 0];
    f.extend_from_slice(&Spec::synack().ip_packet());
    assert!(parse(&f, LinkType::Null).unwrap().is_some());
    f[0..4].copy_from_slice(&[0, 0, 0, 2]);
    assert!(parse(&f, LinkType::Null).unwrap().is_some());
    for link in LINKS {
        assert!(parse(&[], link).is_err());
    }
}

// ---------- checksum policy ----------

#[test]
fn checksums_are_verified_by_default_and_policy_is_explicit() {
    for link in LINKS {
        let plan = plan_for(link);
        let o = ip_off(link);
        let good = Spec::synack().frame(link);

        let mut bad_ip = good.clone();
        bad_ip[o + 8] ^= 0x01; // ttl без пересчёта суммы
        assert_eq!(
            parse_reply(&bad_ip, link, &plan),
            Err(ParseError::BadIpChecksum)
        );
        assert_eq!(
            parse_reply_with(&bad_ip, link, &plan, ChecksumPolicy::Verify),
            Err(ParseError::BadIpChecksum)
        );
        assert!(
            parse_reply_with(&bad_ip, link, &plan, ChecksumPolicy::TrustHardware)
                .unwrap()
                .is_some()
        );

        let mut bad_tcp = good.clone();
        bad_tcp[o + 20 + 14] ^= 0x40; // window
        assert_eq!(
            parse_reply(&bad_tcp, link, &plan),
            Err(ParseError::BadTcpChecksum)
        );
        assert!(
            parse_reply_with(&bad_tcp, link, &plan, ChecksumPolicy::TrustHardware)
                .unwrap()
                .is_some()
        );

        // Cookie проверяется при любой политике.
        let mut wrong = Spec::synack();
        wrong.ack = wrong.ack.wrapping_add(7);
        assert_eq!(
            parse_reply_with(
                &wrong.frame(link),
                link,
                &plan,
                ChecksumPolicy::TrustHardware
            ),
            Ok(None)
        );
        assert_eq!(ChecksumPolicy::default(), ChecksumPolicy::Verify);
    }
}

#[test]
fn bad_checksum_on_a_foreign_packet_is_not_an_error() {
    // Суммы проверяются только после совпадения cookie.
    let mut f = Spec::synack().frame(LinkType::Ethernet);
    f[14 + 20 + 8] ^= 0xff; // ackno
    f[14 + 10] ^= 0xff;
    assert_eq!(parse(&f, LinkType::Ethernet), Ok(None));
}

// ---------- property tests ----------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1600), li in 0usize..3) {
        let link = LINKS[li];
        let plan = plan_for(link);
        for pol in [ChecksumPolicy::Verify, ChecksumPolicy::TrustHardware] {
            let _ = parse_reply_with(&bytes, link, &plan, pol);
        }
    }

    /// Случайные заголовки за валидным Ethernet/IPv4 префиксом: добираются
    /// до TCP-разбора, где живёт большая часть арифметики длин.
    #[test]
    fn random_headers_behind_valid_prefix_never_panic(
        ip in proptest::collection::vec(any::<u8>(), 20..=60),
        tcp in proptest::collection::vec(any::<u8>(), 0..=80),
        ihl in 0u8..16, doff in 0u8..16, total in any::<u16>(), li in 0usize..3,
        fix_total in any::<bool>(), proto6 in any::<bool>(),
    ) {
        let link = LINKS[li];
        let plan = plan_for(link);
        let mut ip = ip;
        ip[0] = 0x40 | ihl;
        if proto6 { ip[9] = 6; }
        ip[6] &= 0x40; ip[7] = 0; // не фрагмент
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        let mut tcp = tcp;
        tcp.resize(tcp.len().max(14), 0);
        tcp[12] = doff << 4;
        let mut packet = ip;
        packet.extend_from_slice(&tcp);
        let t = if fix_total { packet.len() as u16 } else { total };
        packet[2..4].copy_from_slice(&t.to_be_bytes());
        let f = wrap(link, &packet);
        for pol in [ChecksumPolicy::Verify, ChecksumPolicy::TrustHardware] {
            let _ = parse_reply_with(&f, link, &plan, pol);
        }
    }

    /// Любое принятое равно правилу приёма, независимо пересчитанному.
    #[test]
    fn mutated_valid_frames_only_accept_by_rule(
        muts in proptest::collection::vec((0usize..80, any::<u8>()), 0..4),
        cut in 0usize..80, li in 0usize..3,
    ) {
        let link = LINKS[li];
        let plan = plan_for(link);
        let mut f = Spec::synack().frame(link);
        for (i, b) in muts { if let Some(x) = f.get_mut(i) { *x = b; } }
        f.truncate(f.len().saturating_sub(cut % 3));
        if let Ok(Some(r)) = parse_reply_with(&f, link, &plan, ChecksumPolicy::TrustHardware) {
            prop_assert_eq!(r.local_ip, IP_ME);
            prop_assert!((FIRST..=LAST).contains(&r.local_port));
            let o = ip_off(link) + 20;
            let ack = u32::from_be_bytes(f[o + 8..o + 12].try_into().unwrap());
            prop_assert_eq!(ack.wrapping_sub(1), cookie(r.remote_ip, r.remote_port, r.local_ip, r.local_port));
            prop_assert!(r.tcp_flags & 0x12 == 0x12 || r.tcp_flags & 0x04 != 0);
        }
    }
}

// ---------- ARP ----------

const A_IP_ME: u32 = 0xc0a8_0102;
const A_IP_GW: u32 = 0xc0a8_0101;
const GW_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

#[test]
fn arp_request_has_the_c_layout() {
    // stack-arpv4.c:121-160, 60 байт с нулевым дополнением.
    let f = encode_request(MAC_ME, A_IP_ME, A_IP_GW);
    let mut want = vec![0xffu8; 6];
    want.extend_from_slice(&MAC_ME);
    want.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
    want.extend_from_slice(&MAC_ME);
    want.extend_from_slice(&A_IP_ME.to_be_bytes());
    want.extend_from_slice(&[0; 6]);
    want.extend_from_slice(&A_IP_GW.to_be_bytes());
    want.resize(60, 0);
    assert_eq!(f.to_vec(), want);
    let p = decode(&f).unwrap();
    assert_eq!(
        (p.op, p.sender_mac, p.sender_ip, p.target_ip),
        (ArpOp::Request, MAC_ME, A_IP_ME, A_IP_GW)
    );
}

#[test]
fn arp_reply_round_trips_and_resolves() {
    let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
    assert_eq!(
        pend.request_frame(),
        encode_request(MAC_ME, A_IP_ME, A_IP_GW)
    );
    let reply = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME);
    let p = decode(&reply).unwrap();
    assert_eq!(
        (
            p.op,
            p.eth_src,
            p.sender_mac,
            p.sender_ip,
            p.target_mac,
            p.target_ip
        ),
        (ArpOp::Reply, GW_MAC, GW_MAC, A_IP_GW, MAC_ME, A_IP_ME)
    );
    assert_eq!(pend.offer(&reply), Some(GW_MAC));
    assert_eq!(pend.resolved(), Some(GW_MAC));
}

#[test]
fn unsuitable_arp_replies_do_not_resolve() {
    let other_mac = [0x02, 1, 2, 3, 4, 5];
    let mut bad: Vec<(&str, Vec<u8>)> = vec![
        (
            "other sender ip",
            encode_reply(GW_MAC, A_IP_GW + 1, MAC_ME, A_IP_ME).to_vec(),
        ),
        (
            "addressed to other ip",
            encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME + 1).to_vec(),
        ),
        (
            "addressed to other mac",
            encode_reply(GW_MAC, A_IP_GW, other_mac, A_IP_ME).to_vec(),
        ),
        (
            "request, not reply",
            encode_request(GW_MAC, A_IP_GW, A_IP_ME).to_vec(),
        ),
        (
            "multicast sender mac",
            encode_reply([0x01, 0, 0x5e, 0, 0, 1], A_IP_GW, MAC_ME, A_IP_ME).to_vec(),
        ),
        (
            "zero sender mac",
            encode_reply([0; 6], A_IP_GW, MAC_ME, A_IP_ME).to_vec(),
        ),
    ];
    let mut spoof = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME).to_vec();
    spoof[6..12].copy_from_slice(&other_mac); // ethernet src != arp sender
    bad.push(("ethernet source differs", spoof));
    for (field, off, val) in [
        ("hw type", 14usize, 6u8),
        ("proto type", 16, 0x86),
        ("hlen", 18, 8),
        ("plen", 19, 16),
        ("opcode", 21, 9),
    ] {
        let mut f = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME).to_vec();
        f[off + usize::from(field == "hw type")] ^= val; // hw type: low byte at 15
        bad.push((field, f));
    }
    let mut vlan = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME).to_vec();
    vlan[12..14].copy_from_slice(&[0x81, 0x00]);
    bad.push(("vlan", vlan));
    let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
    for (name, f) in &bad {
        assert_eq!(pend.offer(f), None, "{name}");
        assert_eq!(pend.resolved(), None, "{name}");
    }
    // Подходящий после мусора всё ещё принимается.
    assert_eq!(
        pend.offer(&encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME)),
        Some(GW_MAC)
    );
    // Второй подходящий ответ с другим MAC не перезаписывает.
    let usurper = [0x02, 9, 9, 9, 9, 9];
    assert_eq!(
        pend.offer(&encode_reply(usurper, A_IP_GW, MAC_ME, A_IP_ME)),
        Some(GW_MAC)
    );
}

#[test]
fn arp_fixed_field_errors_are_typed() {
    let good = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME);
    let mut f = good;
    f[15] = 6;
    assert_eq!(decode(&f), Err(ArpError::BadHardwareType(6)));
    let mut f = good;
    f[16] = 0x86;
    assert_eq!(decode(&f), Err(ArpError::BadProtocolType(0x8600)));
    // C пропускает одну неверную длину (&&); здесь нет.
    let mut f = good;
    f[18] = 8;
    assert_eq!(decode(&f), Err(ArpError::BadLengths { hw: 8, proto: 4 }));
    let mut f = good;
    f[19] = 16;
    assert_eq!(decode(&f), Err(ArpError::BadLengths { hw: 6, proto: 16 }));
    let mut f = good;
    f[21] = 3;
    assert_eq!(decode(&f), Err(ArpError::BadOpcode(3)));
    let mut f = good;
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    assert_eq!(decode(&f), Err(ArpError::NotArp(0x0800)));
    let mut f = good;
    f[12..14].copy_from_slice(&[0x81, 0x00]);
    // Подменённый EtherType без вставленного тега: внутренний тип читается из заголовка ARP.
    assert_eq!(decode(&f), Err(ArpError::NotArp(0x0800)));
    // Настоящий тег 802.1Q снимается: тот же разобранный ответ и разрешение.
    let mut tagged = good[..12].to_vec();
    tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x2a]);
    tagged.extend_from_slice(&good[12..42]);
    assert_eq!(decode(&tagged), decode(&good));
    let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
    assert_eq!(pend.offer(&tagged), Some(GW_MAC));
    // QinQ не снимается.
    let mut f = good;
    f[12..14].copy_from_slice(&[0x88, 0xa8]);
    assert_eq!(decode(&f), Err(ArpError::Vlan));
}

#[test]
fn every_truncated_arp_prefix_is_an_error() {
    let f = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME);
    assert_eq!(f.len(), ARP_FRAME_LEN);
    for n in 0..42 {
        assert!(decode(&f[..n]).is_err(), "prefix {n}");
        let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
        assert_eq!(pend.offer(&f[..n]), None);
    }
    assert!(decode(&f[..42]).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]
    #[test]
    fn arbitrary_arp_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..120)) {
        let _ = decode(&bytes);
        let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
        let _ = pend.offer(&bytes);
    }

    #[test]
    fn arp_mutations_resolve_only_when_tuple_matches(
        muts in proptest::collection::vec((0usize..60, any::<u8>()), 0..4)
    ) {
        let mut f = encode_reply(GW_MAC, A_IP_GW, MAC_ME, A_IP_ME);
        for (i, b) in muts { f[i] = b; }
        let mut pend = PendingResolve::new(MAC_ME, A_IP_ME, A_IP_GW);
        if let Some(mac) = pend.offer(&f) {
            let p = decode(&f).unwrap();
            prop_assert_eq!((p.op, p.sender_ip, p.target_ip, p.target_mac), (ArpOp::Reply, A_IP_GW, A_IP_ME, MAC_ME));
            prop_assert_eq!(mac, p.sender_mac);
        }
    }
}

// ---------- Фильтр по итоговому набору целей текущего задания ----------

fn plan_with(targets: &str, ports: &str, excl_ips: &str, excl_ports: &str) -> ReadyPlan {
    let mut m = MassIp::new();
    add_target_string(m.ipv4_mut(), targets).unwrap();
    parse_ports(m.ports_mut(), ports).unwrap();
    let mut ex = MassIp::new();
    if !excl_ips.is_empty() {
        add_target_string(ex.ipv4_mut(), excl_ips).unwrap();
    }
    if !excl_ports.is_empty() {
        parse_ports(ex.ports_mut(), excl_ports).unwrap();
    }
    let cfg = ScanConfig {
        targets: m,
        excludes: ex,
        seed: SEED,
        max_rate: 100.0,
        ..ScanConfig::default()
    };
    let eff = validate(&cfg, Operation::Scan).unwrap();
    ReadyPlan::new(
        eff,
        AdapterBinding {
            interface_id: "t0".into(),
            link_type: LinkType::Ethernet,
            source_ipv4: IP_ME,
            source_mac: MAC_ME,
            next_hop_mac: MAC_NH,
            source_ports: (FIRST, LAST),
        },
    )
    .unwrap()
}

fn reply_from(
    plan: &ReadyPlan,
    ip: u32,
    port: u16,
    flags: u8,
) -> Result<Option<rmasscan_core::receive::Reply>, ParseError> {
    let mut s = Spec::synack().with_flags(flags);
    s.ip_them = ip;
    s.port_them = port;
    s.ack = cookie(ip, port, IP_ME, PORT_ME).wrapping_add(1);
    parse_reply(&s.frame(LinkType::Ethernet), LinkType::Ethernet, plan)
}

#[test]
fn reject_previous_job_target_with_valid_cookie() {
    // Прошлое задание сканировало 10.0.1.5; текущее только 10.0.0.0/29.
    let plan = plan_for(LinkType::Ethernet);
    assert_eq!(reply_from(&plan, 0x0a00_0105, PORT_THEM, 0x12), Ok(None));
    assert_eq!(reply_from(&plan, 0x0a00_0105, PORT_THEM, 0x04), Ok(None));
}

#[test]
fn reject_previous_job_port_with_valid_cookie() {
    let plan = plan_for(LinkType::Ethernet);
    assert_eq!(reply_from(&plan, IP_THEM, 8080, 0x12), Ok(None));
    assert_eq!(reply_from(&plan, IP_THEM, 8080, 0x04), Ok(None));
}

#[test]
fn reject_excluded_target() {
    let plan = plan_with("10.0.0.0/29", "80,443", "10.0.0.5", "");
    assert_eq!(reply_from(&plan, 0x0a00_0005, 80, 0x12), Ok(None));
    assert!(reply_from(&plan, 0x0a00_0004, 80, 0x12).unwrap().is_some());
    assert!(reply_from(&plan, 0x0a00_0006, 80, 0x12).unwrap().is_some());
}

#[test]
fn reject_excluded_port() {
    let plan = plan_with("10.0.0.0/29", "80,443", "", "443");
    assert_eq!(reply_from(&plan, IP_THEM, 443, 0x12), Ok(None));
    assert!(reply_from(&plan, IP_THEM, 80, 0x12).unwrap().is_some());
}

#[test]
fn target_and_port_range_boundaries_are_inclusive() {
    let plan = plan_with("10.0.0.2-10.0.0.6,10.0.0.20", "80-82,443", "", "");
    for ip in [0x0a00_0002u32, 0x0a00_0006, 0x0a00_0014] {
        for port in [80u16, 82, 443] {
            for flags in [0x12u8, 0x14] {
                assert!(
                    reply_from(&plan, ip, port, flags).unwrap().is_some(),
                    "{ip:#x}:{port}"
                );
            }
        }
    }
    for ip in [
        0x0a00_0001u32,
        0x0a00_0007,
        0x0a00_0013,
        0x0a00_0015,
        0,
        u32::MAX,
    ] {
        assert_eq!(reply_from(&plan, ip, 80, 0x12), Ok(None), "{ip:#x}");
    }
    for port in [0u16, 79, 83, 442, 444, u16::MAX] {
        assert_eq!(
            reply_from(&plan, 0x0a00_0003, port, 0x12),
            Ok(None),
            "{port}"
        );
    }
}

#[test]
fn full_address_space_target_accepts_both_extremes() {
    let plan = plan_with("0.0.0.0/0", "0-65535", "10.0.0.0/8", "");
    assert!(reply_from(&plan, 0, 0, 0x12).unwrap().is_some());
    assert!(
        reply_from(&plan, u32::MAX, u16::MAX, 0x12)
            .unwrap()
            .is_some()
    );
    assert_eq!(reply_from(&plan, 0x0a00_0001, 80, 0x12), Ok(None));
}

// ---------- ICMP Echo (I:0): cookie с port_me = 0 и приём Echo Reply ----------

mod icmp_echo {
    use super::*;
    use rmasscan_core::cookie::icmp_echo_cookie;
    use rmasscan_core::probe::NicBinding;
    use rmasscan_core::receive::Reply;

    const ICMP_SRC_PORT: u16 = 41000;

    fn icmp_plan(link: LinkType, ports: &str) -> ReadyPlan {
        let mut m = MassIp::new();
        add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
        parse_ports(m.ports_mut(), ports).unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        ReadyPlan::new_cli(
            eff,
            vec![NicBinding::from(AdapterBinding {
                interface_id: "t0".into(),
                link_type: link,
                source_ipv4: IP_ME,
                source_mac: MAC_ME,
                next_hop_mac: MAC_NH,
                // --source-port 41000: один порт источника
                source_ports: (ICMP_SRC_PORT, ICMP_SRC_PORT),
            })],
        )
        .unwrap()
    }

    /// IP-пакет ICMP с верными суммами; `[id|seq]`, type и code задаёт вызывающий.
    fn icmp_packet(ip_them: u32, typ: u8, code: u8, idseq: u32, ttl: u8) -> Vec<u8> {
        let mut icmp = vec![typ, code, 0, 0];
        icmp.extend_from_slice(&idseq.to_be_bytes());
        icmp.extend_from_slice(&(8u8..=0x37).collect::<Vec<u8>>());
        let x = rfc1071(&[&icmp]);
        icmp[2..4].copy_from_slice(&x.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        ip[8] = ttl;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&ip_them.to_be_bytes());
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        let x = rfc1071(&[&ip]);
        ip[10..12].copy_from_slice(&x.to_be_bytes());
        ip.extend_from_slice(&icmp);
        ip
    }

    fn reply_to(link: LinkType, plan: &ReadyPlan, ip: &[u8]) -> Result<Option<Reply>, ParseError> {
        parse_reply(&wrap(link, ip), link, plan)
    }

    #[test]
    fn icmp_echo_cookie_uses_zero_source_port() {
        for link in LINKS {
            let plan = icmp_plan(link, "I:0");
            let mut cur = ProbeCursor::new(&plan, 0).unwrap();
            let mut n = 0;
            while let Some(p) = cur.current().cloned() {
                n += 1;
                cur.advance_sent();
                let oi = ip_off(link);
                let ot = oi + 20;
                // кадр: 28 байт IP+ICMP-заголовков и 48 байт паттерна, [id|seq] = cookie с port_me = 0
                assert_eq!(p.frame.len(), oi + 20 + 56);
                assert_eq!(p.port_me, ICMP_SRC_PORT);
                let id_seq = u32::from_be_bytes(p.frame[ot + 4..ot + 8].try_into().unwrap());
                assert_eq!(id_seq, icmp_echo_cookie(p.ip_them, p.ip_me, SEED));
                let zero = syn_cookie_ipv4(p.ip_them, 196_608, p.ip_me, 0, SEED) as u32;
                let with_port =
                    syn_cookie_ipv4(p.ip_them, 196_608, p.ip_me, u32::from(p.port_me), SEED) as u32;
                assert_eq!(id_seq, zero);
                assert_ne!(
                    id_seq, with_port,
                    "порт источника не должен попасть в cookie"
                );
                // seqno потока (с реальным port_me) идёт только в ip_id
                assert_eq!(p.seqno, with_port);
                assert_eq!(
                    u16::from_be_bytes([p.frame[oi + 4], p.frame[oi + 5]]),
                    (p.ip_them ^ 196_608 ^ with_port) as u16
                );
                // приём: Echo Reply с тем же [id|seq]
                let ok = icmp_packet(p.ip_them, 0, 0, id_seq, 57);
                let r = reply_to(link, &plan, &ok).unwrap().unwrap();
                assert_eq!(
                    r,
                    Reply {
                        remote_ip: p.ip_them,
                        remote_port: 0,
                        local_ip: IP_ME,
                        local_port: 0,
                        status: PortStatus::Open,
                        tcp_flags: 0,
                        ttl: 57,
                        ip_proto: 1,
                        mac: None,
                        ip6: None,
                    }
                );
                // неверный cookie (с портом источника) отбрасывается
                let bad = icmp_packet(p.ip_them, 0, 0, with_port, 57);
                assert_eq!(reply_to(link, &plan, &bad), Ok(None), "{link:?}");
            }
            assert_eq!(n, 8, "{link:?}");
        }
    }

    #[test]
    fn icmp_echo_reply_filters() {
        let link = LinkType::Ethernet;
        let plan = icmp_plan(link, "I:0");
        let good = icmp_echo_cookie(IP_THEM, IP_ME, SEED);
        let ok = |ip: &[u8]| reply_to(link, &plan, ip);
        assert!(ok(&icmp_packet(IP_THEM, 0, 0, good, 64)).unwrap().is_some());
        // Echo Request (type 8) и ненулевой code не принимаются
        assert_eq!(ok(&icmp_packet(IP_THEM, 8, 0, good, 64)), Ok(None));
        assert_eq!(ok(&icmp_packet(IP_THEM, 0, 1, good, 64)), Ok(None));
        // cookie другого хоста и чужой seed
        assert_eq!(ok(&icmp_packet(IP_THEM + 1, 0, 0, good, 64)), Ok(None));
        let other_seed = icmp_echo_cookie(IP_THEM, IP_ME, SEED + 1);
        assert_eq!(ok(&icmp_packet(IP_THEM, 0, 0, other_seed, 64)), Ok(None));
        // адрес вне целей плана (cookie для него верный)
        let outside = 0x0b00_0005;
        let c = icmp_echo_cookie(outside, IP_ME, SEED);
        assert_eq!(ok(&icmp_packet(outside, 0, 0, c, 64)), Ok(None));
        // I:0 не входит в порты плана: TCP-план ответ не принимает
        let tcp_plan = icmp_plan(link, "80");
        assert_eq!(
            reply_to(link, &tcp_plan, &icmp_packet(IP_THEM, 0, 0, good, 64)),
            Ok(None)
        );
        // обрезанный ICMP и испорченная сумма: ошибка, не Open
        let mut short = icmp_packet(IP_THEM, 0, 0, good, 64);
        short.truncate(20 + 6);
        short[2..4].copy_from_slice(&26u16.to_be_bytes());
        assert!(matches!(ok(&short), Err(ParseError::Truncated(_))));
        let mut bad = icmp_packet(IP_THEM, 0, 0, good, 64);
        bad[20 + 10] ^= 0xff;
        assert_eq!(ok(&bad), Err(ParseError::BadIcmpChecksum));
        assert_eq!(
            parse_reply_with(
                &wrap(link, &bad),
                link,
                &plan,
                ChecksumPolicy::TrustHardware
            )
            .unwrap()
            .map(|r| r.ip_proto),
            Some(1)
        );
    }
}

// ---------- UDP (U:) и ICMP Type 3 Code 3 (Port Unreachable) ----------

mod udp_and_unreachable {
    use super::*;
    use rmasscan_core::probe::{NicBinding, Probe};
    use rmasscan_core::receive::Reply;

    const SRC_PORTS: (u16, u16) = (41000, 41003);

    fn plan_with_ports(link: LinkType, ports: &str) -> ReadyPlan {
        build_plan(link, ports, ReadyPlan::new_cli)
    }

    fn build_plan(
        link: LinkType,
        ports: &str,
        make: fn(
            rmasscan_core::config::EffectiveConfig,
            Vec<NicBinding>,
        ) -> Result<ReadyPlan, rmasscan_core::probe::PlanError>,
    ) -> ReadyPlan {
        let mut m = MassIp::new();
        add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
        parse_ports(m.ports_mut(), ports).unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        make(
            eff,
            vec![NicBinding::from(AdapterBinding {
                interface_id: "t0".into(),
                link_type: link,
                source_ipv4: IP_ME,
                source_mac: MAC_ME,
                next_hop_mac: MAC_NH,
                source_ports: SRC_PORTS,
            })],
        )
        .unwrap()
    }

    fn plan(link: LinkType) -> ReadyPlan {
        plan_with_ports(link, "T:80,U:53,U:161")
    }

    /// Настоящие зонды плана (их кадры цитирует ICMP): по одному на порт для хоста `IP_THEM`.
    fn probes(plan: &ReadyPlan) -> Vec<Probe> {
        let mut cur = plan.cursor_for_nic(0, None).unwrap();
        let mut v = Vec::new();
        while let Some(p) = cur.current().cloned() {
            v.push(p);
            cur.advance_sent();
        }
        v.into_iter().filter(|p| p.ip_them == IP_THEM).collect()
    }

    fn with_sums(mut ip: Vec<u8>) -> Vec<u8> {
        ip[10..12].fill(0);
        let x = rfc1071(&[&ip[..20]]);
        ip[10..12].copy_from_slice(&x.to_be_bytes());
        ip
    }

    /// IP-пакет UDP от цели к нам с верными суммами; `mutate` портит готовые байты.
    fn udp_packet(ip_them: u32, sport: u16, dport: u16, payload: &[u8], ttl: u8) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend_from_slice(&sport.to_be_bytes());
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip_them.to_be_bytes());
        pseudo.extend_from_slice(&IP_ME.to_be_bytes());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp.len() as u16).to_be_bytes());
        let x = match rfc1071(&[&pseudo, &udp]) {
            0 => 0xffff,
            x => x,
        };
        udp[6..8].copy_from_slice(&x.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        ip[8] = ttl;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&ip_them.to_be_bytes());
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        ip.extend_from_slice(&udp);
        with_sums(ip)
    }

    fn reply_to(link: LinkType, plan: &ReadyPlan, ip: &[u8]) -> Result<Option<Reply>, ParseError> {
        parse_reply(&wrap(link, ip), link, plan)
    }

    #[test]
    fn udp_datagram_from_a_scanned_port_marks_open() {
        for link in LINKS {
            let plan = plan(link);
            let r = reply_to(
                link,
                &plan,
                &udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 57),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                r,
                Reply {
                    remote_ip: IP_THEM,
                    remote_port: 53,
                    local_ip: IP_ME,
                    local_port: PORT_ME_UDP,
                    status: PortStatus::Open,
                    tcp_flags: 0,
                    ttl: 57,
                    ip_proto: 17,
                    mac: None,
                    ip6: None,
                },
                "{link:?}"
            );
            // пустая датаграмма тоже ответ (C не смотрит на содержимое)
            assert!(
                reply_to(link, &plan, &udp_packet(IP_THEM, 161, PORT_ME_UDP, b"", 64))
                    .unwrap()
                    .is_some()
            );
        }
    }

    const PORT_ME_UDP: u16 = 41002;

    #[test]
    fn udp_reply_filters() {
        let link = LinkType::Ethernet;
        let plan = plan(link);
        let ok = |ip: &[u8]| reply_to(link, &plan, ip);
        // порт цели не из U-портов плана: 54 нет в списке, 80 это порт TCP
        assert_eq!(
            ok(&udp_packet(IP_THEM, 54, PORT_ME_UDP, b"x", 64)),
            Ok(None)
        );
        assert_eq!(
            ok(&udp_packet(IP_THEM, 80, PORT_ME_UDP, b"x", 64)),
            Ok(None)
        );
        // порт назначения вне диапазона источника и чужой адрес назначения
        assert_eq!(ok(&udp_packet(IP_THEM, 53, 41004, b"x", 64)), Ok(None));
        assert_eq!(ok(&udp_packet(IP_THEM, 53, 40999, b"x", 64)), Ok(None));
        let mut other_dst = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"x", 64);
        other_dst[16..20].copy_from_slice(&(IP_ME + 1).to_be_bytes());
        assert_eq!(ok(&with_sums(other_dst)), Ok(None));
        // цель вне набора плана
        assert_eq!(
            ok(&udp_packet(0x0b00_0005, 53, PORT_ME_UDP, b"x", 64)),
            Ok(None)
        );
        // TCP-план (Студия) UDP не принимает
        let tcp_plan = plan_for(link);
        assert_eq!(
            reply_to(
                link,
                &tcp_plan,
                &udp_packet(IP_THEM, 80, PORT_ME_UDP, b"x", 64)
            ),
            Ok(None)
        );
        // испорченная сумма UDP: ошибка; ноль в поле значит "суммы нет" и допустим
        let mut bad = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 64);
        bad[20 + 8] ^= 0x01;
        assert_eq!(ok(&bad), Err(ParseError::BadUdpChecksum));
        assert!(
            parse_reply_with(
                &wrap(link, &bad),
                link,
                &plan,
                ChecksumPolicy::TrustHardware
            )
            .unwrap()
            .is_some()
        );
        let mut nosum = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 64);
        nosum[26..28].fill(0);
        assert!(ok(&nosum).unwrap().is_some());
        // испорченная сумма IP-заголовка
        let mut bad_ip = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 64);
        bad_ip[10] ^= 0xff;
        assert_eq!(ok(&bad_ip), Err(ParseError::BadIpChecksum));
        // длина UDP: меньше заголовка и больше IP-пакета
        for len in [0u16, 7, 100] {
            let mut p = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 64);
            p[24..26].copy_from_slice(&len.to_be_bytes());
            assert_eq!(ok(&p), Err(ParseError::BadUdpLength(len)), "len {len}");
        }
        // каждый обрезанный префикс это ошибка или не наш пакет, но не паника
        let full = udp_packet(IP_THEM, 53, PORT_ME_UDP, b"answer", 64);
        for n in 0..full.len() {
            let _ = ok(&full[..n]);
        }
        // датаграмма короче заголовка UDP
        let mut short = full[..20 + 6].to_vec();
        short[2..4].copy_from_slice(&26u16.to_be_bytes());
        assert!(matches!(ok(&short), Err(ParseError::Truncated(_))));
    }

    /// ICMP Type 3 с цитатой `quote` (IP-заголовок и 8 байт L4 зонда) от маршрутизатора `router`.
    fn unreachable(router: u32, code: u8, quote: &[u8], ttl: u8) -> Vec<u8> {
        let mut icmp = vec![3, code, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(quote);
        let x = rfc1071(&[&icmp]);
        icmp[2..4].copy_from_slice(&x.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        ip[8] = ttl;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&router.to_be_bytes());
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        ip.extend_from_slice(&icmp);
        with_sums(ip)
    }

    /// Цитата настоящего зонда: IPv4-заголовок и первые 8 байт L4 (RFC 792).
    fn quote(p: &Probe) -> Vec<u8> {
        p.frame[14..14 + 20 + 8].to_vec()
    }

    #[test]
    fn icmp_port_unreachable_marks_closed_across_protocols() {
        let link = LinkType::Ethernet;
        let plan = plan(link);
        let all = probes(&plan);
        assert_eq!(all.len(), 3, "T:80, U:53 and U:161 for the one host");
        let router = 0x0a00_00fe;
        for p in &all {
            let (proto, port) = (if p.frame[23] == 17 { 17 } else { 6 }, p.port_them);
            let r = reply_to(link, &plan, &unreachable(router, 3, &quote(p), 249))
                .unwrap()
                .unwrap_or_else(|| panic!("proto {proto} port {port}"));
            // Reply { ip_proto: <внутренний протокол>, status: Closed, reason: 0, ttl: внешний, ip6: None, }
            assert_eq!(
                r,
                Reply {
                    remote_ip: IP_THEM,
                    remote_port: port,
                    local_ip: IP_ME,
                    local_port: p.port_me,
                    status: PortStatus::Closed,
                    tcp_flags: 0,
                    ttl: 249,
                    ip_proto: proto,
                    mac: None,
                    ip6: None,
                }
            );
        }
        assert_eq!(
            all.iter().filter(|p| p.frame[23] == 17).count(),
            2,
            "two UDP probes and one TCP probe"
        );
        // SCTP (132): цитата с портами `S:2905`, как её слал бы будущий построитель (приёму он не нужен)
        let sctp_plan = build_plan(link, "S:2905", ReadyPlan::new_cli_without_port_checks);
        let mut q = quote(&all[0]);
        q[9] = 132;
        q[20..22].copy_from_slice(&PORT_ME_UDP.to_be_bytes());
        q[22..24].copy_from_slice(&2905u16.to_be_bytes());
        let r = reply_to(
            link,
            &sctp_plan,
            &unreachable(router, 3, &with_sums(q), 200),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (r.ip_proto, r.remote_port, r.status),
            (132, 2905, PortStatus::Closed)
        );
    }

    #[test]
    fn icmp_port_unreachable_filters() {
        let link = LinkType::Ethernet;
        let plan = plan_with_ports(link, "T:80,U:53,U:161");
        let all = probes(&plan);
        let udp = all.iter().find(|p| p.frame[23] == 17).unwrap();
        let router = 0x0a00_00fe;
        let ok = |code: u8, q: &[u8]| reply_to(link, &plan, &unreachable(router, code, q, 250));
        let good = quote(udp);
        assert!(ok(3, &good).unwrap().is_some());
        // другие коды Type 3 (сеть, хост, протокол недоступны, фрагментация) не отмечают порт закрытым
        for code in [0u8, 1, 2, 4, 5, 13] {
            assert_eq!(ok(code, &good), Ok(None), "code {code}");
        }
        // другой Type: Time Exceeded (11) с той же цитатой
        let mut te = unreachable(router, 3, &good, 250);
        te[20] = 11;
        let sum = rfc1071(&[&[11, 3, 0, 0], &te[24..]]);
        te[22..24].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(reply_to(link, &plan, &te), Ok(None));
        // источник цитаты не мы / порт источника вне диапазона (proto-icmp.c:200 `matches_me`)
        let mut q = good.clone();
        q[12..16].copy_from_slice(&(IP_ME + 1).to_be_bytes());
        assert_eq!(ok(3, &with_sums(q)), Ok(None));
        let mut q = good.clone();
        q[20..22].copy_from_slice(&41004u16.to_be_bytes());
        assert_eq!(ok(3, &q), Ok(None));
        // цель цитаты вне набора плана или порт вне плана
        let mut q = good.clone();
        q[16..20].copy_from_slice(&0x0b00_0005u32.to_be_bytes());
        assert_eq!(ok(3, &with_sums(q)), Ok(None));
        let mut q = good.clone();
        q[22..24].copy_from_slice(&54u16.to_be_bytes());
        assert_eq!(ok(3, &q), Ok(None));
        // внутренний протокол не из {6, 17, 132}
        for proto in [1u8, 2, 47] {
            let mut q = good.clone();
            q[9] = proto;
            assert_eq!(ok(3, &with_sums(q)), Ok(None), "proto {proto}");
        }
        // цитата короче 24 байт (proto-icmp.c:36 `length < 24`) и с IHL больше цитаты
        assert_eq!(ok(3, &good[..23]), Ok(None));
        let mut q = good.clone();
        q[0] = 0x4f;
        assert_eq!(ok(3, &q), Ok(None));
        let mut q = good.clone();
        q[0] = 0x44;
        assert_eq!(ok(3, &q), Ok(None));
        // цитата с опциями IP зонда (IHL 6): порты берутся после опций
        let mut q = good[..20].to_vec();
        q[0] = 0x46;
        q.extend_from_slice(&[0, 0, 0, 0]);
        q.extend_from_slice(&good[20..28]);
        assert!(ok(3, &with_sums(q)).unwrap().is_some());
        // испорченные суммы
        let mut bad = unreachable(router, 3, &good, 250);
        bad[20 + 10] ^= 0x55;
        assert_eq!(
            reply_to(link, &plan, &bad),
            Err(ParseError::BadIcmpChecksum)
        );
        let mut bad = unreachable(router, 3, &good, 250);
        bad[10] ^= 0xff;
        assert_eq!(reply_to(link, &plan, &bad), Err(ParseError::BadIpChecksum));
        // каждый обрезанный префикс: ошибка или не наш пакет, не паника
        let full = unreachable(router, 3, &good, 250);
        for n in 0..full.len() {
            let _ = reply_to(link, &plan, &full[..n]);
        }
        // Echo Reply продолжает работать рядом (диспетчеризация по type/code)
        let echo_plan = plan_with_ports(link, "I:0");
        let c = rmasscan_core::cookie::icmp_echo_cookie(IP_THEM, IP_ME, SEED);
        let mut icmp = vec![0u8, 0, 0, 0];
        icmp.extend_from_slice(&c.to_be_bytes());
        let x = rfc1071(&[&icmp]);
        icmp[2..4].copy_from_slice(&x.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&IP_THEM.to_be_bytes());
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        ip.extend_from_slice(&icmp);
        let r = reply_to(link, &echo_plan, &with_sums(ip)).unwrap().unwrap();
        assert_eq!((r.ip_proto, r.status), (1, PortStatus::Open));
    }

    /// Регрессионные блобы `icmp_selftest` (proto-icmp.c:57-92) байт-в-байт как цитаты ICMP 3/3:
    /// короткий пакет (bug 1) и порядок сдвига `px` (bug 2). План собран под адреса блоба C:
    /// источник цитаты — наш `10.0.0.1:1600`, цель — `192.0.2.1` `U:53`.
    #[test]
    fn icmp_selftest_c_blobs() {
        // bug 1: длина надута на 16 (+ вместо -8 в handle_icmp); 16 байт обязаны отвергаться.
        const SHORT_BLOB: [u8; 16] = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01,
        ];
        // bug 2: px сдвинут до уменьшения длины, старший байт порта источника 0x06 как ложный IHL.
        const BLOB: [u8; 24] = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x0a, 0x00,
            0x00, 0x01, 0xc0, 0x00, 0x02, 0x01, 0x06, 0x40, 0x00, 0x35,
        ];
        let link = LinkType::Ethernet;
        let mut m = MassIp::new();
        add_target_string(m.ipv4_mut(), "192.0.2.1").unwrap();
        parse_ports(m.ports_mut(), "U:53").unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        let plan = ReadyPlan::new_cli(
            eff,
            vec![NicBinding::from(AdapterBinding {
                interface_id: "t0".into(),
                link_type: link,
                source_ipv4: 0x0a00_0001,
                source_mac: MAC_ME,
                next_hop_mac: MAC_NH,
                source_ports: (1600, 1600),
            })],
        )
        .unwrap();
        // Внешний ICMP 3/3 от маршрутизатора к нам (10.0.0.1), как `unreachable`, но адресат — источник блоба.
        let wrap_blob = |quote: &[u8]| -> Vec<u8> {
            let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
            icmp.extend_from_slice(quote);
            let x = rfc1071(&[&icmp]);
            icmp[2..4].copy_from_slice(&x.to_be_bytes());
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
            ip[8] = 250;
            ip[9] = 1;
            ip[12..16].copy_from_slice(&0x0a00_00feu32.to_be_bytes());
            ip[16..20].copy_from_slice(&0x0a00_0001u32.to_be_bytes());
            ip.extend_from_slice(&icmp);
            with_sums(ip)
        };
        // bug 1: цитата короче 24 байт — в C `-1`; здесь нет ответа и нет ошибки.
        assert_eq!(reply_to(link, &plan, &wrap_blob(&SHORT_BLOB)), Ok(None));
        // bug 2: порты берутся после IHL цитаты: 1600 -> 53, порт закрыт (в C `err 0`, те же порты).
        let r = reply_to(link, &plan, &wrap_blob(&BLOB)).unwrap().unwrap();
        assert_eq!(
            r,
            Reply {
                remote_ip: 0xc000_0201,
                remote_port: 53,
                local_ip: 0x0a00_0001,
                local_port: 1600,
                status: PortStatus::Closed,
                tcp_flags: 0,
                ttl: 250,
                ip_proto: 17,
                mac: None,
                ip6: None,
            }
        );
    }
}

/// SCTP (Задача 5): приём `INIT-ACK` (Open) и `ABORT` (Closed) по verification tag (`handle_sctp`, proto-sctp.c:137-189).
mod sctp_rx {
    use super::*;
    use rmasscan_core::probe::{NicBinding, Probe};
    use rmasscan_core::receive::Reply;

    const SRC_PORTS: (u16, u16) = (41000, 41003);
    const PORT_ME_SCTP: u16 = 41002;
    const SCTP_PORT: u16 = 2905;

    fn plan(link: LinkType) -> ReadyPlan {
        plan_with_ports(link, "S:2905,S:7,T:80")
    }

    fn plan_with_ports(link: LinkType, ports: &str) -> ReadyPlan {
        let mut m = MassIp::new();
        add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
        parse_ports(m.ports_mut(), ports).unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        ReadyPlan::new_cli(
            eff,
            vec![NicBinding::from(AdapterBinding {
                interface_id: "t0".into(),
                link_type: link,
                source_ipv4: IP_ME,
                source_mac: MAC_ME,
                next_hop_mac: MAC_NH,
                source_ports: SRC_PORTS,
            })],
        )
        .unwrap()
    }

    /// Cookie приёмника C: `syn_cookie(ip_them, port_them | (Proto_SCTP << 16), ip_me, port_me, entropy)` (main.c:822).
    fn vtag(ip_them: u32, port_them: u16, port_me: u16) -> u32 {
        syn_cookie_ipv4(
            ip_them,
            u32::from(port_them) | (2 << 16),
            IP_ME,
            u32::from(port_me),
            SEED,
        ) as u32
    }

    /// Независимый CRC-32C (побитово): стандартное значение с обнулённым полем суммы, на проводе little-endian.
    fn crc32c_le(pkt: &[u8]) -> [u8; 4] {
        let mut z = pkt.to_vec();
        z[8..12].fill(0);
        let mut crc = !0u32;
        for &b in &z {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0x82F6_3B78
                } else {
                    crc >> 1
                };
            }
        }
        (!crc).to_le_bytes()
    }

    fn with_sums(mut ip: Vec<u8>) -> Vec<u8> {
        ip[10..12].fill(0);
        let x = rfc1071(&[&ip[..20]]);
        ip[10..12].copy_from_slice(&x.to_be_bytes());
        ip
    }

    /// Пакет SCTP: общий заголовок, затем один чанк `chunk_type` длиной 4 (плюс `extra` байт тела); верные суммы.
    fn sctp_packet(
        ip_them: u32,
        (sport, dport): (u16, u16),
        tag: u32,
        chunk_type: u8,
        extra: usize,
        ttl: u8,
    ) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&sport.to_be_bytes());
        s.extend_from_slice(&dport.to_be_bytes());
        s.extend_from_slice(&tag.to_be_bytes());
        s.extend_from_slice(&[0; 4]);
        s.extend_from_slice(&[chunk_type, 0]);
        s.extend_from_slice(&((4 + extra) as u16).to_be_bytes());
        s.extend(std::iter::repeat_n(0xab, extra));
        let c = crc32c_le(&s);
        s[8..12].copy_from_slice(&c);
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + s.len()) as u16).to_be_bytes());
        ip[8] = ttl;
        ip[9] = 132;
        ip[12..16].copy_from_slice(&ip_them.to_be_bytes());
        ip[16..20].copy_from_slice(&IP_ME.to_be_bytes());
        ip.extend_from_slice(&s);
        with_sums(ip)
    }

    fn reply_to(link: LinkType, plan: &ReadyPlan, ip: &[u8]) -> Result<Option<Reply>, ParseError> {
        parse_reply(&wrap(link, ip), link, plan)
    }

    fn probes(plan: &ReadyPlan) -> Vec<Probe> {
        let mut cur = plan.cursor_for_nic(0, None).unwrap();
        let mut v = Vec::new();
        while let Some(p) = cur.current().cloned() {
            v.push(p);
            cur.advance_sent();
        }
        v.into_iter().filter(|p| p.ip_them == IP_THEM).collect()
    }

    #[test]
    fn sctp_rx_classifies_init_ack_and_abort() {
        for link in LINKS {
            let plan = plan(link);
            let tag = vtag(IP_THEM, SCTP_PORT, PORT_ME_SCTP);
            let want = |status, ttl| Reply {
                remote_ip: IP_THEM,
                remote_port: SCTP_PORT,
                local_ip: IP_ME,
                local_port: PORT_ME_SCTP,
                status,
                tcp_flags: 0,
                ttl,
                ip_proto: 132,
                mac: None,
                ip6: None,
            };
            // INIT-ACK (тип 2) -> Open, ABORT (тип 6) -> Closed; ttl внешний, reason 0
            let ack = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 2, 16, 57);
            assert_eq!(
                reply_to(link, &plan, &ack),
                Ok(Some(want(PortStatus::Open, 57))),
                "{link:?}"
            );
            let abort = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 6, 0, 61);
            assert_eq!(
                reply_to(link, &plan, &abort),
                Ok(Some(want(PortStatus::Closed, 61))),
                "{link:?}"
            );
            // чужой verification tag отбрасывается (в том числе tag 0 и tag соседнего порта)
            for bad in [
                tag ^ 1,
                0,
                vtag(IP_THEM, 7, PORT_ME_SCTP),
                vtag(IP_THEM, SCTP_PORT, 41001),
            ] {
                let p = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), bad, 2, 16, 64);
                assert_eq!(reply_to(link, &plan, &p), Ok(None), "tag {bad:#x}");
            }
            // другие типы чанков (INIT 1, COOKIE-ACK 11, ERROR 9) не статус
            for ty in [0u8, 1, 3, 9, 11, 255] {
                let p = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, ty, 0, 64);
                assert_eq!(reply_to(link, &plan, &p), Ok(None), "chunk {ty}");
            }
        }
    }

    /// Ответ на настоящий зонд плана: initiate_tag INIT это и есть cookie, которым приёмник сверяет verification tag.
    #[test]
    fn real_init_is_answered_by_init_ack_carrying_its_initiate_tag() {
        for link in LINKS {
            let plan = plan_with_ports(link, "S:2905");
            let all = probes(&plan);
            assert_eq!(all.len(), 1);
            let p = &all[0];
            assert_eq!(p.frame.len() - ip_off(link) - 20 - 12, 20, "INIT 20 байт");
            let off = ip_off(link) + 20;
            let tag = u32::from_be_bytes(p.frame[off + 16..off + 20].try_into().unwrap());
            assert_eq!(tag, p.seqno);
            assert_eq!(tag, vtag(p.ip_them, p.port_them, p.port_me));
            let ack = sctp_packet(p.ip_them, (p.port_them, p.port_me), tag, 2, 16, 64);
            let r = reply_to(link, &plan, &ack).unwrap().unwrap();
            assert_eq!(
                (r.status, r.ip_proto, r.remote_port),
                (PortStatus::Open, 132, SCTP_PORT)
            );
            // сам наш INIT (от нас к цели) ответом не считается
            let mut own = p.frame[ip_off(link)..].to_vec();
            own[8] = 64;
            assert_eq!(reply_to(link, &plan, &own), Ok(None));
        }
    }

    #[test]
    fn sctp_rx_filters() {
        let link = LinkType::Ethernet;
        let plan = plan(link);
        let tag = vtag(IP_THEM, SCTP_PORT, PORT_ME_SCTP);
        let ok = |ip: &[u8]| reply_to(link, &plan, ip);
        // порт источника ответа не из S-портов плана: 54 нет; 80 это порт TCP
        for sport in [54u16, 80] {
            let t = vtag(IP_THEM, sport, PORT_ME_SCTP);
            assert_eq!(
                ok(&sctp_packet(IP_THEM, (sport, PORT_ME_SCTP), t, 2, 0, 64)),
                Ok(None),
                "sport {sport}"
            );
        }
        // порт назначения вне диапазона источника и чужой адрес назначения
        for dport in [41004u16, 40999] {
            let t = vtag(IP_THEM, SCTP_PORT, dport);
            assert_eq!(
                ok(&sctp_packet(IP_THEM, (SCTP_PORT, dport), t, 2, 0, 64)),
                Ok(None),
                "dport {dport}"
            );
        }
        let mut other_dst = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 2, 0, 64);
        other_dst[16..20].copy_from_slice(&(IP_ME + 1).to_be_bytes());
        assert_eq!(ok(&with_sums(other_dst)), Ok(None));
        // цель вне набора плана (cookie верный для неё)
        let out = 0x0b00_0005;
        let t = vtag(out, SCTP_PORT, PORT_ME_SCTP);
        assert_eq!(
            ok(&sctp_packet(out, (SCTP_PORT, PORT_ME_SCTP), t, 2, 0, 64)),
            Ok(None)
        );
        // TCP-план (Студия) SCTP не принимает
        let tcp_plan = plan_for(link);
        assert_eq!(
            reply_to(
                link,
                &tcp_plan,
                &sctp_packet(IP_THEM, (80, PORT_ME_SCTP), tag, 2, 0, 64)
            ),
            Ok(None)
        );
        // план без S-портов (только T:80) SCTP тоже не принимает
        let t80 = plan_with_ports(link, "T:80");
        let t = vtag(IP_THEM, 80, PORT_ME_SCTP);
        assert_eq!(
            reply_to(
                link,
                &t80,
                &sctp_packet(IP_THEM, (80, PORT_ME_SCTP), t, 2, 0, 64)
            ),
            Ok(None)
        );
    }

    #[test]
    fn sctp_checksums_are_verified_and_policy_is_explicit() {
        let link = LinkType::Ethernet;
        let plan = plan(link);
        let tag = vtag(IP_THEM, SCTP_PORT, PORT_ME_SCTP);
        let good = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 2, 16, 64);
        assert!(reply_to(link, &plan, &good).unwrap().is_some());
        // испорченный CRC-32C (любой байт поля, и байт чанка)
        for at in [20 + 8, 20 + 11, 20 + 20] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            assert_eq!(
                reply_to(link, &plan, &bad),
                Err(ParseError::BadSctpChecksum),
                "byte {at}"
            );
            assert!(
                parse_reply_with(
                    &wrap(link, &bad),
                    link,
                    &plan,
                    ChecksumPolicy::TrustHardware
                )
                .unwrap()
                .is_some(),
                "TrustHardware принимает byte {at}"
            );
        }
        // CRC-32C в big-endian вместо little-endian (ошибка порядка байт из Review Focus 5) не проходит
        let mut be = good.clone();
        be[28..32].reverse();
        assert_eq!(reply_to(link, &plan, &be), Err(ParseError::BadSctpChecksum));
        // испорченная сумма IP-заголовка
        let mut bad_ip = good.clone();
        bad_ip[10] ^= 0xff;
        assert_eq!(
            reply_to(link, &plan, &bad_ip),
            Err(ParseError::BadIpChecksum)
        );
        // испорченная сумма на чужом (неверный tag) пакете не ошибка: фильтры идут до сумм
        let mut foreign = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag ^ 1, 2, 16, 64);
        foreign[28] ^= 0x01;
        assert_eq!(reply_to(link, &plan, &foreign), Ok(None));
    }

    #[test]
    fn sctp_truncation_never_panics() {
        let link = LinkType::Ethernet;
        let plan = plan(link);
        let tag = vtag(IP_THEM, SCTP_PORT, PORT_ME_SCTP);
        let full = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 2, 16, 64);
        for n in 0..full.len() {
            let _ = reply_to(link, &plan, &full[..n]);
        }
        // меньше общего заголовка (12 байт) это ошибка разбора
        let mut short = full[..20 + 10].to_vec();
        short[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert!(matches!(
            reply_to(link, &plan, &short),
            Err(ParseError::Truncated(_))
        ));
        // общий заголовок есть, а заголовка чанка нет (C: offset + 16 > length, молча): не статус и не ошибка
        let mut nochunk = sctp_packet(IP_THEM, (SCTP_PORT, PORT_ME_SCTP), tag, 2, 0, 64);
        nochunk.truncate(20 + 14);
        nochunk[2..4].copy_from_slice(&34u16.to_be_bytes());
        assert_eq!(reply_to(link, &plan, &with_sums(nochunk)), Ok(None));
    }
}

/// ARP-скан (`--arp`, Задача 6): приём `arp_recv_response` (proto-arp.c:14-41) и ветка `FOUND_ARP`
/// (main.c:874-906) приёмника C.
mod arp_scan {
    use super::*;
    use rmasscan_core::probe::NicBinding;
    use rmasscan_core::receive::Reply;

    const NEIGHBOR_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    fn arp_plan(ports: &str) -> ReadyPlan {
        let mut m = MassIp::new();
        add_target_string(m.ipv4_mut(), "10.0.0.0/29").unwrap();
        parse_ports(m.ports_mut(), ports).unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        ReadyPlan::new_cli(
            eff,
            vec![NicBinding::from(AdapterBinding {
                interface_id: "t0".into(),
                link_type: LinkType::Ethernet,
                source_ipv4: IP_ME,
                source_mac: MAC_ME,
                next_hop_mac: [0xff; 6],
                source_ports: (FIRST, LAST),
            })],
        )
        .unwrap()
    }

    fn reply_of(plan: &ReadyPlan, frame: &[u8]) -> Result<Option<Reply>, ParseError> {
        parse_reply(frame, LinkType::Ethernet, plan)
    }

    #[test]
    fn plan_knows_it_is_an_arp_scan() {
        assert!(arp_plan("I:2").is_arp_scan());
        assert!(!arp_plan("80").is_arp_scan());
        assert!(!arp_plan("I:0").is_arp_scan());
        assert!(!plan_for(LinkType::Ethernet).is_arp_scan());
    }

    #[test]
    fn arp_reply_from_a_target_is_reported_with_the_ethernet_source_mac() {
        let plan = arp_plan("I:2");
        let frame = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME);
        assert_eq!(
            reply_of(&plan, &frame),
            Ok(Some(Reply {
                remote_ip: IP_THEM,
                remote_port: 0,
                local_ip: IP_ME,
                local_port: 0,
                status: PortStatus::Arp,
                tcp_flags: 0,
                ttl: 0,
                ip_proto: 0,
                mac: Some(NEIGHBOR_MAC),
                ip6: None,
            }))
        );
        // proto-arp.c:39 берёт `parsed->mac_src`, то есть MAC источника Ethernet-кадра, а не `sha`
        let mut f = frame;
        f[6..12].copy_from_slice(&[0x02, 0x11, 0x11, 0x11, 0x11, 0x11]);
        assert_eq!(
            reply_of(&plan, &f).unwrap().unwrap().mac,
            Some([0x02, 0x11, 0x11, 0x11, 0x11, 0x11])
        );
    }

    /// C отбрасывает каждый кадр, адрес назначения которого не наш, ещё до ветки ARP (main.c:829–837:
    /// `if (!is_my_ip(stack->src, ip_me)) … continue;`), а у ARP адрес назначения это `tpa`
    /// (proto-preprocess.c:619–621, `info->dst_ip`). Ответ другому узлу, увиденный на проводе, и gratuitous ARP
    /// (`tpa == spa`) результатом не становятся.
    #[test]
    fn arp_reply_whose_tpa_is_not_ours_is_dropped_as_in_c() {
        let plan = arp_plan("I:2");
        // ответ другому узлу: `spa` в целях, `tpa` не наш
        let other = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME + 5);
        assert_eq!(reply_of(&plan, &other), Ok(None));
        // gratuitous ARP соседа: `tpa == spa`
        let gratuitous = encode_reply(NEIGHBOR_MAC, IP_THEM, [0xff; 6], IP_THEM);
        assert_eq!(reply_of(&plan, &gratuitous), Ok(None));
        // `is_my_ip` это диапазон `--adapter-ip A-B` (stack-src.c:8–13): `tpa` внутри принят, за краем нет
        let mut nic = NicBinding::from(plan.nics()[0].binding.clone());
        nic.source_ipv4_last = IP_ME + 3;
        let ranged =
            ReadyPlan::new_cli(plan.effective().clone(), vec![nic]).expect("ranged ARP plan");
        let inside = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME + 3);
        assert_eq!(
            reply_of(&ranged, &inside).unwrap().unwrap().local_ip,
            IP_ME + 3
        );
        let beyond = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME + 4);
        assert_eq!(reply_of(&ranged, &beyond), Ok(None));
        let below = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME - 1);
        assert_eq!(reply_of(&ranged, &below), Ok(None));
    }

    #[test]
    fn arp_replies_outside_the_rule_are_ignored() {
        let plan = arp_plan("I:2");
        // `spa` вне целей (main.c:896)
        let outside = encode_reply(NEIGHBOR_MAC, 0x0a00_0008, MAC_ME, IP_ME);
        assert_eq!(reply_of(&plan, &outside), Ok(None));
        // opcode 1 (запрос) приёмник ARP-скана не использует (main.c:877-886 отвечает на него сам)
        let request = encode_request(NEIGHBOR_MAC, IP_THEM, IP_ME);
        assert_eq!(reply_of(&plan, &request), Ok(None));
        // без `--arp` ARP-ответ не результат (main.c:893)
        let frame = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME);
        assert_eq!(reply_of(&plan_for(LinkType::Ethernet), &frame), Ok(None));
        assert_eq!(reply_of(&arp_plan("I:0"), &frame), Ok(None));
        // ARP бывает только в Ethernet: Null и Raw его не разбирают
        for link in [LinkType::Null, LinkType::Raw] {
            assert_eq!(parse_reply(&frame, link, &plan).unwrap_or(None), None);
        }
    }

    #[test]
    fn arp_truncation_and_junk_never_panic() {
        let plan = arp_plan("I:2");
        let frame = encode_reply(NEIGHBOR_MAC, IP_THEM, MAC_ME, IP_ME);
        for n in 0..frame.len() {
            let _ = reply_of(&plan, &frame[..n]);
        }
        // 42 байта без дополнения до 60 это полный ARP
        assert!(reply_of(&plan, &frame[..42]).unwrap().is_some());
        for n in 0..42 {
            assert!(matches!(reply_of(&plan, &frame[..n]), Ok(None) | Err(_)));
        }
        // чужие длины адресов: строже C, не результат
        let mut f = frame;
        f[18] = 8;
        assert_eq!(reply_of(&plan, &f), Ok(None));
    }

    #[test]
    fn arp_probes_from_the_cursor_are_42_byte_who_has_frames() {
        let plan = arp_plan("I:2");
        let mut cur = ProbeCursor::new(&plan, 0).unwrap();
        let mut seen = Vec::new();
        while let Some(p) = cur.current() {
            assert_eq!(p.frame.len(), 42);
            assert_eq!(&p.frame[0..6], &[0xff; 6]);
            assert_eq!(&p.frame[6..12], &MAC_ME);
            assert_eq!(&p.frame[12..14], &[0x08, 0x06]);
            let a = decode(&p.frame).unwrap();
            assert_eq!(a.op, ArpOp::Request);
            assert_eq!((a.sender_ip, a.sender_mac), (IP_ME, MAC_ME));
            assert_eq!(a.target_mac, [0; 6]);
            assert_eq!((p.ip_them, p.port_them), (a.target_ip, 0));
            seen.push(a.target_ip);
            cur.advance_sent();
        }
        assert!(cur.build_error().is_none());
        seen.sort_unstable();
        assert_eq!(seen, (0x0a00_0000..0x0a00_0008).collect::<Vec<u32>>());
    }
}

// ---------- IPv6 and NDP: untrusted input never panics ----------

mod ipv6_never_panic {
    use super::*;
    use rmasscan_core::ndp::{
        PendingNdp, answer_neighbor_solicitation, decode_neighbor_advertisement,
        decode_neighbor_solicitation, encode_neighbor_advertisement, encode_neighbor_solicitation,
    };
    use rmasscan_core::probe::NicBinding;
    use rmasscan_core::receive::ndp_reply_for;

    const THEM6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0001;
    const ME6: u128 = 0xfd00_0000_0000_0000_0000_0000_0000_0002;
    const SEED6: u64 = 0x0123_4567_89ab_cdef;
    /// Low 32 bits of C `syn_cookie_ipv6(THEM6, 80, ME6, 40000, SEED6)` (the same value `receive.rs` pins).
    const COOKIE6: u32 = 0x824e_4617;

    fn plan6(link: LinkType) -> ReadyPlan {
        let mut m = MassIp::new();
        m.ipv6_mut().add(THEM6 & !0xff, THEM6 | 0xff);
        parse_ports(m.ports_mut(), "80").unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED6,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        ReadyPlan::new_cli(
            eff,
            vec![NicBinding {
                binding: AdapterBinding {
                    interface_id: "t0".into(),
                    link_type: link,
                    source_ipv4: IP_ME,
                    source_mac: MAC_ME,
                    next_hop_mac: MAC_NH,
                    source_ports: (40000, 40015),
                },
                source_ipv4_last: IP_ME,
                legacy_c_17_port_mask: false,
                source_ipv6: Some(ME6),
                next_hop_mac_ipv6: None,
                vlan_id: None,
            }],
        )
        .unwrap()
    }

    /// RFC 8200 section 8.1 checksum, written here independently of the parser.
    fn sum6(src: u128, dst: u128, seg: &[u8]) -> u16 {
        let mut w = Vec::new();
        w.extend_from_slice(&src.to_be_bytes());
        w.extend_from_slice(&dst.to_be_bytes());
        w.extend_from_slice(&(seg.len() as u32).to_be_bytes());
        w.extend_from_slice(&[0, 0, 0, 6]);
        w.extend_from_slice(seg);
        let mut s: u64 = w
            .chunks(2)
            .map(|c| u64::from(c[0]) << 8 | u64::from(*c.get(1).unwrap_or(&0)))
            .sum();
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }

    /// A valid SYN-ACK from `THEM6:80` to `ME6:40000` behind one Hop-by-Hop header (8 bytes of PadN).
    fn synack6_hbh(link: LinkType) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&80u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&40000u16.to_be_bytes());
        tcp[8..12].copy_from_slice(&COOKIE6.wrapping_add(1).to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x12;
        tcp[14..16].copy_from_slice(&0x0400u16.to_be_bytes());
        let c = sum6(THEM6, ME6, &tcp);
        tcp[16..18].copy_from_slice(&c.to_be_bytes());
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((8 + tcp.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 59]);
        p.extend_from_slice(&THEM6.to_be_bytes());
        p.extend_from_slice(&ME6.to_be_bytes());
        p.extend_from_slice(&[6, 0, 0x01, 0x04, 0, 0, 0, 0]);
        p.extend_from_slice(&tcp);
        match link {
            LinkType::Ethernet => [&MAC_ME[..], &MAC_NH[..], &[0x86, 0xdd][..], &p].concat(),
            LinkType::Null => [&[0x1e, 0, 0, 0][..], &p].concat(),
            LinkType::Raw => p,
        }
    }

    fn all_policies(f: &[u8], link: LinkType, plan: &ReadyPlan) {
        for pol in [ChecksumPolicy::Verify, ChecksumPolicy::TrustHardware] {
            let _ = parse_reply_with(f, link, plan, pol);
        }
        let _ = ndp_reply_for(f, link, plan);
    }

    #[test]
    fn the_valid_ipv6_synack_is_accepted_so_the_mutations_start_from_a_real_frame() {
        for link in LINKS {
            let r = parse_reply(&synack6_hbh(link), link, &plan6(link))
                .unwrap()
                .unwrap();
            assert_eq!((r.remote_port, r.local_port), (80, 40000));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// Arbitrary bytes, and the same bytes behind an Ethernet IPv6 EtherType, on a plan that takes IPv6.
        #[test]
        fn ipv6_arbitrary_bytes_never_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..1600), li in 0usize..3,
            prefix in any::<bool>(),
        ) {
            let link = LINKS[li];
            let plan = plan6(link);
            let mut f = bytes;
            if prefix && link == LinkType::Ethernet && f.len() >= 14 {
                f[12] = 0x86;
                f[13] = 0xdd;
            }
            all_policies(&f, link, &plan);
        }

        /// Random headers behind a valid IPv6 prefix: reaches the extension-header walk and the TCP parse.
        #[test]
        fn ipv6_random_headers_behind_valid_prefix_never_panic(
            ip in proptest::collection::vec(any::<u8>(), 40..=120),
            next in any::<u8>(), plen in any::<u16>(), fix_len in any::<bool>(),
            dst_is_me in any::<bool>(), li in 0usize..3,
        ) {
            let link = LINKS[li];
            let plan = plan6(link);
            let mut p = ip;
            p[0] = 0x60 | (p[0] & 0x0f);
            p[6] = next;
            let l = if fix_len { (p.len() - 40) as u16 } else { plen };
            p[4..6].copy_from_slice(&l.to_be_bytes());
            if dst_is_me { p[24..40].copy_from_slice(&ME6.to_be_bytes()); }
            let f = match link {
                LinkType::Ethernet => [&MAC_ME[..], &MAC_NH[..], &[0x86, 0xdd][..], &p].concat(),
                LinkType::Null => [&[0x1e, 0, 0, 0][..], &p].concat(),
                LinkType::Raw => p,
            };
            all_policies(&f, link, &plan);
        }

        /// Mutations and truncation of a valid SYN-ACK that carries a Hop-by-Hop header.
        #[test]
        fn mutated_ipv6_synack_with_hop_by_hop_never_panics(
            muts in proptest::collection::vec((0usize..120, any::<u8>()), 0..6),
            cut in 0usize..120, li in 0usize..3,
        ) {
            let link = LINKS[li];
            let plan = plan6(link);
            let mut f = synack6_hbh(link);
            for (i, b) in muts { if let Some(x) = f.get_mut(i) { *x = b; } }
            f.truncate(f.len().saturating_sub(cut));
            all_policies(&f, link, &plan);
        }

        /// NS and NA decoders, the NS answerer and the resolver on arbitrary bytes.
        #[test]
        fn ndp_decoders_on_arbitrary_bytes_never_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..200), prefix in any::<bool>(),
        ) {
            let mut f = bytes;
            if prefix && f.len() > 54 {
                f[12] = 0x86;
                f[13] = 0xdd;
                f[14] = 0x60;
                f[20] = 58;
                f[54] = if f[54] & 1 == 0 { 135 } else { 136 };
            }
            let _ = decode_neighbor_solicitation(&f);
            let _ = decode_neighbor_advertisement(&f);
            let _ = answer_neighbor_solicitation(&f, MAC_ME, ME6);
            let mut p = PendingNdp::new(MAC_ME, ME6, THEM6);
            let _ = p.offer(&f);
        }

        /// Mutations and truncation of a valid NS (to us) and a valid NA (from the target).
        #[test]
        fn mutated_valid_ns_and_na_never_panic(
            muts in proptest::collection::vec((0usize..100, any::<u8>()), 0..6),
            cut in 0usize..100, na in any::<bool>(),
        ) {
            let mut f = if na {
                encode_neighbor_advertisement(MAC_NH, THEM6, MAC_ME, ME6).to_vec()
            } else {
                encode_neighbor_solicitation(MAC_NH, THEM6, ME6).to_vec()
            };
            for (i, b) in muts { if let Some(x) = f.get_mut(i) { *x = b; } }
            f.truncate(f.len().saturating_sub(cut));
            let _ = decode_neighbor_solicitation(&f);
            let _ = decode_neighbor_advertisement(&f);
            let _ = answer_neighbor_solicitation(&f, MAC_ME, ME6);
            let mut p = PendingNdp::new(MAC_ME, ME6, THEM6);
            let _ = p.offer(&f);
            let plan = plan6(LinkType::Ethernet);
            all_policies(&f, LinkType::Ethernet, &plan);
        }
    }
}

/// Глубокие генераторы IPv6/NDP (хвост этапа IPv6): строят структурно верные кадры с цепочкой расширений
/// (`next` 0 и 6), обрезкой кратной 3 и пересчётом длины и контрольных сумм, чтобы вход доходил до обхода цепочки и до
/// разбора опций, а не отсеивался на первой проверке. Тест `deep_ipv6_generators_reach_the_chain_and_the_options`
/// измеряет долю дошедших входов (критерий: не меньше половины).
mod ipv6_deep_generators {
    use super::*;
    use proptest::test_runner::{Config, TestRunner};
    use rmasscan_core::checksum::checksum_ipv6;
    use rmasscan_core::ndp::{
        PendingNdp, answer_neighbor_solicitation, decode_neighbor_advertisement,
        decode_neighbor_solicitation,
    };
    use rmasscan_core::probe::NicBinding;

    const THEM6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0001;
    const ME6: u128 = 0xfd00_0000_0000_0000_0000_0000_0000_0002;
    const SEED6: u64 = 0x0123_4567_89ab_cdef;

    fn plan6(link: LinkType) -> ReadyPlan {
        let mut m = MassIp::new();
        m.ipv6_mut().add(THEM6 & !0xff, THEM6 | 0xff);
        parse_ports(m.ports_mut(), "80").unwrap();
        let cfg = ScanConfig {
            targets: m,
            seed: SEED6,
            max_rate: 100.0,
            ..ScanConfig::default()
        };
        let eff = validate(&cfg, Operation::Scan).unwrap();
        ReadyPlan::new_cli(
            eff,
            vec![NicBinding {
                binding: AdapterBinding {
                    interface_id: "t0".into(),
                    link_type: link,
                    source_ipv4: IP_ME,
                    source_mac: MAC_ME,
                    next_hop_mac: MAC_NH,
                    source_ports: (40000, 40015),
                },
                source_ipv4_last: IP_ME,
                legacy_c_17_port_mask: false,
                source_ipv6: Some(ME6),
                next_hop_mac_ipv6: None,
                vlan_id: None,
            }],
        )
        .unwrap()
    }

    fn with_link(link: LinkType, p: Vec<u8>) -> Vec<u8> {
        match link {
            LinkType::Ethernet => [&MAC_ME[..], &MAC_NH[..], &[0x86, 0xdd][..], &p].concat(),
            LinkType::Null => [&[0x1e, 0, 0, 0][..], &p].concat(),
            LinkType::Raw => p,
        }
    }

    /// Вход `parse_reply`: цепочка из `exts` Hop-by-Hop заголовков (`next` 0 между ними, 6 в конце), затем TCP.
    #[derive(Debug, Clone)]
    struct ChainInput {
        link: usize,
        exts: Vec<(u8, Vec<u8>)>,
        tcp: Vec<u8>,
        data_offset: u8,
        cut_thirds: usize,
        fix_len: bool,
        to_me: bool,
        fix_sum: bool,
    }

    fn chain_input() -> impl Strategy<Value = ChainInput> {
        (
            0usize..3,
            proptest::collection::vec((0u8..4, proptest::collection::vec(any::<u8>(), 30)), 0..=3),
            proptest::collection::vec(any::<u8>(), 20..=60),
            prop_oneof![9 => 5u8..=8, 1 => any::<u8>().prop_map(|b| b & 0x0f)],
            prop_oneof![5 => Just(0usize), 5 => 0usize..=8],
            prop_oneof![9 => Just(true), 1 => Just(false)],
            prop_oneof![9 => Just(true), 1 => Just(false)],
            prop_oneof![9 => Just(true), 1 => Just(false)],
        )
            .prop_map(
                |(link, exts, tcp, data_offset, cut_thirds, fix_len, to_me, fix_sum)| ChainInput {
                    link,
                    exts,
                    tcp,
                    data_offset,
                    cut_thirds,
                    fix_len,
                    to_me,
                    fix_sum,
                },
            )
    }

    fn build_chain(i: &ChainInput) -> (LinkType, Vec<u8>) {
        let link = LINKS[i.link];
        let mut tcp = i.tcp.clone();
        tcp[0..2].copy_from_slice(&80u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&40000u16.to_be_bytes());
        tcp[12] = i.data_offset << 4;
        let mut body = Vec::new();
        for (k, (units, fill)) in i.exts.iter().enumerate() {
            let len = (usize::from(*units) + 1) * 8;
            let next = if k + 1 < i.exts.len() { 0 } else { 6 };
            let mut h = vec![next, *units];
            h.extend(fill.iter().cycle().take(len - 2));
            body.extend(h);
        }
        let dst = if i.to_me { ME6 } else { ME6 ^ 1 };
        if i.fix_sum {
            tcp[16..18].copy_from_slice(&[0, 0]);
            let c = checksum_ipv6(THEM6, dst, 6, &tcp);
            tcp[16..18].copy_from_slice(&c.to_be_bytes());
        }
        body.extend(tcp);
        body.truncate(body.len().saturating_sub(3 * i.cut_thirds));
        let first = if i.exts.is_empty() { 6 } else { 0 };
        let plen = if i.fix_len { body.len() as u16 } else { 0xffff };
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&plen.to_be_bytes());
        p.extend_from_slice(&[first, 64]);
        p.extend_from_slice(&THEM6.to_be_bytes());
        p.extend_from_slice(&dst.to_be_bytes());
        p.extend(body);
        (link, with_link(link, p))
    }

    /// Насколько глубоко дошёл разбор.
    #[derive(Debug, Default, Clone, Copy)]
    struct Reach {
        total: usize,
        /// Вошёл в обход цепочки расширений (прошёл заголовок IPv6 и длину).
        chain: usize,
        /// Вышел из цепочки к заголовку TCP.
        past_chain: usize,
        /// Дошёл до проверки опций TCP (data offset и длина сегмента).
        tcp_options: usize,
    }

    fn run_chain(i: &ChainInput, r: &mut Reach) {
        let (link, f) = build_chain(i);
        let plan = plan6(link);
        let res = parse_reply(&f, link, &plan);
        let _ = parse_reply_with(&f, link, &plan, ChecksumPolicy::TrustHardware);
        r.total += 1;
        let early = matches!(
            res,
            Err(ParseError::Truncated("ipv6 header"))
                | Err(ParseError::BadIpVersion(_))
                | Err(ParseError::Ipv6PayloadBeyondFrame { .. })
        ) || f.len() < 40;
        if early {
            return;
        }
        r.chain += 1;
        if matches!(res, Err(ParseError::Truncated("ipv6 hop-by-hop header"))) {
            return;
        }
        r.past_chain += 1;
        if !matches!(
            res,
            Err(ParseError::Truncated("tcp header")) | Err(ParseError::BadTcpDataOffset(_))
        ) {
            r.tcp_options += 1;
        }
    }

    /// Вход декодеров NS/NA: опции произвольной длины, обрезка кратная 3, пересчёт длины и суммы ICMPv6.
    #[derive(Debug, Clone)]
    struct NdpInput {
        na: bool,
        opts: Vec<(u8, u8, Vec<u8>)>,
        cut_thirds: usize,
        fix_len: bool,
        fix_sum: bool,
        unspecified_src: bool,
        hop: u8,
    }

    fn ndp_input() -> impl Strategy<Value = NdpInput> {
        (
            any::<bool>(),
            proptest::collection::vec(
                (
                    prop_oneof![4 => Just(1u8), 4 => Just(2u8), 2 => any::<u8>()],
                    prop_oneof![7 => Just(1u8), 3 => 0u8..4],
                    proptest::collection::vec(any::<u8>(), 30),
                ),
                0..=3,
            ),
            prop_oneof![6 => Just(0usize), 4 => 0usize..=4],
            prop_oneof![9 => Just(true), 1 => Just(false)],
            prop_oneof![9 => Just(true), 1 => Just(false)],
            prop_oneof![9 => Just(false), 1 => Just(true)],
            prop_oneof![9 => Just(255u8), 1 => any::<u8>()],
        )
            .prop_map(
                |(na, opts, cut_thirds, fix_len, fix_sum, unspecified_src, hop)| NdpInput {
                    na,
                    opts,
                    cut_thirds,
                    fix_len,
                    fix_sum,
                    unspecified_src,
                    hop,
                },
            )
    }

    fn build_ndp(i: &NdpInput) -> Vec<u8> {
        let src = if i.unspecified_src { 0 } else { THEM6 };
        let mut icmp = vec![if i.na { 136 } else { 135 }, 0, 0, 0];
        icmp.extend_from_slice(&[if i.na { 0x60 } else { 0 }, 0, 0, 0]);
        icmp.extend_from_slice(&THEM6.to_be_bytes());
        for (ty, units, fill) in &i.opts {
            let len = (usize::from(*units).max(1)) * 8;
            let mut o = vec![*ty, *units];
            o.extend(fill.iter().cycle().take(len - 2));
            icmp.extend(o);
        }
        icmp.truncate(icmp.len().saturating_sub(3 * i.cut_thirds));
        if i.fix_sum && icmp.len() >= 4 {
            let c = checksum_ipv6(src, ME6, 58, &icmp);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
        }
        let plen = if i.fix_len { icmp.len() as u16 } else { 0xffff };
        let mut f = [&MAC_ME[..], &MAC_NH[..], &[0x86, 0xdd][..]].concat();
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        f.extend_from_slice(&plen.to_be_bytes());
        f.extend_from_slice(&[58, i.hop]);
        f.extend_from_slice(&src.to_be_bytes());
        f.extend_from_slice(&ME6.to_be_bytes());
        f.extend(icmp);
        f
    }

    #[derive(Debug, Default, Clone, Copy)]
    struct NdpReach {
        total: usize,
        /// Прошёл общую проверку (`common`): дошёл до проверок полей сообщения и опций.
        past_common: usize,
        /// Дошёл до разбора опций: успех, `BadOption` или `NoTargetLla`.
        options: usize,
    }

    fn run_ndp(i: &NdpInput, r: &mut NdpReach) {
        use rmasscan_core::ndp::NdpError as E;
        let f = build_ndp(i);
        let res = if i.na {
            decode_neighbor_advertisement(&f).map(|_| ())
        } else {
            decode_neighbor_solicitation(&f).map(|_| ())
        };
        // Остальные точки входа на том же кадре: не должны паниковать.
        let _ = decode_neighbor_solicitation(&f);
        let _ = decode_neighbor_advertisement(&f);
        let _ = answer_neighbor_solicitation(&f, MAC_ME, ME6);
        let mut p = PendingNdp::new(MAC_ME, ME6, THEM6);
        let _ = p.offer(&f);
        let plan = plan6(LinkType::Ethernet);
        let _ = parse_reply(&f, LinkType::Ethernet, &plan);
        r.total += 1;
        let before_common = matches!(
            res,
            Err(E::Truncated(_)
                | E::NotIpv6(_)
                | E::NotIcmpv6(_)
                | E::PayloadBeyondFrame { .. }
                | E::WrongType(_)
                | E::HopLimit(_)
                | E::Code(_)
                | E::Length(_)
                | E::Checksum)
        );
        if before_common {
            return;
        }
        r.past_common += 1;
        if matches!(res, Ok(()) | Err(E::BadOption | E::NoTargetLla)) {
            r.options += 1;
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// `parse_reply` на структурных кадрах IPv6 с цепочкой расширений.
        #[test]
        fn ipv6_extension_chain_frames_never_panic(i in chain_input()) {
            run_chain(&i, &mut Reach::default());
        }

        /// Декодеры NS/NA и ответчик на кадрах с пересчитанными длиной и суммой.
        #[test]
        fn ndp_frames_with_valid_checksum_never_panic(i in ndp_input()) {
            run_ndp(&i, &mut NdpReach::default());
        }
    }

    /// Критерий задачи: не меньше половины входов доходят до цепочки расширений и до разбора опций. Числа
    /// печатаются (`--nocapture`) и попадают в отчёт.
    #[test]
    fn deep_ipv6_generators_reach_the_chain_and_the_options() {
        let reach_cell = std::cell::RefCell::new(Reach::default());
        let nreach_cell = std::cell::RefCell::new(NdpReach::default());
        // Свой прогонщик на каждую стратегию: отработавший прогонщик новых случаев не запускает.
        let new_runner = || {
            TestRunner::new(Config {
                cases: 4000,
                ..Config::default()
            })
        };
        new_runner()
            .run(&chain_input(), |i| {
                run_chain(&i, &mut reach_cell.borrow_mut());
                Ok(())
            })
            .unwrap();
        new_runner()
            .run(&ndp_input(), |i| {
                run_ndp(&i, &mut nreach_cell.borrow_mut());
                Ok(())
            })
            .unwrap();
        let (reach, nreach) = (*reach_cell.borrow(), *nreach_cell.borrow());
        println!(
            "reach parse_reply: total={} chain={} past_chain={} tcp_options={}",
            reach.total, reach.chain, reach.past_chain, reach.tcp_options
        );
        println!(
            "reach ndp: total={} past_common={} options={}",
            nreach.total, nreach.past_common, nreach.options
        );
        assert!(reach.chain * 2 >= reach.total, "{reach:?}");
        assert!(reach.past_chain * 2 >= reach.total, "{reach:?}");
        assert!(reach.tcp_options * 2 >= reach.total, "{reach:?}");
        assert!(nreach.past_common * 2 >= nreach.total, "{nreach:?}");
        assert!(nreach.options * 2 >= nreach.total, "{nreach:?}");
    }
}

// ---------- ARP responder for our IPv4 source addresses (banners 4b, task 14a) ----------

mod arp_responder {
    use super::*;
    use rmasscan_core::probe::NicBinding;
    use rmasscan_core::receive::arp_reply_for;

    const ROUTER: u32 = 0x0a00_0001;
    const ROUTER_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];

    fn plan_range(link: LinkType, last: u32) -> ReadyPlan {
        let plan = plan_for(link);
        let mut nic = NicBinding::from(plan.binding().clone());
        nic.source_ipv4_last = last;
        ReadyPlan::new_cli(plan.effective().clone(), vec![nic]).unwrap()
    }

    /// Запрос шлюза «кто имеет `tpa`» (C отвечает на `tpa` из диапазона источника, `src/main.c:829`, `:878-887`).
    fn who_has(tpa: u32) -> [u8; ARP_FRAME_LEN] {
        encode_request(ROUTER_MAC, ROUTER, tpa)
    }

    #[test]
    fn answers_a_request_for_the_source_address_with_the_adapter_mac() {
        let plan = plan_for(LinkType::Ethernet);
        let r = arp_reply_for(&who_has(IP_ME), LinkType::Ethernet, &plan).expect("reply");
        assert_eq!(r, encode_reply(MAC_ME, IP_ME, ROUTER_MAC, ROUTER));
        assert_eq!(
            arp_reply_for(&who_has(IP_ME + 1), LinkType::Ethernet, &plan),
            None
        );
        assert_eq!(
            arp_reply_for(&who_has(IP_THEM), LinkType::Ethernet, &plan),
            None
        );
        // Ответ ARP (opcode 2) ответчик не трогает: это путь ARP-скана.
        let reply = encode_reply(ROUTER_MAC, ROUTER, MAC_ME, IP_ME);
        assert_eq!(arp_reply_for(&reply, LinkType::Ethernet, &plan), None);
    }

    /// `is_my_ip` это диапазон `--adapter-ip A-B` (`src/stack-src.c:8-13`): каждый адрес диапазона отвечает собой.
    #[test]
    fn answers_for_every_address_of_an_adapter_ip_range() {
        let plan = plan_range(LinkType::Ethernet, IP_ME + 3);
        for ip in IP_ME..=IP_ME + 3 {
            let r = arp_reply_for(&who_has(ip), LinkType::Ethernet, &plan).expect("reply");
            assert_eq!(r, encode_reply(MAC_ME, ip, ROUTER_MAC, ROUTER));
        }
        assert_eq!(
            arp_reply_for(&who_has(IP_ME - 1), LinkType::Ethernet, &plan),
            None
        );
        assert_eq!(
            arp_reply_for(&who_has(IP_ME + 4), LinkType::Ethernet, &plan),
            None
        );
    }

    /// ARP бывает только в Ethernet: у Null и Raw `preprocess_frame` его не ищет (`src/proto-preprocess.c:508-541`).
    #[test]
    fn no_reply_on_null_or_raw_links() {
        for link in [LinkType::Null, LinkType::Raw] {
            let plan = plan_for(link);
            assert_eq!(arp_reply_for(&who_has(IP_ME), link, &plan), None);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        #[test]
        fn arp_reply_for_never_panics(f in proptest::collection::vec(any::<u8>(), 0..1600)) {
            for link in [LinkType::Ethernet, LinkType::Null, LinkType::Raw] {
                let _ = arp_reply_for(&f, link, &plan_for(link));
            }
        }
    }
}
