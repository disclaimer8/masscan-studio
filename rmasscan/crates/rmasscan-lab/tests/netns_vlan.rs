//! Live 802.1Q segment without a VLAN device: `rmasscan --vlan` resolves its gateway by a tagged ARP exchange. The
//! test is `#[ignore]` and runs as root in namespaces of its own (see `netns`); the kernel needs no 8021q module:
//!
//! ```text
//! cargo build --locked -p rmasscan-cli
//! RMASSCAN_BIN=$PWD/target/debug/rmasscan cargo test --locked -p rmasscan-lab --test netns_vlan -- --ignored --nocapture
//! ```
#![cfg(target_os = "linux")]

mod netns;

use netns::{Frame, Gateway, OPEN_PORT, Space, scan, sealed};

const VLAN: u16 = 42;
const GATEWAY: Gateway = Gateway {
    iface: "vp0",
    ip: [198, 18, 0, 254],
    mac: [2, 0, 0, 0, 0, 0xfe],
    vlan: Some(VLAN),
};
const TARGET: [u8; 4] = [203, 0, 113, 7];

/// What the witness saw between the scanner and the gateway: `Err` names the first thing that is wrong. `scanner` is
/// the scanner's MAC; frames of other ethertypes (a kernel with IPv6 multicasts on every link) are not judged.
fn judge(frames: &[Vec<u8>], scanner: [u8; 6]) -> Result<(), String> {
    let seen: Vec<Frame> = frames.iter().filter_map(|f| Frame::parse(f)).collect();
    let sent = |f: &&Frame| f.src == scanner && matches!(f.ethertype, 0x0800 | 0x0806);
    if let Some(f) = seen.iter().filter(sent).find(|f| f.vlan != Some(VLAN)) {
        return Err(format!("scanner frame with tag {:?}", f.vlan));
    }
    let at = |what: &str, is: &dyn Fn(&Frame) -> bool| {
        let n = seen.iter().position(is);
        n.ok_or_else(|| format!("no {what}"))
    };
    let request = at("ARP request", &|f| {
        f.src == scanner && f.dst == [0xff; 6] && f.arp_request_for(GATEWAY.ip)
    })?;
    let reply = at("tagged ARP reply", &|f| {
        f.src == GATEWAY.mac
            && f.dst == scanner
            && f.vlan == Some(VLAN)
            && f.ethertype == 0x0806
            && f.body[7] == 2
    })?;
    for port in [OPEN_PORT, OPEN_PORT + 1] {
        let syn = at("SYN to the gateway's MAC", &|f| {
            f.is_syn() && f.dst == GATEWAY.mac && f.dst_ip() == TARGET && f.dst_port() == port
        })?;
        if !(request < reply && reply < syn) {
            return Err(format!("order: {request}, {reply}, SYN to {port} at {syn}"));
        }
    }
    Ok(())
}

/// The scanner's MAC from its own report: `[+] source-mac = 02-…-01 (detected)`.
fn source_mac(stderr: &str) -> [u8; 6] {
    let mac = stderr
        .lines()
        .find_map(|l| l.strip_prefix("[+] source-mac = "))
        .and_then(|l| l.split(' ').next())
        .expect("source-mac");
    let bytes: Vec<u8> = mac
        .split('-')
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

/// The gateway's MAC is not given and the gateway answers only frames of VLAN 42. With `--vlan 42` the ARP request is
/// tagged, the tagged reply gives the MAC, the SYNs go to it and the open port is recorded; without `--vlan` the same
/// scan ends without an ARP answer.
#[test]
#[ignore = "scans in its own network namespace: needs root and RMASSCAN_BIN"]
fn the_gateway_of_a_tagged_segment_is_resolved_by_arp() {
    sealed("the_gateway_of_a_tagged_segment_is_resolved_by_arp", || {
        let peer = Space::new();
        peer.veth("vs0", "198.18.0.1/24", GATEWAY.iface);
        let _gateway = peer.respond(&GATEWAY);
        let run = |vlan: &[&str]| {
            let witness = peer.capture(GATEWAY.iface);
            let base = [
                "203.0.113.7",
                "-p80,81",
                "--adapter",
                "vs0",
                "--router-ip",
                "198.18.0.254",
                "--rate",
                "100",
                "--wait",
                "1",
                "--seed",
                "1",
                "-oL",
                "-",
            ];
            let out = scan(&[&base, vlan].concat());
            let (stdout, stderr) = (out.stdout, out.stderr);
            (
                out.status.code(),
                String::from_utf8(stdout).unwrap(),
                String::from_utf8(stderr).unwrap(),
                witness.frames(),
            )
        };

        let pcap = std::env::temp_dir().join(format!("netns-vlan-{}.pcap", std::process::id()));
        let (code, list, err, frames) = run(&["--vlan", "42", "--pcap", pcap.to_str().unwrap()]);
        // Both answers are recorded with the tag, the full-size one of the open port too.
        let bytes = std::fs::read(&pcap).unwrap();
        std::fs::remove_file(&pcap).unwrap();
        let (_, saved) = rmasscan_lab::pcap::read_pcap_records(&bytes).unwrap();
        let mut sizes: Vec<usize> = saved.iter().map(|(_, f)| f.len()).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, [60, 1518]);
        assert!(
            saved
                .iter()
                .all(|(_, f)| Frame::parse(f).unwrap().vlan == Some(VLAN))
        );
        assert_eq!(code, Some(0));
        assert!(
            err.contains("[+] router-mac = 02-00-00-00-00-fe (arp: "),
            "{err}"
        );
        let open: Vec<&str> = list.lines().filter(|l| l.starts_with("open")).collect();
        assert_eq!(open.len(), 1, "{list}");
        assert!(open[0].starts_with("open tcp 80 203.0.113.7 "), "{list}");
        let scanner = source_mac(&err);
        judge(&frames, scanner).unwrap();
        // The gateway asks for the scanner's address in a tagged frame: like C, the scanner stays silent.
        let seen: Vec<Frame> = frames.iter().filter_map(|f| Frame::parse(f)).collect();
        assert!(
            seen.iter()
                .any(|f| f.src == GATEWAY.mac && f.arp_request_for([198, 18, 0, 1])),
            "the gateway asks"
        );
        assert!(
            !seen
                .iter()
                .any(|f| f.src == scanner && f.ethertype == 0x0806 && f.body[7] == 2),
            "a tagged ARP request got a reply"
        );

        // An ARP scan of the tagged segment reports the host that answers there.
        let arp = scan(&[
            "--arp",
            "198.18.0.254",
            "--adapter",
            "vs0",
            "--vlan",
            "42",
            "--wait",
            "1",
            "-oL",
            "-",
        ]);
        let hosts = String::from_utf8(arp.stdout).unwrap();
        assert_eq!(arp.status.code(), Some(0));
        assert!(hosts.contains(" 198.18.0.254 "), "{hosts}");

        let (code, list, err, frames) = run(&[]);
        assert_eq!(code, Some(1));
        assert!(err.contains("FAIL: ARP timed-out resolving MAC address"));
        assert!(!list.contains("open"), "{list}");
        let seen: Vec<Frame> = frames.iter().filter_map(|f| Frame::parse(f)).collect();
        assert!(
            seen.iter()
                .any(|f| f.vlan.is_none() && f.arp_request_for(GATEWAY.ip)),
            "the control asks without a tag"
        );
        assert!(!seen.iter().any(|f| f.src == GATEWAY.mac || f.is_syn()));
    });
}

/// The offline half: the responder's frames are what the scanner's decoder expects, and the verdict rejects a capture
/// with a wrong tag, a missing reply or a SYN before the reply.
#[test]
fn the_verdict_accepts_only_a_fully_tagged_exchange() {
    let scanner = [2, 0, 0, 0, 0, 1];
    let me = u32::from_be_bytes([198, 18, 0, 1]);
    let gw = u32::from_be_bytes(GATEWAY.ip);
    let request = |vlan| rmasscan_core::arp::encode_request_vlan(scanner, me, gw, vlan).to_vec();
    let syn = |port: u16| {
        let mut f = [&GATEWAY.mac[..], &scanner, &[0x81, 0, 0, 42, 8, 0, 0x45]].concat();
        f.resize(60, 0);
        f[18 + 9] = 6;
        f[18 + 12..18 + 16].copy_from_slice(&me.to_be_bytes());
        f[18 + 16..18 + 20].copy_from_slice(&TARGET);
        f[18 + 22..18 + 24].copy_from_slice(&port.to_be_bytes());
        f[18 + 33] = 2;
        f
    };
    let reply = GATEWAY.answer(&request(Some(42))).expect("answered");
    let mut pending =
        rmasscan_core::arp::PendingResolve::new_vlan(scanner, me, gw, Some(u32::from(VLAN)));
    assert_eq!(pending.offer(&reply), Some(GATEWAY.mac));
    assert_eq!(GATEWAY.answer(&request(None)), None, "untagged");
    assert_eq!(GATEWAY.answer(&request(Some(43))), None, "another VLAN");
    let syn_ack = GATEWAY.answer(&syn(80)).unwrap();
    assert_eq!((syn_ack[18 + 33], syn_ack[18 + 27]), (0x12, 1));
    assert_eq!(GATEWAY.answer(&syn(81)).unwrap()[18 + 33], 0x14);

    let good = vec![request(Some(42)), reply.clone(), syn(80), syn(81)];
    assert_eq!(judge(&good, scanner), Ok(()));
    let mut untagged = good.clone();
    untagged[0] = request(None);
    assert!(judge(&untagged, scanner).is_err());
    let mut other = good.clone();
    other[2][15] = 43;
    assert!(judge(&other, scanner).is_err());
    let mut mute = good.clone();
    mute.remove(1);
    assert!(judge(&mute, scanner).is_err());
    assert!(judge(&good[..3], scanner).is_err(), "a SYN is missing");
    let early = vec![request(Some(42)), syn(80), reply, syn(81)];
    assert!(judge(&early, scanner).is_err());
}
