//! Live kernel: nexthop objects and groups, a dead first hop and unequal multipath weights, as `rmasscan` reads and
//! uses them. Both tests are `#[ignore]` and run as root in namespaces of their own (see `netns`):
//!
//! ```text
//! cargo build --locked -p rmasscan-cli
//! RMASSCAN_BIN=$PWD/target/debug/rmasscan cargo test --locked -p rmasscan-lab --test netns_nexthop -- --ignored --nocapture
//! ```
#![cfg(target_os = "linux")]

mod netns;

use std::net::Ipv4Addr;

use netns::{Frame, Gateway, Space, ip, scan, sealed, wait_for};
use rmasscan_net::{
    DetectError, NextHop, Overrides, Targets, detect, os_interfaces, os_route_table,
};

const VIA0: (&str, &str) = ("vs0", "198.18.1.2");
const VIA1: (&str, &str) = ("vs1", "198.18.2.2");
const PLAIN: &[&str] = &[
    "nexthop", "via", VIA0.1, "dev", VIA0.0, "weight", "1", "nexthop", "via", VIA1.1, "dev",
    VIA1.0, "weight", "10",
];

fn uplinks() -> Space {
    let peer = Space::new();
    peer.veth(VIA0.0, "198.18.1.1/24", "vr0");
    peer.veth(VIA1.0, "198.18.2.1/24", "vr1");
    peer
}

/// Nexthop objects 1 and 2 and the group 10 with weights 1 and 10.
fn nexthop_objects() {
    ip(&["nexthop", "add", "id", "1", "via", VIA0.1, "dev", VIA0.0]);
    ip(&["nexthop", "add", "id", "2", "via", VIA1.1, "dev", VIA1.0]);
    ip(&["nexthop", "add", "id", "10", "group", "1/2,10"]);
}

fn default_via(args: &[&str]) {
    ip(&[&["route", "replace", "default"], args].concat());
}

fn sysctl(name: &str, value: &str) {
    std::fs::write(format!("/proc/sys/net/ipv4/{name}"), value).unwrap();
}

/// The interface and gateway of the kernel's own choice for `dst` (`ip route get`).
fn kernel_hop(dst: Ipv4Addr) -> (String, String) {
    let out = ip(&["route", "get", &dst.to_string()]);
    let word = |key: &str| {
        let mut w = out.split_whitespace().skip_while(|w| *w != key);
        w.nth(1).unwrap_or_else(|| panic!("{out}")).to_owned()
    };
    (word("dev"), word("via"))
}

fn targets() -> impl Iterator<Item = Ipv4Addr> {
    (0..=255).map(|n| Ipv4Addr::new(203, 0, 113, n))
}

/// The default routes read from the kernel are exactly `want`, in this order, and every lookup agrees with the kernel.
/// Returns how many of the 256 targets the kernel sends through `vs0`.
fn check(what: &str, want: &[(&str, &str)]) -> usize {
    let routes = os_route_table().unwrap();
    let got: Vec<(String, String)> = routes
        .default_routes()
        .unwrap()
        .into_iter()
        .map(|r| (r.ifname, r.gateway.unwrap().to_string()))
        .collect();
    let want: Vec<(String, String)> = want.iter().map(|w| (w.0.into(), w.1.into())).collect();
    assert_eq!(got, want, "{what}:\n{}", ip(&["route"]));
    let mut first = 0;
    for dst in targets() {
        let r = routes.lookup(dst).unwrap().expect("routed");
        let hop = (r.ifname, r.gateway.unwrap().to_string());
        assert_eq!(hop, kernel_hop(dst), "{what}: {dst}");
        first += usize::from(hop.0 == VIA0.0);
    }
    println!("{what}: {got:?}, {first} of 256 targets via vs0");
    first
}

/// No frame is sent: only the route table is changed and read. With `nexthop_compat_mode` 0 the kernel dumps a nexthop
/// route with its id alone, so the hops come from `RTM_GETNEXTHOP`; with 1 (the default) it also expands them.
#[test]
#[ignore = "changes routes in its own network namespace: needs root"]
fn kernel_nexthop_routes_are_read_like_the_kernel_uses_them() {
    sealed(
        "kernel_nexthop_routes_are_read_like_the_kernel_uses_them",
        || {
            let peer = uplinks();
            for compat in ["0", "1"] {
                sysctl("nexthop_compat_mode", compat);
                nexthop_objects();
                default_via(&["nhid", "1"]);
                assert_eq!(check("one nexthop object", &[VIA0]), 256);
                default_via(&["nhid", "10"]);
                let first = check("nexthop group 1:10", &[VIA0, VIA1]);
                assert!((1..128).contains(&first), "weights 1:10, not {first}");

                // The kernel drops a nexthop object whose carrier is lost, out of its group too.
                peer.ip(&["link", "set", "vr0", "down"]);
                wait_for("nexthop 1 to go", || !ip(&["nexthop"]).contains("id 1 "));
                assert_eq!(check("group without its first hop", &[VIA1]), 0);
                peer.ip(&["link", "set", "vr0", "up"]);
                wait_for("the carrier", || {
                    !ip(&["-o", "link", "show", "vs0"]).contains("NO-CARRIER")
                });
                ip(&["route", "del", "default"]);
                ip(&["nexthop", "flush"]);
            }

            default_via(PLAIN);
            let first = check("multipath 1:10", &[VIA0, VIA1]);
            assert!((1..128).contains(&first), "weights 1:10, not {first}");

            // Without a carrier the hop is `linkdown`; by default the kernel still routes through it, and so do we. With
            // the sysctl set before the carrier is lost the same hop is dead too, and its share moves to the other one.
            for (ignore, live, hops) in [("0", "", &[VIA0, VIA1][..]), ("1", "dead ", &[VIA1])] {
                sysctl("conf/vs0/ignore_routes_with_linkdown", ignore);
                peer.ip(&["link", "set", "vr0", "down"]);
                wait_for("linkdown", || {
                    ip(&["route"]).contains(&format!("vs0 weight 1 {live}linkdown"))
                });
                let first = check(&format!("{live}linkdown first hop"), hops);
                assert_eq!(first > 0, ignore == "0");
                peer.ip(&["link", "set", "vr0", "up"]);
                wait_for("the carrier", || !ip(&["route"]).contains("linkdown"));
            }
            sysctl("conf/vs0/ignore_routes_with_linkdown", "0");

            // The interface itself is down: the hop stays in the route and is dead.
            ip(&["link", "set", "vs0", "down"]);
            assert!(ip(&["route"]).contains("vs0 weight 1 dead"));
            assert_eq!(check("dead first hop", &[VIA1]), 0);
        },
    );
}

fn one(dst: Ipv4Addr) -> Targets {
    Targets {
        first: dst,
        last: dst,
        single: true,
    }
}

/// Scans `dst` and requires that the scanner detected the hop `via`, that every SYN left through it and through no
/// other link, and that the answer was recorded.
fn scan_goes_via(peer: &Space, dst: Ipv4Addr, via: (&str, &str)) {
    let witnesses = [("vs0", peer.capture("vr0")), ("vs1", peer.capture("vr1"))];
    let target = dst.to_string();
    let out = scan(&[
        &target, "-p80,81", "--rate", "100", "--wait", "1", "--seed", "1", "-oL", "-",
    ]);
    assert!(out.status.success(), "{:?}", out.status);
    let err = String::from_utf8_lossy(&out.stderr);
    for line in [
        format!("[+] interface = {} (", via.0),
        format!("[+] router-ip = {} (route gateway)", via.1),
    ] {
        assert!(err.contains(&line), "no {line:?}");
    }
    let list = String::from_utf8_lossy(&out.stdout);
    let open: Vec<&str> = list.lines().filter(|l| l.starts_with("open")).collect();
    assert_eq!(open.len(), 1, "{list}");
    assert!(
        open[0].starts_with(&format!("open tcp 80 {dst} ")),
        "{list}"
    );
    for (iface, witness) in witnesses {
        let frames = witness.frames();
        let mut ports: Vec<u16> = frames
            .iter()
            .filter_map(|f| Frame::parse(f))
            .filter(|f| f.is_syn() && f.dst_ip() == dst.octets())
            .map(|f| f.dst_port())
            .collect();
        ports.sort_unstable();
        let want: &[u16] = if iface == via.0 { &[80, 81] } else { &[] };
        assert_eq!(ports, want, "SYN to {dst} seen behind {iface}");
    }
    println!("{dst}: scanned via {via:?}");
}

/// Scans through a 1:10 nexthop group: a single target takes the hop the kernel would take, a pair of targets that the
/// kernel splits between the hops is refused before any frame, and after the first hop dies its targets move over.
#[test]
#[ignore = "scans in its own network namespace: needs root and RMASSCAN_BIN"]
fn scans_follow_the_kernel_through_a_weighted_nexthop_group() {
    sealed(
        "scans_follow_the_kernel_through_a_weighted_nexthop_group",
        || {
            let peer = uplinks();
            sysctl("nexthop_compat_mode", "0");
            nexthop_objects();
            default_via(&["nhid", "10"]);
            let gateways = [
                Gateway {
                    iface: "vr0",
                    ip: [198, 18, 1, 2],
                    mac: [2, 0, 0, 0, 1, 2],
                    vlan: None,
                },
                Gateway {
                    iface: "vr1",
                    ip: [198, 18, 2, 2],
                    mac: [2, 0, 0, 0, 2, 2],
                    vlan: None,
                },
            ];
            let [first_hop, _second_hop] = gateways.each_ref().map(|g| peer.respond(g));

            let behind = |via: (&str, &str)| {
                targets()
                    .find(|t| kernel_hop(*t) == (via.0.into(), via.1.into()))
                    .expect("both hops are in use")
            };
            let (a, b) = (behind(VIA0), behind(VIA1));
            scan_goes_via(&peer, a, VIA0);
            scan_goes_via(&peer, b, VIA1);

            let (routes, ifaces) = (os_route_table().unwrap(), os_interfaces().unwrap());
            let split = Targets {
                first: a.min(b),
                last: a.max(b),
                single: false,
            };
            let refused = detect(
                &split,
                &Overrides::default(),
                routes.as_ref(),
                ifaces.as_ref(),
            );
            assert!(
                matches!(refused, Err(DetectError::SplitRoutes { .. })),
                "{refused:?}"
            );
            let out = scan(&[&a.to_string(), &b.to_string(), "-p80", "-oL", "-"]);
            assert_eq!(out.status.code(), Some(1), "split targets are refused");
            // Naming the link and its gateway is the way to scan both.
            let (a_text, b_text) = (a.to_string(), b.to_string());
            let out = scan(&[
                &a_text,
                &b_text,
                "-p80",
                "--adapter",
                VIA1.0,
                "--router-ip",
                VIA1.1,
                "--wait",
                "1",
                "-oL",
                "-",
            ]);
            let list = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(out.status.success());
            assert_eq!(
                list.lines()
                    .filter(|l| l.starts_with("open tcp 80 "))
                    .count(),
                2
            );

            drop(first_hop);

            peer.ip(&["link", "set", "vr0", "down"]);
            wait_for("nexthop 1 to go", || !ip(&["nexthop"]).contains("id 1 "));
            let d = detect(
                &one(a),
                &Overrides::default(),
                routes.as_ref(),
                ifaces.as_ref(),
            )
            .unwrap();
            assert_eq!(d.iface.name, VIA1.0);
            assert!(
                matches!(d.next_hop, NextHop::Resolve { ip, .. } if ip.to_string() == VIA1.1),
                "{:?}",
                d.next_hop
            );
            peer.ip(&["link", "set", "vr0", "up"]);
            scan_goes_via(&peer, a, VIA1);
        },
    );
}
