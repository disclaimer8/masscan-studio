//! Sealed network namespaces for the live tests `netns_nexthop` and `netns_vlan` (Linux, root, `ip` and `tcpdump`).
//!
//! A test re-executes itself under `unshare` with private network, mount and pid namespaces, so no host interface,
//! route or sysctl is reachable, and everything it starts (peers, captures, scanners) dies with it: `--kill-child`
//! kills the first process of the pid namespace, and the kernel kills the rest. Nothing is restored on the host because
//! nothing is changed there. The peer side of every veth pair lives in one more namespace ([`Space`]).
//!
//! The peer is a raw responder, not a kernel stack: it answers ARP for one gateway address and TCP SYN routed through
//! it. Its frames are built here byte by byte, independently of the codecs under test, and the witness is `tcpdump`.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rmasscan_core::{packet::LinkType, probe::AdapterBinding};
use rmasscan_lab::{dump, link, pcap};
use rmasscan_net::lab_io::open_explicit_visible_to_taps;

/// The network namespace of the process that started the test; set only inside the sealed one.
const HOST_NS: &str = "RMASSCAN_NETNS_HOST";
/// Scratch directory of one test, created outside and removed with it.
const DIR: &str = "RMASSCAN_NETNS_DIR";
const RESPONDER: &str = "RMASSCAN_NETNS_RESPONDER";
/// The scanner under test: an `rmasscan` binary built from the same tree.
const SCANNER: &str = "RMASSCAN_BIN";
const DONE: &str = "NETNS-BODY-DONE";
const SEALED_LIMIT: Duration = Duration::from_secs(100);
const STEP_LIMIT: Duration = Duration::from_secs(5);

pub const OPEN_PORT: u16 = 80;

fn net_ns(pid: &str) -> String {
    fs::read_link(format!("/proc/{pid}/ns/net"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Polls `ready` for at most [`STEP_LIMIT`].
pub fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + STEP_LIMIT;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs `body` inside its own namespaces. `test` is the full name of the calling `#[ignore]` test.
pub fn sealed(test: &str, body: fn()) {
    if let Ok(host) = std::env::var(HOST_NS) {
        assert!(!host.is_empty(), "the host namespace is known");
        assert_ne!(net_ns("self"), host, "not in a namespace of its own");
        let links = ip(&["-o", "link"]);
        assert_eq!(links.lines().count(), 1, "only lo is expected:\n{links}");
        ip(&["link", "set", "lo", "up"]);
        body();
        println!("{DONE}");
        return;
    }
    assert_eq!(rmasscan_net::effective_uid(), 0, "NOT RUN: needs root");
    let dir = std::env::temp_dir().join(format!("rmasscan-netns-{}-{test}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let log = dir.join("sealed.log");
    let out = fs::File::create(&log).unwrap();
    let mut child = Command::new("unshare")
        .args(["--net", "--mount", "--pid", "--fork", "--kill-child"])
        .args(["--mount-proc", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--ignored", "--nocapture"])
        .env(HOST_NS, net_ns("self"))
        .env(DIR, &dir)
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .spawn()
        .expect("unshare");
    let deadline = Instant::now() + SEALED_LIMIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let log = text(&fs::read(&log).unwrap());
    fs::remove_dir_all(&dir).unwrap();
    println!("{log}");
    // The marker proves that the body ran: a filter that matches no test also exits 0.
    assert!(
        status.is_some_and(|s| s.success()) && log.contains(DONE),
        "sealed run failed: {status:?}"
    );
}

fn checked(mut cmd: Command) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(out.status.success(), "{cmd:?}: {}", text(&out.stderr));
    text(&out.stdout)
}

/// `ip ARGS` in the scanner's namespace.
pub fn ip(args: &[&str]) -> String {
    let mut c = Command::new("ip");
    c.args(args);
    checked(c)
}

/// The peer's network namespace, held by a sleeping process.
pub struct Space(Child);

impl Space {
    pub fn new() -> Self {
        let child = Command::new("unshare")
            .args(["--net", "--", "sleep", "600"])
            .stdin(Stdio::null())
            .spawn()
            .expect("unshare");
        let (own, pid) = (net_ns("self"), child.id().to_string());
        wait_for("the peer namespace", || {
            let ns = net_ns(&pid);
            !ns.is_empty() && ns != own
        });
        Space(child)
    }

    fn enter(&self, program: &str) -> Command {
        let mut c = Command::new("nsenter");
        c.arg(format!("--net=/proc/{}/ns/net", self.0.id()))
            .arg("--")
            .arg(program);
        c
    }

    pub fn ip(&self, args: &[&str]) -> String {
        let mut c = self.enter("ip");
        c.args(args);
        checked(c)
    }

    /// A veth pair with `here` up in the scanner's namespace under `addr` and `there` up in the peer's.
    pub fn veth(&self, here: &str, addr: &str, there: &str) {
        let pid = self.0.id().to_string();
        ip(&[
            "link", "add", here, "type", "veth", "peer", "name", there, "netns", &pid,
        ]);
        ip(&["addr", "add", addr, "dev", here]);
        self.ip(&["link", "set", there, "up"]);
        ip(&["link", "set", here, "up"]);
    }

    /// Starts [`responder_role`] of this test binary on `cfg.iface` and waits until its socket is open.
    pub fn respond(&self, cfg: &Gateway) -> Running {
        let exe = std::env::current_exe().unwrap();
        let mut child = self
            .enter(exe.to_str().unwrap())
            .args(["--exact", "netns::responder_role", "--ignored"])
            .arg("--nocapture")
            .env(RESPONDER, cfg.encode())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("RESPONDER-READY") {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "responder died");
        }
        Running(child)
    }

    /// Starts `tcpdump` on the peer end `iface`.
    pub fn capture(&self, iface: &str) -> Capture {
        let dir = PathBuf::from(std::env::var(DIR).unwrap());
        let n = fs::read_dir(&dir).unwrap().count();
        let pcap = dir.join(format!("{iface}-{n}.pcap"));
        let log = pcap.with_extension("log");
        let argv = dump::tcpdump_argv(iface, pcap.to_str().unwrap());
        let child = self
            .enter(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        wait_for("tcpdump", || {
            fs::read_to_string(&log).is_ok_and(|s| s.contains("listening on"))
        });
        Capture {
            run: Running(child),
            pcap,
        }
    }
}

impl Drop for Space {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A helper process, killed when it goes out of scope.
pub struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Capture {
    run: Running,
    pcap: PathBuf,
}

impl Capture {
    /// Stops the witness and returns the frames in wire order.
    pub fn frames(mut self) -> Vec<Vec<u8>> {
        std::thread::sleep(Duration::from_millis(300));
        let mut stop = Command::new("kill");
        stop.args(["-INT", &self.run.0.id().to_string()]);
        checked(stop);
        assert!(self.run.0.wait().unwrap().success(), "tcpdump");
        let (_, frames) = pcap::read_pcap_records(&fs::read(&self.pcap).unwrap()).unwrap();
        frames.into_iter().map(|(_, f)| f).collect()
    }
}

/// Runs the scanner in the current namespace; every scan of these tests ends by itself within seconds.
pub fn scan(args: &[&str]) -> Output {
    let bin = std::env::var_os(SCANNER).expect("NOT RUN: RMASSCAN_BIN names the scanner to test");
    assert!(Path::new(&bin).is_absolute(), "RMASSCAN_BIN is absolute");
    let out = Command::new("timeout")
        .arg("30")
        .arg(bin)
        .args(args)
        .current_dir(std::env::var(DIR).unwrap())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    println!("$ rmasscan {}\n{}", args.join(" "), text(&out.stderr));
    out
}

/// The gateway one responder plays.
pub struct Gateway {
    pub iface: &'static str,
    pub ip: [u8; 4],
    pub mac: [u8; 6],
    /// Answers only frames that carry exactly this 802.1Q id (`None`: only untagged ones) and tags its answers.
    pub vlan: Option<u16>,
}

impl Gateway {
    fn encode(&self) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let vlan = self.vlan.map_or("-".into(), |v| v.to_string());
        format!("{} {} {} {vlan}", self.iface, hex(&self.ip), hex(&self.mac))
    }

    /// The answer to one frame: an ARP reply for the gateway address; for a TCP SYN sent to the gateway's MAC,
    /// SYN-ACK from [`OPEN_PORT`] and RST from every other port.
    pub fn answer(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let f = Frame::parse(frame)?;
        if f.vlan != self.vlan {
            return None;
        }
        let mut out = f.src.to_vec();
        out.extend(self.mac);
        if let Some(id) = self.vlan {
            out.extend([0x81, 0x00]);
            out.extend(id.to_be_bytes());
        }
        if f.arp_request_for(self.ip) {
            out.extend([0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2]);
            out.extend(self.mac);
            out.extend(self.ip);
            // Sender MAC and IP of the request.
            out.extend(&f.body[8..18]);
        } else if f.is_syn() && f.dst == self.mac {
            let (p, open) = (f.body, f.dst_port() == OPEN_PORT);
            // On a tagged segment the open port's answer fills the MTU: 1514 bytes and the tag.
            let len: u16 = if open && self.vlan.is_some() {
                1500
            } else {
                40
            };
            let mut tcp = [&p[22..24], &p[20..22], &[0, 0, 0, 1]].concat();
            let ack = u32::from_be_bytes(p[24..28].try_into().unwrap()).wrapping_add(1);
            tcp.extend(ack.to_be_bytes());
            tcp.extend([0x50, if open { 0x12 } else { 0x14 }]);
            tcp.extend([0x04, 0x00, 0, 0, 0, 0]);
            tcp.resize(usize::from(len) - 20, 0);
            let seg = (len - 20).to_be_bytes();
            let pseudo = [&p[16..20], &p[12..16], &[0, 6], &seg, &tcp].concat();
            tcp[16..18].copy_from_slice(&checksum(&pseudo));
            let mut ip = [
                &[0x45, 0],
                &len.to_be_bytes()[..],
                &[0, 0, 0, 0, 64, 6, 0, 0],
                &p[16..20],
                &p[12..16],
            ]
            .concat();
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum);
            out.extend([0x08, 0x00]);
            out.extend(ip);
            out.extend(tcp);
        } else {
            return None;
        }
        out.resize(out.len().max(60), 0);
        Some(out)
    }

    /// The question of a gateway with a VLAN about the sender of a SYN, tagged as its answers are.
    pub fn who_has_scanner(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let f = Frame::parse(frame)?;
        let vlan = self.vlan?;
        if f.vlan != Some(vlan) || !f.is_syn() {
            return None;
        }
        let target = u32::from_be_bytes(f.body[12..16].try_into().unwrap());
        let me = u32::from_be_bytes(self.ip);
        Some(
            rmasscan_core::arp::encode_request_vlan(self.mac, me, target, Some(vlan.into()))
                .to_vec(),
        )
    }
}

/// The Internet checksum of an even-length buffer.
fn checksum(b: &[u8]) -> [u8; 2] {
    let mut s: u32 = b
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    (!(s as u16)).to_be_bytes()
}

/// The fields of an Ethernet frame with at most one 802.1Q tag that these tests look at.
pub struct Frame<'a> {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub vlan: Option<u16>,
    pub ethertype: u16,
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn parse(f: &'a [u8]) -> Option<Self> {
        let be = |o: usize| Some(u16::from_be_bytes(f.get(o..o + 2)?.try_into().ok()?));
        let (vlan, at) = match be(12)? {
            0x8100 => (Some(be(14)? & 0x0fff), 16),
            _ => (None, 12),
        };
        Some(Frame {
            dst: f[..6].try_into().ok()?,
            src: f[6..12].try_into().ok()?,
            vlan,
            ethertype: be(at)?,
            body: &f[at + 2..],
        })
    }

    pub fn arp_request_for(&self, ip: [u8; 4]) -> bool {
        self.ethertype == 0x0806
            && self.body.len() >= 28
            && self.body[..8] == [0, 1, 8, 0, 6, 4, 0, 1]
            && self.body[24..28] == ip
    }

    /// A TCP SYN without ACK behind a 20-byte IPv4 header.
    pub fn is_syn(&self) -> bool {
        self.ethertype == 0x0800
            && self.body.len() >= 40
            && self.body[0] == 0x45
            && self.body[9] == 6
            && self.body[33] & 0x12 == 0x02
    }

    pub fn dst_ip(&self) -> [u8; 4] {
        self.body[16..20].try_into().unwrap()
    }

    pub fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.body[22], self.body[23]])
    }
}

/// Not a test: the body of the peer process started by [`Space::respond`]. Runs until it is killed.
#[test]
#[ignore = "the peer role of the live namespace tests"]
fn responder_role() {
    let Ok(cfg) = std::env::var(RESPONDER) else {
        return;
    };
    let v: Vec<&str> = cfg.split(' ').collect();
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let gateway = Gateway {
        iface: v[0].to_owned().leak(),
        ip: hex(v[1]).try_into().unwrap(),
        mac: hex(v[2]).try_into().unwrap(),
        vlan: v[3].parse().ok(),
    };
    // The gateway's MAC is not the interface's own (which sysfs of the mount namespace would not show here anyway).
    let binding = AdapterBinding {
        interface_id: gateway.iface.into(),
        link_type: LinkType::Ethernet,
        source_ipv4: u32::from_be_bytes(gateway.ip),
        source_mac: gateway.mac,
        next_hop_mac: [0; 6],
        source_ports: (0, 0),
    };
    let mut tx = open_explicit_visible_to_taps(&binding).unwrap().io.tx;
    // Frames are read from `tcpdump`, not from the adapter, so that the stand judges tags independently of the
    // adapter code under test.
    let argv = dump::tcpdump_argv(gateway.iface, "-");
    let mut tap = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(tap.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert_ne!(log.read_line(&mut line).unwrap(), 0, "tcpdump died");
    }
    println!("RESPONDER-READY");
    let mut frames = tap.stdout.take().unwrap();
    let mut header = [0u8; 24];
    frames.read_exact(&mut header).unwrap();
    let mut record = [0u8; 16];
    while frames.read_exact(&mut record).is_ok() {
        // The capture is written by this host in its own byte order.
        let len = u32::from_ne_bytes(record[8..12].try_into().unwrap());
        let mut frame = vec![0; len as usize];
        frames.read_exact(&mut frame).unwrap();
        if let Some(reply) = gateway.answer(&frame) {
            link::send_blocking(&mut *tx, &reply, STEP_LIMIT, &|| false).unwrap();
        }
        if let Some(ask) = gateway.who_has_scanner(&frame) {
            link::send_blocking(&mut *tx, &ask, STEP_LIMIT, &|| false).unwrap();
        }
    }
    // The capture ended: the interface went down or the test is over.
    tap.wait().unwrap();
}
