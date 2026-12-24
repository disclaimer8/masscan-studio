//! Живой путь CLI end-to-end на fake-бэкенде (AGPL-3.0): обнаружение → `[+]` → ARP → `ReadyPlan` → `open` → engine →
//! `Sink`, Ctrl-C (счётчик нажатий fake), `--offline` и `--iflist`. Синтетические таблицы маршрутов и интерфейсов,
//! `FakeAdapter` с ответчиком ARP и `reply_to_syn`, `ManualClock` для резолвера и engine, фиксированные энтропия и
//! время. Ни один тест не достигает ОС: `OsBackend` существует только в бинарнике, а `open` здесь выдаёт
//! `FakeAdapter` или паникует (`panic_on_open`).
//! Адреса и MAC только документационные (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) и локальные `02:…`,
//! кроме гостя n2 и Mac стенда m1: они воспроизводят лабораторные стенды (`198.18.0.0/30`), n2 ещё и NIC QEMU
//! (`10.0.2.0/24`, `52:54:00:…`).

#[path = "common/scratch.rs"]
mod scratch;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use scratch::Scratch;

use rmasscan_cli::args::{Cli, SeedPolicy};
use rmasscan_cli::live::{self, Backend};
use rmasscan_cli::output::{
    Interactive, OutputEnv, Pipeline, ServiceNames, Sink, Wall, discovered_line,
};
use rmasscan_cli::status::normalize_stderr_line;
use rmasscan_core::arp::{ArpOp, decode, encode_reply, encode_request};
use rmasscan_core::config::ScanConfig;
use rmasscan_core::packet::LinkType;
use rmasscan_core::probe::AdapterBinding;
use rmasscan_core::receive::{PortStatus, Reply};
use rmasscan_core::throttle::Clock;
use rmasscan_engine::fake::{
    FakeAdapter, HealthStep, ManualClock, RxStep, TxStep, port_unreachable_for, reply_to_echo,
    reply_to_sctp, reply_to_syn, reply_to_udp,
};
use rmasscan_engine::{AdapterPair, FailReason, Outcome, Progress, Reason, RxHealth};
use rmasscan_net::arp_resolve::{ArpPolicy, arp_binding};
use rmasscan_net::discover::{NextHopWhy, Source};
use rmasscan_net::{Iface, Interfaces, NetError, NextHop, Route, RouteTable};
use rmasscan_proto::BannerRecord;

const IF_NAME: &str = "eth0";
const IF_INDEX: u32 = 2;
const MY_MAC: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 1];
const MY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);
const GW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const GW_MAC: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 2];
const OFFLINE_MAC: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
const ENTROPY: u64 = 0x1234_5678_9abc_def1;
/// `40000 + 1_800_012_345 % 20000 = 52345`.
const UNIX_TIME: u64 = 1_800_012_345;
const TIME_PORT: u16 = 52345;
const T1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const T2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
/// Открытые порты фиктивной сети; остальное отвечает RST.
const OPEN: [(Ipv4Addr, u16); 2] = [(T1, 80), (T2, 81)];
/// Хосты, чей UDP-порт 53 отвечает датаграммой; остальные UDP-порты закрыты (ICMP Port Unreachable).
const OPEN_UDP: [Ipv4Addr; 1] = [T1];
/// Хосты, у которых порт SCTP 2905 отвечает INIT-ACK; остальные порты отвечают ABORT.
const OPEN_SCTP: [Ipv4Addr; 1] = [T2];
/// `--wait` идёт по `ManualClock` (пустой `recv` это 50 мс; 10 с это около 200 `recv`, миллисекунды реального
/// времени); при `--wait 0` RX engine выходит в той же итерации, где увидел конец TX, и ответы фиктивной сети, ещё
/// лежащие в очереди, теряются. Окно `--wait 10`, а не 1 (ревью задачи 14, I3): тесты на этих аргументах закрепляют
/// RST без состояния на каждый ответ (Р8), а RST последнего ответа уходит из очереди TX уже в окне ожидания. Часы
/// двигает опрос приёма (50 мс на пустой `recv` за ~100 мкс реального времени), поэтому под нагрузкой окно в 1 с
/// кончалось, пока TX стоял, и RST оставался в очереди (конец скана, как C). 10 с дают TX запас втрое больше худшего
/// ухода часов на нагрузочном прогоне ревью (3,8 с).
const LIVE: [&str; 4] = ["198.51.100.1-198.51.100.2", "-p80,81", "--wait", "10"];

fn route(gateway: Option<Ipv4Addr>) -> Route {
    Route {
        ifindex: IF_INDEX,
        ifname: IF_NAME.to_string(),
        gateway,
        local: false,
    }
}

fn eth0() -> Iface {
    Iface {
        name: IF_NAME.to_string(),
        index: IF_INDEX,
        device_id: IF_NAME.to_string(),
        description: None,
        mac: Some(MY_MAC),
        mac_masked: false,
        ethernet: true,
        up: true,
        ipv4: vec![MY_IP],
    }
}

fn lo() -> Iface {
    Iface {
        name: "lo".to_string(),
        index: 1,
        device_id: "lo".to_string(),
        description: None,
        mac: None,
        mac_masked: false,
        ethernet: false,
        up: true,
        ipv4: vec![Ipv4Addr::LOCALHOST],
    }
}

/// Таблица: правила (от, до, маршрут или None), первое подходящее; журнал lookup.
#[derive(Clone)]
struct FakeRoutes {
    rules: Vec<(u32, u32, Option<Route>)>,
    defaults: Vec<Route>,
    defaults_panic: bool,
    lookups: Arc<Mutex<Vec<Ipv4Addr>>>,
}

impl RouteTable for FakeRoutes {
    fn lookup(&self, dst: Ipv4Addr) -> Result<Option<Route>, NetError> {
        self.lookups.lock().unwrap().push(dst);
        let d = u32::from(dst);
        Ok(self
            .rules
            .iter()
            .find(|(a, b, _)| *a <= d && d <= *b)
            .and_then(|(_, _, r)| r.clone()))
    }
    fn default_routes(&self) -> Result<Vec<Route>, NetError> {
        assert!(!self.defaults_panic, "default_routes must not be consulted");
        Ok(self.defaults.clone())
    }
}

struct FakeIfaces(Vec<Iface>);

impl Interfaces for FakeIfaces {
    fn list(&self) -> Result<Vec<Iface>, NetError> {
        Ok(self.0.clone())
    }
}

/// Один открытый адаптер: binding, его фиктивный адаптер, сколько handle прежних адаптеров жили в момент открытия и
/// сколько раз до открытия опрошен счётчик Ctrl-C.
struct Opened {
    binding: AdapterBinding,
    adapter: FakeAdapter,
    alive_before: usize,
    polls_before: usize,
}

struct FakeBackend {
    routes: FakeRoutes,
    ifaces: Vec<Iface>,
    /// `routes()`/`interfaces()` паникуют: ОС не опрашивается.
    tables_panic: bool,
    /// `entropy64()`/`unix_time()` паникуют.
    entropy_and_time_panic: bool,
    panic_on_open: bool,
    open_error: Option<NetError>,
    /// Соседи, отвечающие на ARP (пусто: ARP-таймаут).
    neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    health: Option<HealthStep>,
    unix_time: u64,
    clock: Arc<ManualClock>,
    opened: Mutex<Vec<Opened>>,
    /// Каждый вызов `open`, до любой ошибки.
    attempts: Mutex<Vec<AdapterBinding>>,
    /// Общий журнал TX: каждый успешно отправленный кадр любого адаптера, по порядку.
    tx: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Нажатия Ctrl-C, которые видит `interrupts()`; поднимают их тест или ответчик ARP (`press_during_arp`).
    presses: Arc<AtomicU32>,
    /// Вызовы `interrupts()`.
    polls: Arc<AtomicUsize>,
    /// Ctrl-C во время ARP: уход ARP-запроса считается одним нажатием.
    press_during_arp: bool,
    /// Цели молчат: SYN остаётся без ответа (ARP отвечает как обычно).
    silent_targets: bool,
    /// Ctrl-C посреди передачи (Р4, Задача 4).
    press_in_tx: Option<PressInTx>,
    /// С `press_in_tx`: адаптер сценария перед нажатием ждёт, пока первый открытый адаптер отправит столько SYN.
    hold_for_peer: Option<usize>,
    /// Записи `paused.conf`: показание часов на момент записи и содержимое. Диска фейк не касается.
    paused_writes: Mutex<Vec<(u64, String)>>,
    /// Ошибка записи `paused.conf`: запись не сохраняется.
    paused_write_error: Option<String>,
    /// Файл `--pcap` в памяти: байты и имена, под которыми его открывали.
    pcap: Arc<Mutex<Vec<u8>>>,
    pcap_opened: Mutex<Vec<String>>,
    /// На каждый SYN сверх обычного ответа приходят RST с плохим cookie на наш `ip:port` и кадр на чужой адрес.
    inject_noise: bool,
    /// Передача встаёт после этого SYN адаптера скана, пока цикл событий CLI не опросит `interrupts()` ещё
    /// [`STALL_POLLS`] раз: строка статуса видит позицию посреди передачи (приём и часы идут дальше).
    stall_tx_at: Option<usize>,
    /// Ответы для баннеров UDP: `T1:53` отвечает DNS version.bind CHAOS TXT `9.18.24` с id зонда, `T1:9999` датаграммой
    /// `hello`; остальное как обычно.
    udp_banners: bool,
    /// Пир TCP с настоящими номерами (задача 14): кадры TCP поверх IPv4 адаптера скана идут ему, а не в `respond`.
    tcp_peer: Option<Arc<Mutex<TcpPeer>>>,
    /// Сценарий отправки адаптера скана (`FakeAdapter::script_tx`), по шагу на кадр.
    scan_tx_script: Vec<TxStep>,
    /// Пачка SYN-ACK (ревью задачи 14, M1): адаптер скана молчит, пока не уйдёт столько SYN, и с последним отвечает
    /// SYN-ACK на все разом. Тогда же часы перестают идти от снов (`ManualClock::set_hold`), и их двигает только пустой
    /// `recv` приёма: вся пачка разбирается до первого шага часов, внутри окна `--wait`, при любой загрузке машины.
    synack_burst: Option<usize>,
    /// Каждое чтение `unix_time()` прибавляет секунду: время записи не может совпасть случайно.
    tick_time: bool,
    ticks: AtomicU64,
    /// Шлюз не знает MAC адреса источника (задача 14a): на первый SYN адаптера скана он присылает этот ARP-запрос
    /// «кто имеет» (и за ним кадр не ARP, [`GATE_TRAILER`]) и держит ответы на SYN, пока сканер не ответит ARP-ответом
    /// от этого адреса; ответ и всё, что было удержано, идут в RX сразу за ним. TX стоит в хуке первого SYN, пока RX не
    /// снимет хвост, то есть пока запрос не разобран: ответ может уйти до второго SYN, если TX отправляет ответы посреди
    /// зондов (ревью задачи 14a, I2). `None`: шлюз адрес знает.
    arp_gate: Option<ArpGate>,
}

/// Сценарий [`FakeBackend::arp_gate`]: запрос шлюза и адрес, ответа за который он ждёт.
#[derive(Clone)]
struct ArpGate {
    request: Vec<u8>,
    address: Ipv4Addr,
}

/// Кадр сразу за запросом шлюза [`ArpGate`]: не ARP и не ответ, приём его отбрасывает.
const GATE_TRAILER: [u8; 60] = [0; 60];

/// Сколько итераций цикла событий CLI переждать в сценарии `stall_tx_at`.
const STALL_POLLS: usize = 40;

/// Файл захвата в памяти.
struct MemPcap(Arc<Mutex<Vec<u8>>>);

/// Отправленных SYN адаптера. Хуки сценариев считают зонды, а не кадры: RST без состояния (Р8) встают между SYN в
/// порядке, который зависит от того, когда приём увидел ответ.
fn syn_count(a: &FakeAdapter) -> usize {
    a.sent_frames().iter().filter(|f| is_syn(f)).count()
}

/// Последний отправленный кадр адаптера это его `n`-й SYN (хук отправки зовётся после каждого кадра).
fn sent_syn_number(a: &FakeAdapter, n: usize) -> bool {
    let frames = a.sent_frames();
    frames.last().is_some_and(|f| is_syn(f)) && frames.iter().filter(|f| is_syn(f)).count() == n
}

impl std::io::Write for MemPcap {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Сценарий «Ctrl-C посреди передачи»: после `at`-го SYN адаптера скана поток TX поднимает счётчик нажатий и ждёт,
/// пока цикл событий CLI его увидит и поставит паузу (следующий опрос `interrupts()` плюс запас на сам `pause()`).
/// С `late_first` ответ на первый SYN (всегда SYN-ACK) придерживается и выдаётся приёмнику после 40 пустых
/// `recv` (2 с часов), то есть уже в окне `--wait`.
#[derive(Clone, Copy)]
struct PressInTx {
    at: usize,
    late_first: bool,
}

impl FakeBackend {
    fn new() -> Self {
        let world = [
            (
                Ipv4Addr::new(127, 0, 0, 0),
                Ipv4Addr::new(127, 255, 255, 255),
                {
                    let mut r = route(None);
                    r.local = true;
                    r.ifname = "lo".into();
                    r.ifindex = 1;
                    Some(r)
                },
            ),
            (
                Ipv4Addr::new(192, 0, 2, 0),
                Ipv4Addr::new(192, 0, 2, 255),
                Some(route(None)),
            ),
            (
                Ipv4Addr::new(203, 0, 113, 0),
                Ipv4Addr::new(203, 0, 113, 255),
                None,
            ),
            (
                Ipv4Addr::new(0, 0, 0, 0),
                Ipv4Addr::new(255, 255, 255, 255),
                Some(route(Some(GW))),
            ),
        ];
        FakeBackend {
            routes: FakeRoutes {
                rules: world
                    .into_iter()
                    .map(|(a, b, r)| (u32::from(a), u32::from(b), r))
                    .collect(),
                defaults: vec![route(Some(GW))],
                defaults_panic: false,
                lookups: Arc::new(Mutex::new(Vec::new())),
            },
            ifaces: vec![lo(), eth0()],
            tables_panic: false,
            entropy_and_time_panic: false,
            panic_on_open: false,
            open_error: None,
            neighbors: vec![(GW, GW_MAC)],
            health: None,
            unix_time: UNIX_TIME,
            clock: ManualClock::new(),
            opened: Mutex::new(Vec::new()),
            attempts: Mutex::new(Vec::new()),
            tx: Arc::new(Mutex::new(Vec::new())),
            presses: Arc::new(AtomicU32::new(0)),
            polls: Arc::new(AtomicUsize::new(0)),
            press_during_arp: false,
            silent_targets: false,
            press_in_tx: None,
            hold_for_peer: None,
            paused_writes: Mutex::new(Vec::new()),
            paused_write_error: None,
            pcap: Arc::new(Mutex::new(Vec::new())),
            pcap_opened: Mutex::new(Vec::new()),
            inject_noise: false,
            stall_tx_at: None,
            udp_banners: false,
            tcp_peer: None,
            scan_tx_script: Vec::new(),
            synack_burst: None,
            tick_time: false,
            ticks: AtomicU64::new(0),
            arp_gate: None,
        }
    }

    fn attempts(&self) -> Vec<AdapterBinding> {
        self.attempts.lock().unwrap().clone()
    }

    fn tx_journal(&self) -> Vec<Vec<u8>> {
        self.tx.lock().unwrap().clone()
    }

    fn lookups(&self) -> Vec<Ipv4Addr> {
        self.routes.lookups.lock().unwrap().clone()
    }

    fn opened(&self) -> std::sync::MutexGuard<'_, Vec<Opened>> {
        self.opened.lock().unwrap()
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::SeqCst)
    }

    fn presses(&self) -> u32 {
        self.presses.load(Ordering::SeqCst)
    }

    fn pcap_bytes(&self) -> Vec<u8> {
        self.pcap.lock().unwrap().clone()
    }

    fn paused_writes(&self) -> Vec<(u64, String)> {
        self.paused_writes.lock().unwrap().clone()
    }
}

/// Ответчик фиктивной сети: ARP-запрос к соседу → ответ соседа; SYN → SYN-ACK для [`OPEN`], иначе RST; на прочие
/// кадры TCP (RST без состояния) ответа нет.
fn respond(frame: &[u8], neighbors: &[(Ipv4Addr, [u8; 6])]) -> Vec<Vec<u8>> {
    match frame.get(12..14) {
        Some([0x08, 0x06]) => {
            let Ok(p) = decode(frame) else { return vec![] };
            neighbors
                .iter()
                .find(|(ip, _)| p.op == ArpOp::Request && u32::from(*ip) == p.target_ip)
                .map(|(ip, mac)| {
                    vec![encode_reply(*mac, u32::from(*ip), p.sender_mac, p.sender_ip).to_vec()]
                })
                .unwrap_or_default()
        }
        Some([0x08, 0x00]) if is_echo_request(frame) => {
            // ICMP Echo Request: отвечают те же хосты, что открыты в `OPEN` (по адресу, порта у ICMP нет).
            let ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            if OPEN.iter().any(|(o, _)| *o == ip) {
                reply_to_echo(frame, 0).into_iter().collect()
            } else {
                vec![]
            }
        }
        Some([0x08, 0x00]) if frame.get(23) == Some(&17) => {
            // UDP: порт 53 хостов из `OPEN_UDP` отвечает датаграммой, остальные порты ICMP Port Unreachable от шлюза.
            let ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            let port = u16::from_be_bytes([frame[36], frame[37]]);
            if port == 53 && OPEN_UDP.contains(&ip) {
                reply_to_udp(frame, b"answer").into_iter().collect()
            } else {
                port_unreachable_for(frame, u32::from(GW))
                    .into_iter()
                    .collect()
            }
        }
        Some([0x08, 0x00]) if frame.get(23) == Some(&132) => {
            // SCTP: порт 2905 хостов из `OPEN_SCTP` отвечает INIT-ACK, остальные порты ABORT.
            let ip = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
            let port = u16::from_be_bytes([frame[36], frame[37]]);
            let ty = if port == 2905 && OPEN_SCTP.contains(&ip) {
                2
            } else {
                6
            };
            reply_to_sctp(frame, ty).into_iter().collect()
        }
        // Только SYN: на RST без состояния (Р8) и прочие наши сегменты хост не отвечает.
        Some([0x08, 0x00]) if is_syn(frame) => {
            let (ip, port) = syn_dst(frame);
            let flags = if OPEN.contains(&(ip, port)) {
                0x12
            } else {
                0x04
            };
            reply_to_syn(frame, flags).into_iter().collect()
        }
        _ => vec![],
    }
}

impl Wall for FakeBackend {
    fn unix_time(&self) -> u64 {
        assert!(!self.entropy_and_time_panic, "time must not be read");
        if self.tick_time {
            return self.unix_time + self.ticks.fetch_add(1, Ordering::SeqCst);
        }
        self.unix_time
    }
    fn utc_offset_secs(&self, _: u64) -> i32 {
        0
    }
}

impl Backend for FakeBackend {
    fn routes(&self) -> Result<Box<dyn RouteTable>, NetError> {
        assert!(!self.tables_panic, "the route table must not be queried");
        Ok(Box::new(self.routes.clone()))
    }
    fn interfaces(&self) -> Result<Box<dyn Interfaces>, NetError> {
        assert!(!self.tables_panic, "the interface list must not be queried");
        Ok(Box::new(FakeIfaces(self.ifaces.clone())))
    }
    fn open(&self, binding: &AdapterBinding) -> Result<AdapterPair, NetError> {
        assert!(!self.panic_on_open, "open must not be called in this test");
        self.attempts.lock().unwrap().push(binding.clone());
        if let Some(e) = &self.open_error {
            return Err(e.clone());
        }
        let mut opened = self.opened();
        let alive_before = opened.iter().map(|o| o.adapter.alive_handles()).sum();
        let adapter = FakeAdapter::new().with_clock(self.clock.clone());
        if let Some(h) = &self.health {
            adapter.set_health(h.clone());
        }
        if !opened.is_empty() {
            adapter.script_tx(self.scan_tx_script.clone());
        }
        let (neighbors, tx) = (self.neighbors.clone(), self.tx.clone());
        let (presses, press_during_arp) = (self.presses.clone(), self.press_during_arp);
        let silent_targets = self.silent_targets;
        let inject_noise = self.inject_noise;
        let udp_banners = self.udp_banners;
        let (tcp_peer, peer_clock) = (self.tcp_peer.clone(), self.clock.clone());
        let burst = self.synack_burst.filter(|_| !opened.is_empty());
        // Шлюз, который ждёт нашего ARP-ответа (только адаптер скана): `asked` после его запроса, `held` удержанные ответы.
        let gate = self.arp_gate.clone().filter(|_| !opened.is_empty());
        let gated = gate.is_some();
        let (mut gate_asked, mut gate_known, mut gate_held) = (false, false, Vec::<Vec<u8>>::new());
        let (burst_clock, mut burst_syns) = (self.clock.clone(), Vec::<Vec<u8>>::new());
        // Сценарий действует на адаптер скана (не на ARP-адаптер, открытый первым).
        let scenario = self.press_in_tx.filter(|_| !opened.is_empty());
        let held: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
        let (held_r, first_syn) = (held.clone(), Arc::new(AtomicU32::new(0)));
        let hook_presses = presses.clone();
        adapter.set_responder(move |f| {
            tx.lock().unwrap().push(f.to_vec());
            if press_during_arp && is_arp(f) {
                presses.fetch_max(1, Ordering::SeqCst);
            }
            if silent_targets && !is_arp(f) {
                return vec![];
            }
            if scenario.is_some_and(|s| s.late_first)
                && is_syn(f)
                && first_syn.fetch_add(1, Ordering::SeqCst) == 0
            {
                *held_r.lock().unwrap() = reply_to_syn(f, 0x12);
                return vec![];
            }
            if let Some(n) = burst.filter(|_| is_syn(f)) {
                burst_syns.push(f.to_vec());
                if burst_syns.len() < n {
                    return vec![];
                }
                burst_clock.set_hold(true);
                return burst_syns
                    .drain(..)
                    .filter_map(|syn| reply_to_syn(&syn, 0x12))
                    .collect();
            }
            if let Some(replies) = udp_banners.then(|| banner_reply(f)).flatten() {
                return replies;
            }
            if let Some(peer) = tcp_peer.as_ref().filter(|_| is_tcp4(f)) {
                return peer.lock().unwrap().respond(f, peer_clock.now_micros());
            }
            if let Some(g) = gate.as_ref().filter(|_| !gate_known) {
                if is_arp(f) {
                    let ours = decode(f).is_ok_and(|p| {
                        p.op == ArpOp::Reply
                            && p.sender_ip == u32::from(g.address)
                            && p.target_ip == u32::from(GW)
                    });
                    if ours {
                        gate_known = true;
                        return std::mem::take(&mut gate_held);
                    }
                    return vec![];
                }
                gate_held.extend(respond(f, &neighbors));
                if is_syn(f) && !gate_asked {
                    gate_asked = true;
                    return vec![g.request.clone(), GATE_TRAILER.to_vec()];
                }
                return vec![];
            }
            let mut replies = respond(f, &neighbors);
            if inject_noise && is_syn(f) {
                replies.extend(noise_for(f));
            }
            replies
        });
        let peer = self
            .hold_for_peer
            .and_then(|n| opened.first().map(|o| (o.adapter.clone(), n)))
            .filter(|_| scenario.is_some());
        if let Some(PressInTx { at, .. }) = scenario {
            let (polls, handle) = (self.polls.clone(), adapter.clone());
            adapter.set_send_hook(move |_| {
                if !sent_syn_number(&handle, at) {
                    return;
                }
                // Детерминизм: нажатие только после того, как соседний адаптер отправил ровно ожидаемое число кадров.
                if let Some((peer, n)) = &peer {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while syn_count(peer) < *n && std::time::Instant::now() < deadline {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                let before = polls.load(Ordering::SeqCst);
                hook_presses.fetch_max(1, Ordering::SeqCst);
                // Цикл событий опрашивает `interrupts()` на каждой итерации; следующий опрос видит нажатие и ставит
                // паузу. Запас в 500 мс покрывает вызов `pause()` сразу после опроса.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while polls.load(Ordering::SeqCst) <= before && std::time::Instant::now() < deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
                if let Some(frame) = held.lock().unwrap().take() {
                    handle.push_rx(RxStep::Idle(40));
                    handle.push_frame(frame);
                }
            });
        }
        if gated {
            let handle = adapter.clone();
            adapter.set_send_hook(move |_| {
                if !sent_syn_number(&handle, 1) {
                    return;
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while handle.rx_pending() > 0 && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
        }
        if let Some(at) = self.stall_tx_at.filter(|_| !opened.is_empty()) {
            let (polls, handle) = (self.polls.clone(), adapter.clone());
            adapter.set_send_hook(move |_| {
                if !sent_syn_number(&handle, at) {
                    return;
                }
                let before = polls.load(Ordering::SeqCst);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while polls.load(Ordering::SeqCst) < before + STALL_POLLS
                    && std::time::Instant::now() < deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
        }
        let pair = adapter.pair();
        opened.push(Opened {
            binding: binding.clone(),
            adapter,
            alive_before,
            polls_before: self.polls(),
        });
        Ok(pair)
    }
    fn entropy64(&self) -> u64 {
        assert!(!self.entropy_and_time_panic, "entropy must not be read");
        ENTROPY
    }
    fn arp_policy(&self) -> ArpPolicy {
        ArpPolicy::default()
    }
    fn clock(&self) -> Arc<dyn Clock + Send + Sync> {
        self.clock.clone()
    }
    fn services(&self) -> ServiceNames {
        ServiceNames::parse("http 80/tcp\n")
    }
    fn interrupts(&self) -> u32 {
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.presses()
    }
    fn create_pcap(&self, path: &str) -> Result<Box<dyn std::io::Write + Send>, String> {
        self.pcap_opened.lock().unwrap().push(path.to_string());
        Ok(Box::new(MemPcap(self.pcap.clone())))
    }
    fn write_paused_conf(&self, content: &str) -> Result<(), String> {
        if let Some(e) = &self.paused_write_error {
            return Err(e.clone());
        }
        self.paused_writes
            .lock()
            .unwrap()
            .push((self.clock.now_micros(), content.to_string()));
        Ok(())
    }
}

/// Ответы режима `udp_banners`: зонд UDP к `T1:53` получает DNS version.bind CHAOS TXT с id зонда (`dns_set_cookie`
/// вписал туда cookie), к `T1:9999` датаграмму `hello`. `None` для всего остального.
fn banner_reply(frame: &[u8]) -> Option<Vec<Vec<u8>>> {
    if frame.get(12..14) != Some(&[0x08, 0x00][..]) || frame.get(23) != Some(&17) {
        return None;
    }
    let (ip, port) = syn_dst(frame);
    if ip != T1 {
        return None;
    }
    let payload = match port {
        53 => {
            let mut v = frame.get(42..44)?.to_vec();
            v.extend([0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0]);
            v.extend(b"\x07version\x04bind\x00\x00\x10\x00\x03");
            v.extend([0xC0, 0x0C, 0x00, 0x10, 0x00, 0x03, 0, 0, 0, 0, 0, 8, 7]);
            v.extend(b"9.18.24");
            v
        }
        9999 => b"hello".to_vec(),
        _ => return None,
    };
    Some(reply_to_udp(frame, &payload).into_iter().collect())
}

/// Шум к SYN: RST на наш `ip:port` с испорченным ack (плохой SYN-cookie) и валидный ответ на чужой адрес.
fn noise_for(syn: &[u8]) -> Vec<Vec<u8>> {
    let mut bad_cookie = reply_to_syn(syn, 0x04).unwrap();
    bad_cookie[42] ^= 0xff;
    let mut foreign = reply_to_syn(syn, 0x12).unwrap();
    foreign[30..34].copy_from_slice(&[192, 0, 2, 99]);
    vec![bad_cookie, foreign]
}

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_masscan(std::iter::once("rmasscan").chain(args.iter().copied())).unwrap()
}

fn config(args: &[&str]) -> ScanConfig {
    parse(args).to_config().unwrap()
}

fn with<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(extra).copied().collect()
}

/// Весь CLI (`rmasscan_cli::run`): итог, stdout, stderr.
fn cli(b: &FakeBackend, args: &[&str]) -> (Result<(), String>, String, String) {
    let (mut out, mut log) = (Vec::new(), Vec::new());
    let r = rmasscan_cli::run(&parse(args), b, &mut out, &mut log);
    (
        r,
        String::from_utf8(out).unwrap(),
        String::from_utf8(log).unwrap(),
    )
}

/// `run_live` с интерактивным приёмником в память.
fn live_run(b: &FakeBackend, args: &[&str]) -> (Result<Outcome, String>, String, String) {
    let (mut out, mut log) = (Vec::new(), Vec::new());
    let r = {
        let mut sink = Interactive::new(&mut out);
        live::run_live(&config(args), b, &mut sink, &mut log)
    };
    (
        r,
        String::from_utf8(out).unwrap(),
        String::from_utf8(log).unwrap(),
    )
}

fn is_arp(f: &[u8]) -> bool {
    f.get(12..14) == Some(&[0x08, 0x06][..])
}

fn is_echo_request(f: &[u8]) -> bool {
    f.len() == 90 && f.get(23) == Some(&1) && f.get(34) == Some(&8)
}

fn is_syn(f: &[u8]) -> bool {
    // Кадр `--vlan`: четыре байта тега 802.1Q перед тем же содержимым.
    let f = match f.get(12..14) {
        Some([0x81, 0x00]) => &f[4..],
        _ => f,
    };
    f.get(12..14) == Some(&[0x08, 0x00][..]) && f.get(47) == Some(&0x02)
}

/// SYN среди кадров адаптера, по порядку.
fn syns(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames.iter().filter(|f| is_syn(f)).cloned().collect()
}

/// Р8 (`src/main.c:1094-1100`, справка A7): без `--banners` и `--noreset` кадры адаптера скана это SYN и ровно один RST
/// без состояния на каждый свежий ответ (SYN-ACK или RST): тот же адрес и порт назначения, тот же адрес и порт
/// источника, что у его SYN (C берёт их из ответа, `ip_me`/`port_me`), seq = ack ответа (seq SYN + 1), ack 0, флаги
/// `0x04`, без нагрузки, после своего SYN; повтор ответа (повтор зонда, `--retries`) глушит дедуп. Фиктивная сеть
/// отвечает на каждый SYN, поэтому RST получает каждый (адрес, порт, источник, seq) зондов. Возвращает SYN по порядку.
fn syns_and_one_rst_per_reply(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let (mut probes, mut want, mut got) = (Vec::new(), BTreeSet::new(), Vec::new());
    for f in frames {
        let s = parse_ours(f, 0).unwrap_or_else(|| panic!("not TCP over IPv4: {f:?}"));
        let from = tcp4_src(f);
        if is_syn(f) {
            probes.push(f.clone());
            want.insert((s.to, from, s.seq.wrapping_add(1)));
            continue;
        }
        assert_eq!(
            (s.flags, s.ack, s.payload.len()),
            (TCP_RST, 0, 0),
            "only SYNs and stateless RSTs: {s:?}"
        );
        assert!(
            want.contains(&(s.to, from, s.seq)),
            "an RST follows its SYN, from the SYN's source address and port: {s:?} from {from:?}"
        );
        got.push((s.to, from, s.seq));
    }
    let set: BTreeSet<_> = got.iter().copied().collect();
    assert_eq!(set.len(), got.len(), "one RST per reply: {got:?}");
    assert_eq!(set, want, "every answered probe gets its RST");
    probes
}

/// Адрес и порт источника нашего кадра TCP поверх IPv4.
fn tcp4_src(f: &[u8]) -> (Ipv4Addr, u16) {
    let tcp = 14 + usize::from(f[14] & 0x0f) * 4;
    (
        Ipv4Addr::new(f[26], f[27], f[28], f[29]),
        u16::from_be_bytes([f[tcp], f[tcp + 1]]),
    )
}

fn syn_dst(f: &[u8]) -> (Ipv4Addr, u16) {
    (
        Ipv4Addr::new(f[30], f[31], f[32], f[33]),
        u16::from_be_bytes([f[36], f[37]]),
    )
}

fn plus_lines(log: &str) -> Vec<&str> {
    log.lines()
        .map(normalize_stderr_line)
        .filter(|l| l.starts_with("[+] "))
        .collect()
}

#[test]
fn live_scan_detects_resolves_and_prints_discovered_lines() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &LIVE);
    r.unwrap();
    let opened = b.opened();
    assert_eq!(opened.len(), 2, "one ARP adapter, then one scan adapter");
    let (arp, scan) = (&opened[0], &opened[1]);

    // Ровно один ARP-запрос "who has GW" с выбранного интерфейса, до первого SYN.
    assert_eq!(
        arp.adapter.sent_frames(),
        vec![encode_request(MY_MAC, u32::from(MY_IP), u32::from(GW)).to_vec()]
    );
    // Р8: каждый из 4 ответов (2 SYN-ACK, 2 RST) получает RST без состояния; ARP с адаптера скана не уходит.
    let frames = scan.adapter.sent_frames();
    let syns = syns_and_one_rst_per_reply(&frames);
    assert_eq!(frames.len(), 8, "4 SYNs and 4 stateless RSTs");
    for f in &frames {
        assert!(!is_arp(f));
        assert_eq!(&f[0..6], &GW_MAC, "SYN and RST go to the resolved MAC");
        assert_eq!(&f[6..12], &MY_MAC, "source MAC is the detected one");
        assert_eq!(&f[26..30], &MY_IP.octets(), "source IP is the detected one");
        assert_eq!(
            &f[34..36],
            &TIME_PORT.to_be_bytes(),
            "source port by the time formula"
        );
    }
    assert_eq!(syns.len(), 4, "2 addresses x 2 ports");
    let journal = b.tx_journal();
    assert_eq!(
        journal.len(),
        1 + frames.len(),
        "every frame on the wire: 1 ARP + the scan adapter's frames"
    );
    assert!(is_arp(&journal[0]), "the ARP request comes first");
    assert_eq!(
        &journal[1..],
        &frames[..],
        "then only the scan adapter's frames"
    );
    assert_eq!(
        scan.binding,
        AdapterBinding {
            interface_id: IF_NAME.into(),
            link_type: LinkType::Ethernet,
            source_ipv4: u32::from(MY_IP),
            source_mac: MY_MAC,
            next_hop_mac: GW_MAC,
            source_ports: (TIME_PORT, TIME_PORT),
        }
    );

    let expected = [
        "[+] interface = eth0 (detected: route to 198.51.100.1)".to_string(),
        "[+] source-mac = 02-aa-00-00-00-01 (detected)".to_string(),
        "[+] source-ip = 192.0.2.5 (detected)".to_string(),
        "[+] router-ip = 192.0.2.1 (route gateway)".to_string(),
        "[+] router-mac = 02-aa-00-00-00-02 (arp: 1 requests, 0 ms)".to_string(),
        format!("[+] seed = {ENTROPY} (entropy)"),
        format!("[+] source-port = {TIME_PORT} (time)"),
        format!(
            "[+] finished: Completed, sent {}, replies 4, open 2",
            syns.len()
        ),
    ];
    assert_eq!(plus_lines(&log), expected, "{log}");
    assert_eq!(log.lines().count(), expected.len(), "only [+] lines: {log}");

    // stdout: строки Discovered в порядке ответов (= порядок SYN), по 80 байт, только open.
    let want: String = syns
        .iter()
        .map(|f| syn_dst(f))
        .filter(|d| OPEN.contains(d))
        .map(|(ip, port)| discovered_line(ip, port))
        .collect();
    assert_eq!(out, want);
    assert_eq!(out.len(), 2 * 80);
}

/// Кадр `index` эталона C `tests/golden/arp-replies/cases/<name>`: строка `frame` входа и ответ C (`reply len=60`) из
/// `.out` (`None`, если C не ответил).
fn arp_golden(name: &str, index: usize) -> (Vec<u8>, Option<Vec<u8>>) {
    let read = |file: String| {
        let path = format!(
            "{}/../../tests/golden/arp-replies/cases/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let input = read(format!("{name}.in.txt"));
    let frame = input
        .lines()
        .filter_map(|l| l.strip_prefix("frame "))
        .nth(index)
        .map(|h| if h == "-" { Vec::new() } else { unhex(h) })
        .unwrap_or_else(|| panic!("{name}: no frame {index}"));
    let output = read(format!("{name}.out"));
    let line = output
        .lines()
        .find_map(|l| l.strip_prefix(&format!("frame {index} ")))
        .unwrap_or_else(|| panic!("{name}.out: no frame {index}"))
        .to_string();
    let reply = (line != "none").then(|| {
        unhex(
            line.strip_prefix("reply len=60 ")
                .unwrap_or_else(|| panic!("{name}.out: {line}")),
        )
    });
    (frame, reply)
}

/// Задача 14a (`src/main.c:829`, `:878-887`, `stack_arp_incoming_request`, `src/stack-arpv4.c:282-363`): адрес
/// `--adapter-ip`, которым ОС не владеет, шлюз сначала спрашивает ARP-ом. Запрос это кадр эталона C `plain` 3 (шлюз
/// 192.0.2.1 спрашивает 192.0.2.250, MAC сканера `02-00-00-00-00-01`; источник Ethernet `02-00-00-00-00-0b` не равен
/// MAC отправителя из ARP `02-00-00-00-00-fe`, ревью задачи 14a, M2), ответ сканера побайтно ответ C из того же эталона
/// (к MAC отправителя из ARP), и только после него шлюз отдаёт SYN-ACK: скан находит оба открытых порта. Ответ уходит
/// посреди зондов, раньше последнего SYN (ревью задачи 14a, I2).
#[test]
fn live_fake_router_asks_who_has_the_adapter_ip_and_gets_cs_reply() {
    let (request, c_reply) = arp_golden("plain", 3);
    let c_reply = c_reply.expect("C answers plain frame 3");
    assert_ne!(
        request[6..12],
        request[22..28],
        "Ethernet source is not the ARP sender"
    );
    assert_eq!(c_reply[0..6], request[22..28], "C answers the ARP sender");
    let b = FakeBackend {
        arp_gate: Some(ArpGate {
            request,
            address: Ipv4Addr::new(192, 0, 2, 250),
        }),
        ..FakeBackend::new()
    };
    let args = with(
        &LIVE,
        &[
            "--adapter-ip",
            "192.0.2.250",
            "--adapter-mac",
            "02-00-00-00-00-01",
        ],
    );
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    let opened = b.opened();
    let frames = opened[1].adapter.sent_frames();
    let arps: Vec<usize> = (0..frames.len()).filter(|&i| is_arp(&frames[i])).collect();
    assert_eq!(arps.len(), 1, "one ARP reply from the scan adapter");
    assert_eq!(frames[arps[0]], c_reply, "the reply is C's, byte for byte");
    let last_syn = (0..frames.len()).rfind(|&i| is_syn(&frames[i])).unwrap();
    assert!(
        arps[0] < last_syn,
        "the reply (frame {}) leaves while probes still go out (last SYN: frame {last_syn})",
        arps[0]
    );
    // Шлюз держал ответы до нашего ARP-ответа: RST без состояния (Р8) на SYN-ACK и RST идут после него.
    let non_syn: Vec<usize> = (0..frames.len())
        .filter(|&i| !is_arp(&frames[i]) && !is_syn(&frames[i]))
        .collect();
    assert_eq!(non_syn.len(), 4, "one stateless RST per reply: {log}");
    assert!(
        non_syn.iter().all(|&i| i > arps[0]),
        "replies only after our ARP reply"
    );
    let syns: Vec<Vec<u8>> = frames.iter().filter(|f| is_syn(f)).cloned().collect();
    assert_eq!(syns.len(), 4);
    assert!(syns.iter().all(|f| f[26..30] == [192, 0, 2, 250]));
    let finished = plus_lines(&log)
        .into_iter()
        .find(|l| l.starts_with("[+] finished"))
        .map(str::to_string);
    assert_eq!(
        finished.as_deref(),
        Some("[+] finished: Completed, sent 4, replies 4, open 2"),
        "{log}"
    );
    let want: BTreeSet<String> = OPEN
        .iter()
        .map(|&(ip, port)| discovered_line(ip, port))
        .collect();
    let got: BTreeSet<String> = out.split_inclusive('\n').map(str::to_string).collect();
    assert_eq!(got, want, "{out}");
}

#[test]
fn router_mac_override_sends_no_arp() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["--router-mac", "02-aa-00-00-00-09"]));
    r.unwrap();
    let opened = b.opened();
    assert_eq!(opened.len(), 1, "no ARP adapter");
    let frames = opened[0].adapter.sent_frames();
    assert_eq!(syns_and_one_rst_per_reply(&frames).len(), 4);
    assert!(frames.iter().all(|f| f[0..6] == [0x02, 0xaa, 0, 0, 0, 9]));
    let plus = plus_lines(&log);
    assert!(
        plus.contains(&"[+] router-mac = 02-aa-00-00-00-09 (given)"),
        "{log}"
    );
    assert!(
        !log.contains("router-ip"),
        "router-ip is neither given nor looked up: {log}"
    );
    assert!(!log.contains("(arp:"), "{log}");
    assert_eq!(out.len(), 2 * 80);
}

#[test]
fn arp_timeout_sends_no_syn_and_fails_with_hints() {
    let mut b = FakeBackend::new();
    b.neighbors.clear();
    let t0 = b.clock.now_micros();
    let (r, out, log) = cli(&b, &LIVE);
    let e = r.unwrap_err();
    assert_eq!(
        e,
        "[-] FAIL: ARP timed-out resolving MAC address for router eth0: \"192.0.2.1\"\n    \
         [hint] try \"--router-ip 192.0.2.1\" to specify different router\n    \
         [hint] try \"--router-mac 66-55-44-33-22-11\" instead to bypass ARP\n    \
         [hint] try \"--interface eth0\" to change interface"
    );
    assert_eq!(
        rmasscan_cli::error_text(&e),
        e,
        "C form, no rmasscan: error: wrapper"
    );
    assert_eq!(
        b.clock.now_micros() - t0,
        10_000_000,
        "the resolver gives up at 10 s"
    );
    let opened = b.opened();
    assert_eq!(opened.len(), 1, "the scan adapter is never opened");
    let frames = opened[0].adapter.sent_frames();
    assert_eq!(frames.len(), 10, "ten ARP requests");
    assert!(
        frames
            .iter()
            .all(|f| *f == encode_request(MY_MAC, u32::from(MY_IP), u32::from(GW)).to_vec())
    );
    assert!(out.is_empty());
    assert!(
        !log.contains("router-mac") && !log.contains("finished"),
        "{log}"
    );
}

#[test]
fn detection_failure_opens_nothing() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    for (args, want) in [
        (
            &["203.0.113.9", "-p80"][..],
            "[-] FAIL: could not determine default interface\n    [hint] try \"--interface ethX\"",
        ),
        (
            &["198.51.100.1", "-p80", "--adapter", "nosuch0"][..],
            "[-] FAIL: no such interface \"nosuch0\"\n    [hint] did you spell the name correctly?",
        ),
        (
            &["198.51.100.1", "-p80", "--adapter", "lo"][..],
            "[-] FAIL: interface \"lo\" is not usable: not Ethernet\n    [hint] try \"--interface ethX\"",
        ),
        // `--adapter` без `--router-ip`/`--router-mac`: on-link и удалённая цель идут через eth0 разными шлюзами;
        // интерфейс уже задан, поэтому подсказки маршрутизатора C.
        (
            &["192.0.2.9,198.51.100.1", "-p80", "--adapter", "eth0"][..],
            "[-] FAIL: targets are routed differently (192.0.2.9 via eth0, 198.51.100.1 via eth0)\n    [hint] try \"--router-ip 192.0.2.1\" to specify different router\n    [hint] try \"--router-mac 66-55-44-33-22-11\" instead to bypass ARP\n    [hint] try \"--interface eth0\" to change interface",
        ),
    ] {
        let (r, out, log) = cli(&b, args);
        let e = r.unwrap_err();
        assert_eq!(e, want, "{args:?}");
        assert_eq!(rmasscan_cli::error_text(&e), e, "{args:?}");
        assert!(out.is_empty() && log.is_empty(), "{args:?}: {log}");
    }
}

/// Отличие от C: роутер вне unicast (argv, файл, адаптер `[1]`, IPv6) отказывает до открытия адаптера и без единого
/// кадра; `0.0.0.0` остаётся «не задан», в том числе у адаптера `[1]`.
#[test]
fn non_unicast_router_ip_opens_nothing() {
    let refusal = |b: &FakeBackend, args: &[&str]| {
        let (r, out, log) = cli(b, args);
        assert!(out.is_empty() && log.is_empty(), "{args:?}: {log}");
        r.unwrap_err()
    };
    let dir = Scratch::new();
    let conf = dir.write("router.conf", b"router-ip = 224.0.0.1\n");
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    for (extra, ip) in [
        (&["--router-ip", "255.255.255.255"][..], "255.255.255.255"),
        (&["--router-ip", "127.0.0.1"][..], "127.0.0.1"),
        (&["-c", conf.to_str().unwrap()][..], "224.0.0.1"),
    ] {
        let e = refusal(&b, &with(&LIVE, extra));
        let want = format!("[-] FAIL: router IP {ip} is not a unicast address\n    [hint] try");
        assert!(e.starts_with(&want), "{extra:?}: {e}");
    }
    let mut b = two_nic_backend();
    b.panic_on_open = true;
    let second = |ip| {
        let mut a = TWO_NICS.to_vec();
        a.pop();
        a.extend(["--router-ip[1]", ip]);
        a
    };
    let e = refusal(&b, &second("224.0.0.1"));
    assert!(e.contains("router IP 224.0.0.1 is not a unicast"), "{e}");
    let e = refusal(&b, &second("0.0.0.0"));
    assert!(!e.contains("router IP"), "0.0.0.0 is not given: {e}");
    assert!(e.contains("route doesn't match interface"), "{e}");
}

/// Ограничения плана и конфигурации (rounds 0 и shard 4/3 отвергает `validate`/разбор, `resume-index` за
/// `(retries + 1) * range` отвергает курсор плана `new_cli`) проверяются до ARP: отказ не стоит ни одного кадра. `--retries`, `--shard`, `--resume-index` и
/// `--blackrock-rounds` в допустимых пределах скан запускают (Задача 3).
#[test]
fn unsupported_plan_options_are_refused_before_any_frame() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    for (extra, word) in [
        (&["--blackrock-rounds", "0"][..], "rounds"),
        (&["--blackrock-rounds", "64"][..], "rounds"),
        (&["--resume-index", "5"][..], "beyond"),
        (&["--shard", "4/3"][..], "shard"),
    ] {
        let args: Vec<&str> = LIVE.iter().chain(extra).copied().collect();
        let (r, out, log) = cli(&b, &args);
        let e = r.unwrap_err();
        assert!(e.contains(word), "{extra:?}: {e}");
        assert!(out.is_empty() && log.is_empty(), "{extra:?}: {log}");
    }
}

/// Смесь ARP с портами (текст C) и порты `O:*`/`I:1+` без построителя зонда отклоняются живым сканом до
/// обнаружения, ARP и открытия адаптера: ни кадра, ни строки `[+]`, ошибка и код 1. Раньше скан с `-p80,U:53` слал
/// SYN до первого UDP-индекса и заканчивался как завершённый.
#[test]
fn live_scan_refuses_ports_without_a_probe_builder_before_any_frame() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    for (extra, text) in [
        (&["-pI:2"][..], ARP_PORT_REFUSAL),
        (&["-pO:47"][..], "raw IP protocol ports (O:47)"),
        (&["-pI:1"][..], "ICMP ports other than I:0"),
    ] {
        let (r, out, log) = cli(&b, &with(&LIVE, extra));
        let e = r.unwrap_err();
        assert!(e.contains(text), "{extra:?}: {e}");
        assert!(out.is_empty() && log.is_empty(), "{extra:?}: {log}");
    }
}

/// Разрешённые пределы плана (Задача 3): шардирование делит поток, повторы удлиняют его, `--resume-index` и
/// `--resume-count` режут его; скан завершается `Completed`.
#[test]
fn retries_shard_and_resume_window_run_on_the_live_path() {
    let sent = |extra: &[&str]| {
        let b = FakeBackend::new();
        let (r, _, log) = cli(&b, &with(&LIVE, extra));
        r.unwrap();
        assert!(log.contains("finished: Completed"), "{extra:?}: {log}");
        let opened = b.opened();
        // Поток зондов; RST без состояния (Р8) идут по одному на отвеченный (адрес, порт).
        syns_and_one_rst_per_reply(&opened.last().unwrap().adapter.sent_frames())
    };
    // range = 2 адреса x 2 порта = 4; поток одного адаптера 1/1.
    let all = sent(&["--seed", "7"]);
    assert_eq!(all.len(), 4);
    // Две половины shard 1/2 + 2/2 вместе дают ровно тот же набор кадров.
    let mut halves = sent(&["--seed", "7", "--shard", "1/2"]);
    halves.extend(sent(&["--seed", "7", "--shard", "2/2"]));
    assert_eq!(halves.len(), 4);
    let (mut a, mut h) = (all.clone(), halves);
    a.sort();
    h.sort();
    assert_eq!(a, h, "shard 1/2 + 2/2 == shard 1/1");
    // `--retries 1`: (1 + 1) * (4 + 4) = 16 кадров, каждая пара (ip, порт) по 4 раза.
    let retried = sent(&["--seed", "7", "--retries", "1"]);
    assert_eq!(retried.len(), 16);
    for f in &all {
        assert_eq!(
            retried.iter().filter(|r| syn_dst(r) == syn_dst(f)).count(),
            4
        );
    }
    // `--resume-index 1 --resume-count 2` шлёт ровно два кадра и завершается.
    assert_eq!(
        sent(&["--seed", "7", "--resume-index", "1", "--resume-count", "2"]),
        all[1..3].to_vec()
    );
}

/// `--resume <file>` end-to-end: файл задаёт цели, seed, `resume-index`; ключ правее файла (`--rate`) его
/// переопределяет. Отправлен ровно остаток потока `resume-index..range`.
#[test]
fn resume_file_continues_the_scan_from_its_index() {
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &with(&LIVE, &["--seed", "7"]));
    r.unwrap();
    let all = syns_and_one_rst_per_reply(&b.opened().last().unwrap().adapter.sent_frames());
    assert_eq!(all.len(), 4);

    let dir = Scratch::new();
    let file = dir.write(
        "paused.conf",
        b"\n# resume information\nresume-index = 1\nseed = 7\nrate = 100\nwait = 10\n\
nocapture = servername\nnocapture = servername\n\n\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = 80,81\nrange = 198.51.100.1-198.51.100.2\n",
    );
    let f = file.to_str().unwrap();
    let b = FakeBackend::new();
    let (r, _, log) = cli(&b, &["--resume", f]);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let tail = |b: &FakeBackend| {
        syns_and_one_rst_per_reply(&b.opened().last().unwrap().adapter.sent_frames())
    };
    assert_eq!(tail(&b), all[1..]);

    // Ключ правее файла переопределяет его: `--resume-index 3` шлёт один последний кадр.
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &["--resume", f, "--resume-index", "3"]);
    r.unwrap();
    assert_eq!(tail(&b), all[3..]);
}

#[test]
fn permission_denied_on_open_names_the_os_hint_and_sends_nothing() {
    let hint = if cfg!(target_os = "linux") {
        "CAP_NET_RAW"
    } else if cfg!(target_os = "macos") {
        "/dev/bpf*"
    } else if cfg!(windows) {
        "Npcap"
    } else {
        "root"
    };
    let scan_binding = AdapterBinding {
        interface_id: IF_NAME.into(),
        link_type: LinkType::Ethernet,
        source_ipv4: u32::from(MY_IP),
        source_mac: MY_MAC,
        next_hop_mac: [0x02, 0xaa, 0, 0, 0, 9],
        source_ports: (TIME_PORT, TIME_PORT),
    };
    // Отказ первого open: ARP-адаптера (без --router-mac) или адаптера скана (с --router-mac). После него ни одной
    // попытки открыть что-то ещё и ни одного кадра.
    for (args, only_attempt) in [
        (
            LIVE.to_vec(),
            arp_binding(IF_NAME, MY_IP, MY_MAC, (TIME_PORT, TIME_PORT)),
        ),
        (
            with(&LIVE, &["--router-mac", "02-aa-00-00-00-09"]),
            scan_binding,
        ),
    ] {
        let mut b = FakeBackend::new();
        b.open_error = Some(NetError::PermissionDenied("/dev/x".into()));
        let (r, out, _) = cli(&b, &args);
        let e = r.unwrap_err();
        assert!(e.contains("permission denied"), "{e}");
        assert!(e.contains("[hint]") && e.contains(hint), "{e}");
        if cfg!(windows) {
            assert!(e.contains("Administrator"), "{e}");
        }
        assert!(
            rmasscan_cli::error_text(&e).starts_with("rmasscan: error: "),
            "an open error keeps the wrapper: {e}"
        );
        assert!(out.is_empty());
        assert_eq!(
            b.attempts(),
            vec![only_attempt],
            "{args:?}: exactly one open attempt, no scan open after the failed one"
        );
        assert!(b.tx_journal().is_empty(), "{args:?}: no frame was sent");
    }
}

#[test]
fn arp_adapter_is_closed_before_the_scan_adapter_opens() {
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &LIVE);
    r.unwrap();
    let opened = b.opened();
    assert_eq!(opened.len(), 2);
    assert_eq!(
        opened[0].binding,
        arp_binding(IF_NAME, MY_IP, MY_MAC, (TIME_PORT, TIME_PORT)),
        "the ARP adapter has a broadcast next hop"
    );
    assert_eq!(opened[0].binding.next_hop_mac, [0xff; 6]);
    assert_eq!(
        opened[1].alive_before, 0,
        "ARP handles dropped before the scan open"
    );
    assert_eq!(opened[1].binding.next_hop_mac, GW_MAC);
    assert!(opened.iter().all(|o| o.adapter.alive_handles() == 0));
}

#[test]
fn seed_defaults_to_entropy_and_is_printed() {
    let b = FakeBackend::new();
    let p = live::prepare(&config(&LIVE), SeedPolicy::Entropy, &b, false).unwrap();
    assert_eq!(p.seed, (ENTROPY, Source::Detected));
    assert_eq!(p.eff.seed(), ENTROPY);
    let given = live::prepare(
        &config(&with(&LIVE, &["--seed", "9"])),
        SeedPolicy::Entropy,
        &b,
        false,
    )
    .unwrap();
    assert_eq!(given.seed, (9, Source::Given));
    let (r, _, log) = live_run(&b, &with(&LIVE, &["--router-mac", "02-aa-00-00-00-09"]));
    r.unwrap();
    assert!(
        plus_lines(&log).contains(&format!("[+] seed = {ENTROPY} (entropy)").as_str()),
        "{log}"
    );
    let (r, _, log) = live_run(
        &b,
        &with(&LIVE, &["--router-mac", "02-aa-00-00-00-09", "--seed", "9"]),
    );
    r.unwrap();
    assert!(plus_lines(&log).contains(&"[+] seed = 9 (given)"), "{log}");
}

/// Р2, `main-conf.c:3624-3626`: `--shard` с `OF > 1` без seed (ни в argv, ни в файле конфигурации) печатает
/// предупреждение C первым на stderr, до строк `[+]`: каждый процесс шарда взял бы свою энтропию, и шарды пошли бы по
/// разным перестановкам. C печатает его в конце разбора командной строки для любой операции; `--echo` и `-sL` без
/// seed здесь отказывают (seed обязателен) после того же предупреждения.
#[test]
fn shard_without_seed_prints_the_c_warning_before_the_plus_lines() {
    const WARNING: &str = "[-] WARNING: --seed <num> is not specified\n    HINT: all shards must share the same seed\n";
    let b = FakeBackend::new();
    let (r, _, log) = cli(&b, &with(&LIVE, &["--shard", "1/2"]));
    r.unwrap();
    assert!(log.starts_with(WARNING), "{log:?}");
    assert_eq!(log.matches("WARNING").count(), 1, "{log:?}");
    assert!(
        plus_lines(&log).contains(&format!("[+] seed = {ENTROPY} (entropy)").as_str()),
        "{log}"
    );
    // Seed задан (в argv или в файле) или шард один: предупреждения нет.
    let dir = Scratch::new();
    let conf = dir.write("seed.conf", b"seed = 7\n");
    let conf = conf.to_str().unwrap();
    for extra in [
        &["--shard", "1/2", "--seed", "7"][..],
        &["--shard", "2/2", "-c", conf][..],
        &["--shard", "1/1"][..],
        &[][..],
    ] {
        let b = FakeBackend::new();
        let (r, _, log) = cli(&b, &with(&LIVE, extra));
        r.unwrap();
        assert!(!log.contains("WARNING"), "{extra:?}: {log:?}");
    }
    for op in ["--echo", "-sL"] {
        let mut b = FakeBackend::new();
        b.panic_on_open = true;
        let (r, out, log) = cli(&b, &with(&LIVE, &[op, "--shard", "1/2"]));
        assert!(r.unwrap_err().contains("--seed"), "{op}");
        assert_eq!(log, WARNING, "{op}");
        assert!(out.is_empty(), "{op}: {out:?}");
    }
}

#[test]
fn source_port_defaults_to_time_formula() {
    let mut b = FakeBackend::new();
    let p = live::prepare(&config(&LIVE), SeedPolicy::Entropy, &b, false).unwrap();
    assert_eq!(p.source_ports, ((TIME_PORT, TIME_PORT), Source::Detected));
    assert_eq!(p.binding.source_ports, (TIME_PORT, TIME_PORT));
    assert_eq!(p.eff.source_port(), Some((TIME_PORT, TIME_PORT)));
    b.unix_time = 1_800_000_000;
    let p = live::prepare(&config(&LIVE), SeedPolicy::Entropy, &b, false).unwrap();
    assert_eq!(p.source_ports.0, (40000, 40000));
    b.unix_time = UNIX_TIME;
    let args = with(&LIVE, &["--router-mac", "02-aa-00-00-00-09"]);
    let (r, _, log) = live_run(&b, &args);
    r.unwrap();
    assert!(
        plus_lines(&log).contains(&format!("[+] source-port = {TIME_PORT} (time)").as_str()),
        "{log}"
    );
    let (r, _, log) = live_run(&b, &with(&args, &["--source-port", "50000-50015"]));
    r.unwrap();
    assert!(
        plus_lines(&log).contains(&"[+] source-port = 50000-50015 (given)"),
        "{log}"
    );
}

#[test]
fn internet_wide_range_without_exclude_is_refused_before_detection() {
    let mut b = FakeBackend::new();
    b.tables_panic = true;
    b.panic_on_open = true;
    let (r, out, log) = cli(&b, &["0.0.0.0/0", "-p80"]);
    let e = r.unwrap_err();
    // main.c:1236-1238: три строки C дословно, без обёртки `rmasscan: error:`.
    assert_eq!(
        rmasscan_cli::error_text(&e),
        "FAIL: range too big, need confirmation\n \
         [hint] to prevent accidents, at least one --exclude must be specified\n \
         [hint] use \"--exclude 255.255.255.255\" as a simple confirmation"
    );
    assert!(out.is_empty() && log.is_empty());
    assert!(b.lookups().is_empty());
}

#[test]
fn internet_wide_range_with_the_canonical_exclude_probes_unicast_targets() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    let cfg = config(&["0.0.0.0/0", "-p80", "--exclude", "255.255.255.255"]);
    let p = live::prepare(&cfg, SeedPolicy::Entropy, &b, false).unwrap();
    assert_eq!(
        b.lookups(),
        vec![Ipv4Addr::new(1, 0, 0, 0), Ipv4Addr::new(223, 255, 255, 255)]
    );
    assert_eq!(p.detected.iface.name, IF_NAME);
    assert_eq!(
        p.detected.next_hop,
        NextHop::Resolve {
            ip: GW,
            why: NextHopWhy::RouteGateway
        }
    );
}

#[test]
fn offline_uses_the_fake_router_mac_even_with_router_mac_and_no_next_hop_lookup() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    b.routes.defaults_panic = true;
    let base = [
        "--offline",
        "198.51.100.7",
        "-p80",
        "--seed",
        "1",
        "--router-mac",
        "02-aa-00-00-00-09",
        "--router-ip",
        "192.0.2.1",
    ];
    // С --adapter: ни одного lookup (следующий хоп не ищется).
    let args = with(&base, &["--adapter", "eth0"]);
    let p = live::prepare(&config(&args), SeedPolicy::Required, &b, true).unwrap();
    assert!(b.lookups().is_empty(), "{:?}", b.lookups());
    assert_eq!(
        p.detected.next_hop,
        NextHop::Mac(OFFLINE_MAC, Source::Given)
    );
    assert_eq!(p.binding.next_hop_mac, OFFLINE_MAC);
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    assert!(out.is_empty(), "no --packet-trace: only [+] lines");
    assert_eq!(
        plus_lines(&log),
        [
            "[+] interface = eth0 (given)",
            "[+] source-mac = 02-aa-00-00-00-01 (detected)",
            "[+] source-ip = 192.0.2.5 (detected)",
            "[+] router-ip = none (offline)",
            "[+] router-mac = 66-55-44-33-22-11 (offline)",
            "[+] seed = 1 (given)",
            &format!("[+] source-port = {TIME_PORT} (time)"),
        ]
    );
    // Без --adapter: один lookup первой цели (выбор интерфейса), маршрутизатор не ищется.
    let p = live::prepare(&config(&base), SeedPolicy::Required, &b, true).unwrap();
    assert_eq!(b.lookups(), vec![Ipv4Addr::new(198, 51, 100, 7)]);
    assert_eq!(p.binding.next_hop_mac, OFFLINE_MAC);
}

/// `--offline` с явными IP и MAC, но без `--source-port` не герметичен: интерфейс ищется по маршруту к цели, поэтому
/// preflight `--offline` (R1) видит обнаруженный интерфейс и отказы маршрута.
#[test]
fn offline_with_explicit_ip_and_mac_but_no_port_still_consults_the_os() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    b.routes.defaults_panic = true;
    let base = [
        "--offline",
        "-p80",
        "--seed",
        "1",
        "--adapter-ip",
        "10.255.0.1",
        "--adapter-mac",
        "00-11-22-33-44-55",
    ];
    let (r, out, log) = cli(&b, &with(&base, &["198.51.100.7"]));
    r.unwrap();
    assert!(out.is_empty());
    assert_eq!(b.lookups(), vec![Ipv4Addr::new(198, 51, 100, 7)]);
    assert_eq!(
        plus_lines(&log),
        [
            "[+] interface = eth0 (detected: route to 198.51.100.7)",
            "[+] source-mac = 00-11-22-33-44-55 (given)",
            "[+] source-ip = 10.255.0.1 (given)",
            "[+] router-ip = none (offline)",
            "[+] router-mac = 66-55-44-33-22-11 (offline)",
            "[+] seed = 1 (given)",
            &format!("[+] source-port = {TIME_PORT} (time)"),
        ]
    );
    // Отказ, зависящий от маршрута, не скрыт.
    let (r, _, log) = cli(&b, &with(&base, &["203.0.113.9"]));
    assert_eq!(
        r.unwrap_err(),
        "[-] FAIL: could not determine default interface\n    [hint] try \"--interface ethX\""
    );
    assert!(log.is_empty(), "{log}");
}

/// Прежний набор `TRACE` (lib-тесты): явные IP, MAC, MAC шлюза и порт.
const TRACE: [&str; 13] = [
    "--offline",
    "--packet-trace",
    "10.0.0.0/30",
    "-p80,443",
    "--seed",
    "5",
    "--adapter-ip",
    "10.255.0.1",
    "--adapter-mac",
    "00-11-22-33-44-55",
    "--router-mac",
    "66-55-44-33-22-11",
    "--source-port=40000-40003",
];

fn hermetic() -> FakeBackend {
    let mut b = FakeBackend::new();
    b.tables_panic = true;
    b.entropy_and_time_panic = true;
    b.panic_on_open = true;
    b
}

#[test]
fn offline_with_explicit_ip_mac_and_port_never_queries_the_os() {
    let b = hermetic();
    let args: Vec<&str> = TRACE
        .iter()
        .copied()
        .filter(|a| *a != "--packet-trace")
        .collect();
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    assert!(out.is_empty());
    assert_eq!(
        plus_lines(&log),
        [
            "[+] interface = none (offline)",
            "[+] source-mac = 00-11-22-33-44-55 (given)",
            "[+] source-ip = 10.255.0.1 (given)",
            "[+] router-ip = none (offline)",
            "[+] router-mac = 66-55-44-33-22-11 (offline)",
            "[+] seed = 5 (given)",
            "[+] source-port = 40000-40003 (given)",
        ]
    );
    let (r, _, log) = cli(&b, &with(&args, &["--adapter", "eth9"]));
    r.unwrap();
    assert!(
        plus_lines(&log).contains(&"[+] interface = eth9 (given)"),
        "{log}"
    );
}

/// stdout бинарника HEAD `2804fce` для `TRACE` (время из инжектированных часов, поэтому `0.0000`).
const TRACE_GOLDEN: &str = "\
SENT (0.0000) TCP  [10.255.0.1]:40002    > [10.0.0.2]:443        SYN
SENT (0.0000) TCP  [10.255.0.1]:40000    > [10.0.0.1]:80         SYN
SENT (0.0000) TCP  [10.255.0.1]:40000    > [10.0.0.3]:443        SYN
SENT (0.0000) TCP  [10.255.0.1]:40002    > [10.0.0.2]:80         SYN
SENT (0.0000) TCP  [10.255.0.1]:40003    > [10.0.0.3]:80         SYN
SENT (0.0000) TCP  [10.255.0.1]:40003    > [10.0.0.0]:80         SYN
SENT (0.0000) TCP  [10.255.0.1]:40003    > [10.0.0.1]:443        SYN
SENT (0.0000) TCP  [10.255.0.1]:40001    > [10.0.0.0]:443        SYN
";

#[test]
fn offline_packet_trace_golden_unchanged() {
    let b = hermetic();
    let (r, out, log) = cli(&b, &TRACE);
    r.unwrap();
    assert_eq!(out, TRACE_GOLDEN);
    assert_eq!(plus_lines(&log).len(), 7, "{log}");
}

/// C `main-initadapter.c:122–126`: source IP 0 значит «определить у интерфейса». `--adapter-ip 0.0.0.0` и алиас
/// `--source-ip 0.0.0.0` дают адрес интерфейса: в строке `[+]`, в ARP и в SYN.
#[test]
fn zero_adapter_ip_is_unset_and_the_interface_address_is_detected() {
    for flag in ["--adapter-ip", "--source-ip"] {
        let b = FakeBackend::new();
        let (r, out, log) = cli(&b, &with(&LIVE, &[flag, "0.0.0.0"]));
        r.unwrap();
        assert!(
            plus_lines(&log).contains(&"[+] source-ip = 192.0.2.5 (detected)"),
            "{flag}: {log}"
        );
        assert!(!log.contains("0.0.0.0"), "{flag}: {log}");
        let opened = b.opened();
        assert_eq!(opened.len(), 2, "{flag}: one ARP adapter, then the scan");
        assert_eq!(
            opened[0].adapter.sent_frames(),
            vec![encode_request(MY_MAC, u32::from(MY_IP), u32::from(GW)).to_vec()],
            "{flag}: the ARP sender IP is the interface address"
        );
        assert_eq!(opened[1].binding.source_ipv4, u32::from(MY_IP), "{flag}");
        let frames = opened[1].adapter.sent_frames();
        assert_eq!(syns_and_one_rst_per_reply(&frames).len(), 4, "{flag}");
        assert!(
            frames.iter().all(|f| f[26..30] == MY_IP.octets()),
            "{flag}: SYNs and RSTs come from the interface address"
        );
        assert_eq!(out.len(), 2 * 80, "{flag}");
    }
}

/// C `main-initadapter.c:170`: нулевой MAC шлюза значит «искать ARP-ом». `--router-mac 00-00-00-00-00-00` ведёт себя
/// как отсутствие флага: ARP к шлюзу маршрута, SYN на его MAC.
#[test]
fn zero_router_mac_is_unset_and_the_router_is_resolved_with_arp() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["--router-mac", "00-00-00-00-00-00"]));
    r.unwrap();
    let plus = plus_lines(&log);
    assert!(
        plus.contains(&"[+] router-ip = 192.0.2.1 (route gateway)"),
        "{log}"
    );
    assert!(
        plus.contains(&"[+] router-mac = 02-aa-00-00-00-02 (arp: 1 requests, 0 ms)"),
        "{log}"
    );
    assert!(!log.contains("00-00-00-00-00-00"), "{log}");
    let opened = b.opened();
    assert_eq!(opened.len(), 2, "one ARP adapter, then the scan");
    assert_eq!(
        opened[0].adapter.sent_frames(),
        vec![encode_request(MY_MAC, u32::from(MY_IP), u32::from(GW)).to_vec()]
    );
    assert_eq!(opened[1].binding.next_hop_mac, GW_MAC);
    let frames = opened[1].adapter.sent_frames();
    assert_eq!(syns_and_one_rst_per_reply(&frames).len(), 4);
    assert!(
        frames.iter().all(|f| f[0..6] == GW_MAC),
        "SYNs and RSTs go to the resolved MAC"
    );
    assert_eq!(out.len(), 2 * 80);
}

/// Воспроизведение ревью: `--offline --packet-trace` с `--adapter-ip 0.0.0.0` печатал `source-ip = 0.0.0.0 (given)`
/// и `SENT … [0.0.0.0]:40000`. Нулевой IP не задан, поэтому прогон не герметичен и берёт адрес интерфейса.
#[test]
fn offline_zero_adapter_ip_is_detected_not_sent_from_zero() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    b.routes.defaults_panic = true;
    let args = [
        "--offline",
        "--packet-trace",
        "10.0.0.1",
        "-p80",
        "--seed",
        "1",
        "--adapter-ip",
        "0.0.0.0",
        "--adapter-mac",
        "02-aa-00-00-00-01",
        "--source-port",
        "40000",
    ];
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    assert!(
        !out.contains("0.0.0.0") && !log.contains("0.0.0.0"),
        "{log}{out}"
    );
    assert_eq!(b.lookups(), vec![Ipv4Addr::new(10, 0, 0, 1)]);
    assert_eq!(
        plus_lines(&log),
        [
            "[+] interface = eth0 (detected: route to 10.0.0.1)",
            "[+] source-mac = 02-aa-00-00-00-01 (given)",
            "[+] source-ip = 192.0.2.5 (detected)",
            "[+] router-ip = none (offline)",
            "[+] router-mac = 66-55-44-33-22-11 (offline)",
            "[+] seed = 1 (given)",
            "[+] source-port = 40000 (given)",
        ]
    );
    assert_eq!(
        out,
        "SENT (0.0000) TCP  [192.0.2.5]:40000     > [10.0.0.1]:80         SYN\n"
    );
}

/// Приёмник, у которого запись падает не EPIPE (например, полный диск): на первой open-строке или, с `on_finish`,
/// только на завершающем flush.
struct FailingSink {
    reports: usize,
    on_finish: bool,
    /// Падает запись баннера, а не статуса.
    on_banner: bool,
    banners: usize,
}

const SINK_ERROR: &str = "write failed: No space left on device (os error 28)";

impl Sink for FailingSink {
    fn open(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn report(&mut self, reply: &Reply) -> Result<(), String> {
        self.reports += 1;
        if reply.status == PortStatus::Open && !self.on_finish && !self.on_banner {
            return Err(SINK_ERROR.into());
        }
        Ok(())
    }
    fn report_banner(&mut self, _: &BannerRecord) -> Result<(), String> {
        self.banners += 1;
        if self.on_banner {
            return Err(SINK_ERROR.into());
        }
        Ok(())
    }
    fn report_reply_banner(&mut self, b: BannerRecord) -> Result<(), String> {
        self.report_banner(&b)
    }
    fn report_connection_banner(&mut self, b: BannerRecord) -> Result<(), String> {
        self.report_banner(&b)
    }
    fn finish(&mut self) -> Result<(), String> {
        assert!(
            self.on_finish,
            "finish must not be called after a failed report"
        );
        Err(SINK_ERROR.into())
    }
}

/// Ошибка приёмника (не EPIPE) не прячет `[+] finished … sent N`: строка с `sent` engine печатается, затем
/// возвращается ошибка приёмника (exit 1, обёртка `rmasscan: error:`).
#[test]
fn sink_report_failure_still_prints_finished_with_the_engine_sent_count() {
    let b = FakeBackend::new();
    let mut log = Vec::new();
    let mut sink = FailingSink {
        reports: 0,
        on_finish: false,
        on_banner: false,
        banners: 0,
    };
    let r = live::run_live(&config(&LIVE), &b, &mut sink, &mut log);
    let log = String::from_utf8(log).unwrap();
    let e = r.unwrap_err();
    assert_eq!(e, SINK_ERROR);
    assert_eq!(
        rmasscan_cli::error_text(&e),
        format!("rmasscan: error: {SINK_ERROR}")
    );
    // `sent` это зонды; RST без состояния (Р8), успевшие уйти до Stop, в него не входят.
    let sent = syn_count(&b.opened()[1].adapter);
    let fin = plus_lines(&log).last().copied().unwrap_or_default();
    let reason = fin
        .strip_prefix("[+] finished: ")
        .and_then(|s| s.split(',').next())
        .unwrap_or_default();
    assert!(
        reason == "Stopped" || reason == "Completed",
        "the stopped engine's outcome: {log}"
    );
    assert_eq!(
        fin,
        format!(
            "[+] finished: {reason}, sent {sent}, replies {}, open 1",
            sink.reports
        ),
        "{log}"
    );
    assert!(sent > 0, "the engine sent SYNs before the sink failed");
}

/// Сбой только завершающего flush приёмника: скан закончился сам, строка finished та же, что при успехе.
#[test]
fn sink_finish_failure_still_prints_finished() {
    let b = FakeBackend::new();
    let mut log = Vec::new();
    let mut sink = FailingSink {
        reports: 0,
        on_finish: true,
        on_banner: false,
        banners: 0,
    };
    let r = live::run_live(&config(&LIVE), &b, &mut sink, &mut log);
    let log = String::from_utf8(log).unwrap();
    assert_eq!(r.unwrap_err(), SINK_ERROR);
    assert_eq!(
        plus_lines(&log).last().copied(),
        Some("[+] finished: Completed, sent 4, replies 4, open 2"),
        "{log}"
    );
}

/// `--debug if` (`Operation_DebugIF`): строки самопроверки адаптера C на fake-бэкенде,
/// MAC шлюза разрешён настоящим ARP через fake-адаптер.
#[test]
fn debug_if_prints_adapter_selftest_lines() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &["--debug", "if"]);
    r.unwrap();
    assert_eq!(
        out,
        "[+] if = eth0\n\
         [+] pcap = opened\n\
         [+] source-ipv4 = 192.0.2.5\n\
         [-] source-ipv6 = not found\n\
         [+] source-mac = 02:aa:00:00:00:01\n\
         [+] router-ip = 192.0.2.1\n\
         [+] router-mac-ipv4 = 02:aa:00:00:00:02\n"
    );
    assert!(log.is_empty(), "{log}");
    // Прочее значение операции не ставит: обычный путь скана требует целей, как у C после разбора.
    let (r, _, _) = cli(&b, &["--debug", "foo"]);
    assert!(r.is_err());
}

#[test]
fn iflist_prints_interfaces_and_default_routes() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    let (r, out, log) = cli(&b, &["--iflist"]);
    r.unwrap();
    assert_eq!(
        out,
        "lo index=1 mac=none ipv4=127.0.0.1 up other\n\
         eth0 index=2 mac=02-aa-00-00-00-01 ipv4=192.0.2.5 up ethernet\n\
         default via 192.0.2.1 dev eth0\n"
    );
    assert!(log.is_empty());
    assert!(b.lookups().is_empty());
}

fn outcome(reason: Reason) -> Outcome {
    Outcome {
        reason,
        progress: Progress {
            sent: 3,
            next_index: 3,
            received: 1,
            discarded: 0,
            duplicates: 0,
            rate: 0.0,
        },
        rx_health: RxHealth {
            kernel_drops: Some(0),
        },
    }
}

#[test]
fn stopped_completed_and_paused_outcomes_exit_zero() {
    for (reason, line) in [
        (
            Reason::Stopped,
            "[+] finished: Stopped, sent 3, replies 1, open 1\n",
        ),
        (
            Reason::Completed,
            "[+] finished: Completed, sent 3, replies 1, open 1\n",
        ),
        // Р4: первое Ctrl-C после старта это пауза, и C выходит с кодом 0.
        (
            Reason::Paused,
            "[+] finished: Paused, sent 3, replies 1, open 1\n",
        ),
    ] {
        let mut log = Vec::new();
        live::conclude(&outcome(reason), 1, 1, &mut log).unwrap();
        assert_eq!(String::from_utf8(log).unwrap(), line);
    }
}

#[test]
fn failed_outcome_exits_one_with_reason() {
    let mut log = Vec::new();
    let e = live::conclude(
        &outcome(Reason::Failed(FailReason::TxError("link down".into()))),
        0,
        0,
        &mut log,
    )
    .unwrap_err();
    assert!(e.contains("TxError") && e.contains("link down"), "{e}");
    assert_eq!(
        String::from_utf8(log).unwrap(),
        "[+] finished: Failed(TxError(\"link down\")), sent 3, replies 0, open 0\n"
    );
    // End-to-end: приём без статистики → Failed(RxStatsUnavailable), exit 1 (Err), строка finished напечатана.
    let mut b = FakeBackend::new();
    b.health = Some(HealthStep::Unavailable);
    let (r, _, log) = cli(&b, &LIVE);
    let e = r.unwrap_err();
    assert!(e.contains("RxStatsUnavailable"), "{e}");
    assert!(
        rmasscan_cli::error_text(&e).starts_with("rmasscan: error: "),
        "{e}"
    );
    // `sent` строки это зонды (`Progress.sent`), RST без состояния в него не входят (Р8).
    let sent = syn_count(&b.opened()[1].adapter);
    let fin = plus_lines(&log)
        .last()
        .copied()
        .unwrap_or_default()
        .to_string();
    assert!(
        fin.starts_with(&format!(
            "[+] finished: Failed(RxStatsUnavailable), sent {sent}, "
        )),
        "{log}"
    );
}

// ---------- Гость n2 (Windows 11, лабораторный стенд w01–w08b; PF3) ----------

const N2_LAB_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const N2_LAB_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x04, 0x80, 0xa9];

/// Гость n2: «Ethernet 2» 198.18.0.1/30 без шлюза, «Ethernet» 10.0.2.15 с единственным маршрутом по умолчанию через
/// 10.0.2.2, Loopback Pseudo-Interface 1. Маршруты это ровно то, что `route_parse` (IP Helper) теперь выдаёт для строк
/// гостя; в `rmasscan-net` это закрепляет `route_parse_tests::guest_n2_broadcast_is_on_link_own_address_and_loopback_
/// interface_are_local` на дословной таблице `Get-NetRoute`: 198.18.0.1 локален (адрес адаптера), сосед .2 и
/// широковещательный .3 on-link через «Ethernet 2», остальное через «Ethernet». Открытие адаптера паникует.
fn guest_n2() -> FakeBackend {
    let lab = |local| Route {
        ifindex: 14,
        ifname: "Ethernet 2".into(),
        gateway: None,
        local,
    };
    let mgmt = Route {
        ifindex: 3,
        ifname: "Ethernet".into(),
        gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
        local: false,
    };
    let nic = |name: &str, index: u32, guid: &str, mac: Option<[u8; 6]>, ethernet, ip| Iface {
        name: name.into(),
        index,
        device_id: format!("\\Device\\NPF_{guid}"),
        description: Some(name.into()),
        mac,
        mac_masked: false,
        ethernet,
        up: true,
        ipv4: vec![ip],
    };
    let mut b = FakeBackend::new();
    b.routes.rules = vec![
        (u32::from(N2_LAB_IP), u32::from(N2_LAB_IP), Some(lab(true))),
        (
            u32::from(Ipv4Addr::new(198, 18, 0, 0)),
            u32::from(Ipv4Addr::new(198, 18, 0, 3)),
            Some(lab(false)),
        ),
        (0, u32::MAX, Some(mgmt.clone())),
    ];
    b.routes.defaults = vec![mgmt];
    b.ifaces = vec![
        nic(
            "Ethernet",
            3,
            "{00000000-0000-0000-0000-000000000003}",
            Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
            true,
            Ipv4Addr::new(10, 0, 2, 15),
        ),
        nic(
            "Ethernet 2",
            14,
            "{C4617223-A264-44F4-BDC8-0EA27F02CC40}",
            Some(N2_LAB_MAC),
            true,
            N2_LAB_IP,
        ),
        nic(
            "Loopback Pseudo-Interface 1",
            1,
            "{00000000-0000-0000-0000-000000000001}",
            None,
            false,
            Ipv4Addr::LOCALHOST,
        ),
    ];
    b.neighbors.clear();
    b.panic_on_open = true;
    b
}

/// w06_multi_no_gateway из `WINDOWS_CASES` (rmasscan-lab `autodetect_verify.rs`): `CaseSpec::argv` (цели, `-p`, флагов
/// нет, `COMMON_ARGS`); его preflight это тот же argv с `--offline` (`autodetect_suite::preflight_argv`).
const W06: [&str; 8] = [
    "198.18.0.2-198.18.0.3",
    "-p80,443,8000-8007,8099",
    "--seed",
    "1",
    "--rate",
    "100",
    "--wait",
    "3",
];

/// w06 на таблице гостя. Preflight `--offline` печатает то, чего ждёт `preflight_expectation("w06_multi_no_gateway")`
/// (`Preflight::Interface("Ethernet 2")`: rc 0 и `[+] interface = Ethernet 2 (detected: route to 198.18.0.2)`), и
/// только строки `[+]`. Живой argv отказывает текстом и подсказками строки w06 (`fail`, `hints: ROUTER_HINTS`) без
/// единой строки `[+]` (`detection: None`) и до открытия адаптера. На 9496cd7 тот же preflight на госте напечатал
/// `[-] FAIL: 198.18.0.3 is an address of this host (route via Ethernet 2)`.
#[test]
fn guest_n2_w06_preflight_shows_ethernet_2_and_the_live_run_refuses_no_gateway() {
    let mut b = guest_n2();
    b.routes.defaults_panic = true;
    let (r, out, log) = cli(&b, &with(&W06, &["--offline"]));
    assert_eq!(r, Ok(()), "{log}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(
        log,
        format!(
            "[+] interface = Ethernet 2 (detected: route to 198.18.0.2)\n\
             [+] source-mac = 52-54-00-04-80-a9 (detected)\n\
             [+] source-ip = 198.18.0.1 (detected)\n\
             [+] router-ip = none (offline)\n\
             [+] router-mac = 66-55-44-33-22-11 (offline)\n\
             [+] seed = 1 (given)\n\
             [+] source-port = {TIME_PORT} (time)\n"
        )
    );
    assert_eq!(
        b.lookups(),
        [Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(198, 18, 0, 3)]
    );

    let b = guest_n2();
    let (r, out, log) = cli(&b, &W06);
    let e = r.unwrap_err();
    assert_eq!(
        e,
        "[-] FAIL: no default gateway on interface \"Ethernet 2\" for several on-link targets\n    \
         [hint] try \"--router-ip 192.0.2.1\" to specify different router\n    \
         [hint] try \"--router-mac 66-55-44-33-22-11\" instead to bypass ARP\n    \
         [hint] try \"--interface eth0\" to change interface"
    );
    assert_eq!(
        rmasscan_cli::error_text(&e),
        e,
        "C form, no rmasscan: error: wrapper"
    );
    assert!(out.is_empty() && log.is_empty(), "{log}");
    assert!(b.attempts().is_empty(), "nothing is opened");
}

/// Одна цель 198.18.0.3 (широковещательный адрес /30 стенда) на таблице гостя: on-link, следующий хоп это сама цель
/// (её разрешает ARP, как на Linux). Только `prepare` и строки `[+]` обнаружения: ни открытия, ни кадров. Адрес адаптера
/// 198.18.0.1 остаётся отказом `LocalTarget`; 224.0.0.0/4 и 255.255.255.255 по-прежнему не цели-пробы.
#[test]
fn guest_n2_single_broadcast_target_resolves_itself_on_link_and_own_address_refuses() {
    let b = guest_n2();
    let p = live::prepare(
        &config(&["198.18.0.3", "-p80", "--seed", "1"]),
        SeedPolicy::Required,
        &b,
        false,
    )
    .unwrap();
    assert_eq!(
        p.detected.next_hop,
        NextHop::Resolve {
            ip: Ipv4Addr::new(198, 18, 0, 3),
            why: NextHopWhy::OnLinkTarget,
        }
    );
    let mut log = Vec::new();
    live::print_detection(&p, &mut log).unwrap();
    assert_eq!(
        String::from_utf8(log).unwrap(),
        "[+] interface = Ethernet 2 (detected: route to 198.18.0.3)\n\
         [+] source-mac = 52-54-00-04-80-a9 (detected)\n\
         [+] source-ip = 198.18.0.1 (detected)\n\
         [+] router-ip = 198.18.0.3 (on-link target)\n"
    );
    assert!(b.attempts().is_empty(), "nothing is opened");

    let (r, out, log) = cli(&b, &["198.18.0.1", "-p80"]);
    assert_eq!(
        r.unwrap_err(),
        "[-] FAIL: 198.18.0.1 is an address of this host (route via Ethernet 2)\n    \
         [hint] try \"--interface ethX\" and \"--router-ip 192.0.2.1\""
    );
    assert!(out.is_empty() && log.is_empty(), "{log}");

    let b = guest_n2();
    let (r, _, log) = cli(&b, &["224.0.0.1,255.255.255.255", "-p80"]);
    assert_eq!(
        r.unwrap_err(),
        "[-] FAIL: no unicast target addresses to route to\n    \
         [hint] targets must include an address outside 0.0.0.0/8, 127.0.0.0/8 and 224.0.0.0/3"
    );
    assert!(log.is_empty() && b.lookups().is_empty(), "{log}");
}

// ---------- Mac стенда m1 (autodetect-suite macos, m01–m11; PF4) ----------

const M1_SCANNER_MAC: [u8; 6] = [0x02, 0xac, 0, 0, 0, 1];
const M1_PEER_MAC: [u8; 6] = [0x02, 0xac, 0, 0, 0, 2];

/// Mac стенда m1: feth4201 (сканер, без IPv4), feth4202 198.18.0.2/30 (IP-стек Mac в роли пира), lo0 и uplink en0
/// (документационные 192.0.2.10/24 через 192.0.2.1). Маршруты это то, что `route_parse` (route socket) теперь выдаёт
/// для ответов `RTM_GET` Mac при любом состоянии кеша маршрутов; в `rmasscan-net` это закрепляет
/// `route_parse_tests::mac_m1_only_addresses_of_this_host_are_local_and_they_route_via_lo0` на ответах из окна:
/// 198.18.0.2 (адрес feth4202), 127.0.0.0/8 и адрес en0 это адреса хоста через lo0, остальное в /30 on-link через
/// feth4202, прочее через en0. `root`: MAC видны, иначе скрыты ОС. Открытие адаптера паникует.
fn mac_m1(root: bool) -> FakeBackend {
    let lo0 = Route {
        ifindex: 1,
        ifname: "lo0".into(),
        gateway: None,
        local: true,
    };
    let peer = Route {
        ifindex: 36,
        ifname: "feth4202".into(),
        gateway: None,
        local: false,
    };
    let en0 = |gateway| Route {
        ifindex: 14,
        ifname: "en0".into(),
        gateway,
        local: false,
    };
    let nic = |name: &str, index, mac: Option<[u8; 6]>, ethernet, ipv4| Iface {
        name: name.into(),
        index,
        device_id: name.into(),
        description: None,
        mac: mac.filter(|_| root),
        mac_masked: mac.is_some() && !root,
        ethernet,
        up: true,
        ipv4,
    };
    let v4 = |a, b, c, d| u32::from(Ipv4Addr::new(a, b, c, d));
    let mut b = FakeBackend::new();
    b.routes.rules = vec![
        (v4(198, 18, 0, 2), v4(198, 18, 0, 2), Some(lo0.clone())),
        (v4(198, 18, 0, 0), v4(198, 18, 0, 3), Some(peer)),
        (v4(127, 0, 0, 0), v4(127, 255, 255, 255), Some(lo0.clone())),
        (v4(192, 0, 2, 10), v4(192, 0, 2, 10), Some(lo0)),
        (v4(192, 0, 2, 0), v4(192, 0, 2, 255), Some(en0(None))),
        (0, u32::MAX, Some(en0(Some(GW)))),
    ];
    b.routes.defaults = vec![en0(Some(GW))];
    b.ifaces = vec![
        nic("lo0", 1, None, false, vec![Ipv4Addr::LOCALHOST]),
        nic(
            "en0",
            14,
            Some([0x02, 0xbb, 0, 0, 0, 14]),
            true,
            vec![Ipv4Addr::new(192, 0, 2, 10)],
        ),
        nic("feth4201", 35, Some(M1_SCANNER_MAC), true, vec![]),
        nic(
            "feth4202",
            36,
            Some(M1_PEER_MAC),
            true,
            vec![Ipv4Addr::new(198, 18, 0, 2)],
        ),
    ];
    b.neighbors.clear();
    b.panic_on_open = true;
    b
}

/// argv строки `MACOS_CASES` (rmasscan-lab `autodetect_verify.rs`, `CaseSpec::argv`): цель 198.18.0.2, `-p` строк
/// `MACOS`/`MACOS_REFUSAL`, флаги строки и `COMMON_ARGS`.
fn m1_argv(flags: &[&'static str]) -> Vec<&'static str> {
    ["198.18.0.2", "-p8000-8007,9000-9003"]
        .into_iter()
        .chain(flags.iter().copied())
        .chain(["--seed", "1", "--rate", "100", "--wait", "3"])
        .collect()
}

/// Отказ строки m05_user_no_adapter дословно: `[-] FAIL: ` и `LOCAL_TARGET` (его же ждёт
/// `preflight_expectation("m05_user_no_adapter")`, `Preflight::Refusal`), затем `LOCAL_HINT`.
const M05_REFUSAL: &str = "[-] FAIL: 198.18.0.2 is an address of this host (route via lo0)\n    \
                           [hint] try \"--interface ethX\" and \"--router-ip 192.0.2.1\"";

/// m05_user_no_adapter: его preflight (argv строки и `--offline` в конце, `autodetect_suite::preflight_argv`) и живой
/// argv печатают ровно отказ и подсказку строки, без единой строки `[+]`, после одного lookup и без открытия; под root
/// тоже. В окне на b7e397a этот preflight напечатал `[-] FAIL: MAC of interface "feth4202" is os-masked (…)`: маршрут
/// подсети через feth4202 не считался адресом хоста (герметичный RED/GREEN этого в `route_parse_tests::mac_m1_*`).
#[test]
fn mac_m1_m05_preflight_and_live_run_print_the_local_target_refusal() {
    for root in [false, true] {
        for argv in [with(&m1_argv(&[]), &["--offline"]), m1_argv(&[])] {
            let b = mac_m1(root);
            let (r, out, log) = cli(&b, &argv);
            let e = r.unwrap_err();
            assert_eq!(e, M05_REFUSAL, "root {root}, {argv:?}");
            assert_eq!(rmasscan_cli::error_text(&e), e, "C form, no wrapper");
            assert!(out.is_empty() && log.is_empty(), "{log}");
            assert_eq!(b.lookups(), [Ipv4Addr::new(198, 18, 0, 2)]);
            assert!(b.attempts().is_empty(), "nothing is opened");
        }
    }
}

/// Остальные строки `MACOS_CASES` и `MACOS_ROOT_CASES` с их argv: у случаев с `--adapter` и `--router-ip`/`--router-mac`
/// маршруты не ищутся вовсе. Обнаружение печатает строки `[+]` по `detection`, `router_ip`, `router_mac` строки (строку
/// ARP `router-mac … (arp: …)` печатает живой путь после резолвера), отказы m01 и m06 это `fail` и `hints` строк,
/// `--iflist` (m07, m11) показывает строку стенда feth4201 с MAC `masked` без root и настоящим MAC под root. Ничего не
/// открывается.
#[test]
fn mac_m1_adapter_cases_skip_the_route_lookup_and_print_the_table_lines() {
    let scanner = ["--adapter", "feth4201", "--adapter-ip", "198.18.0.1"];
    let mac = ["--adapter-mac", "02-ac-00-00-00-01"];
    let router = ["--router-ip", "198.18.0.2"];
    let given_lines = "[+] interface = feth4201 (given)\n\
                       [+] source-mac = 02-ac-00-00-00-01 (given)\n\
                       [+] source-ip = 198.18.0.1 (given)\n";
    for (tag, root, flags, lines) in [
        (
            "m02_user_explicit",
            false,
            [&scanner[..], &mac, &router].concat(),
            format!("{given_lines}[+] router-ip = 198.18.0.2 (given)\n"),
        ),
        (
            "m03_user_router_mac",
            false,
            [
                &scanner[..],
                &mac,
                &router,
                &["--router-mac", "02-ac-00-00-00-02"],
            ]
            .concat(),
            format!(
                "{given_lines}[+] router-ip = 198.18.0.2 (given)\n\
                 [+] router-mac = 02-ac-00-00-00-02 (given)\n"
            ),
        ),
        (
            "m04_user_arp_timeout",
            false,
            [&scanner[..], &mac, &["--router-ip", "198.18.0.3"]].concat(),
            format!("{given_lines}[+] router-ip = 198.18.0.3 (given)\n"),
        ),
        (
            "m10_root_auto_mac",
            true,
            [&scanner[..], &router].concat(),
            "[+] interface = feth4201 (given)\n\
             [+] source-mac = 02-ac-00-00-00-01 (detected)\n\
             [+] source-ip = 198.18.0.1 (given)\n\
             [+] router-ip = 198.18.0.2 (given)\n"
                .to_string(),
        ),
    ] {
        let b = mac_m1(root);
        let p = live::prepare(&config(&m1_argv(&flags)), SeedPolicy::Required, &b, false)
            .unwrap_or_else(|e| panic!("{tag}: {e}"));
        let mut log = Vec::new();
        live::print_detection(&p, &mut log).unwrap();
        assert_eq!(String::from_utf8(log).unwrap(), lines, "{tag}");
        assert!(b.lookups().is_empty(), "{tag}: no route lookup");
        assert!(b.attempts().is_empty(), "{tag}: nothing is opened");
    }

    for (tag, flags, refusal) in [
        (
            "m01_user_masked",
            [&scanner[..], &router].concat(),
            "[-] FAIL: MAC of interface \"feth4201\" is os-masked (Darwin hides MACs from unprivileged processes)\n    \
             [hint] run as root, or try something like \"--source-mac 00-11-22-33-44-55\"",
        ),
        (
            "m06_user_no_ip",
            [&["--adapter", "feth4201"][..], &mac, &router].concat(),
            "[-] FAIL: failed to detect IP of interface \"feth4201\"\n    \
             [hint] did you spell the name correctly?\n    \
             [hint] if it has no IP address, manually set with something like \"--source-ip 198.51.100.17\"",
        ),
    ] {
        let b = mac_m1(false);
        let (r, out, log) = cli(&b, &m1_argv(&flags));
        assert_eq!(r.unwrap_err(), refusal, "{tag}");
        assert!(out.is_empty() && log.is_empty(), "{tag}: {log}");
        assert!(b.lookups().is_empty(), "{tag}: no route lookup");
    }

    for (tag, root, macs) in [
        ("m07_user_iflist", false, ["masked"; 3]),
        (
            "m11_root_iflist",
            true,
            [
                "02-bb-00-00-00-0e",
                "02-ac-00-00-00-01",
                "02-ac-00-00-00-02",
            ],
        ),
    ] {
        let b = mac_m1(root);
        let (r, out, log) = cli(&b, &["--iflist"]);
        r.unwrap();
        assert_eq!(
            out,
            format!(
                "lo0 index=1 mac=none ipv4=127.0.0.1 up other\n\
                 en0 index=14 mac={} ipv4=192.0.2.10 up ethernet\n\
                 feth4201 index=35 mac={} ipv4=- up ethernet\n\
                 feth4202 index=36 mac={} ipv4=198.18.0.2 up ethernet\n\
                 default via 192.0.2.1 dev en0\n",
                macs[0], macs[1], macs[2]
            ),
            "{tag}"
        );
        assert!(log.is_empty() && b.lookups().is_empty(), "{tag}: {log}");
    }
}

/// Открытые порты в порядке ответов (= порядок SYN адаптера скана; RST без состояния, Р8, не в счёт).
fn open_in_reply_order(b: &FakeBackend) -> Vec<(Ipv4Addr, u16)> {
    b.opened()[1]
        .adapter
        .sent_frames()
        .iter()
        .filter(|f| is_syn(f))
        .map(|f| syn_dst(f))
        .filter(|d| OPEN.contains(d))
        .collect()
}

fn list_line((ip, port): (Ipv4Addr, u16)) -> String {
    format!("open tcp {port} {ip} {UNIX_TIME}\n")
}

/// `-oL FILE`: записи с временем стенки в файл, stdout молчит (Р3), строки `[+]` те же.
#[test]
fn live_scan_writes_list_file_and_keeps_stdout_silent() {
    let scratch = Scratch::new();
    let path = scratch.path("scan.list");
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["-oL", path.to_str().unwrap()]));
    r.unwrap();
    assert_eq!(out, "", "stdout is silent with a file format");
    let open = open_in_reply_order(&b);
    assert_eq!(open.len(), 2);
    let body: String = open.into_iter().map(list_line).collect();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("#masscan\n{body}# end\n")
    );
    assert_eq!(
        plus_lines(&log).last().copied(),
        Some("[+] finished: Completed, sent 4, replies 4, open 2"),
        "{log}"
    );
}

/// Review Focus 2: `--interactive -oL -` пишет обе ветки в один stdout в порядке C (`output.c:766–876`): строка
/// `Discovered`, затем ленивый заголовок у первой записи, затем запись; подвал в конце.
#[test]
fn interactive_and_list_to_stdout_interleave_like_c() {
    let b = FakeBackend::new();
    let (r, out, _) = cli(&b, &with(&LIVE, &["--interactive", "-oL", "-"]));
    r.unwrap();
    let open = open_in_reply_order(&b);
    let mut want = String::new();
    for (i, d) in open.iter().enumerate() {
        want.push_str(&discovered_line(d.0, d.1));
        if i == 0 {
            want.push_str("#masscan\n");
        }
        want.push_str(&list_line(*d));
    }
    want.push_str("# end\n");
    assert_eq!(out, want);
}

/// `-oG -`: заголовок называет порты конфигурации (слитые, как `massip_optimize`), имена сервисов из бэкенда.
#[test]
fn live_grepable_names_the_scanned_ports_and_backend_services() {
    let b = FakeBackend::new();
    let (r, out, _) = cli(&b, &with(&LIVE, &["-oG", "-"]));
    r.unwrap();
    let mut want = String::from(
        "# Masscan 1.3.9-integration scan initiated Fri Jan 15 11:25:45 2027\n\
         # Ports scanned: TCP(2;80-81) UDP(0;) SCTP(0;) PROTOCOLS(0;)\n",
    );
    for (ip, port) in open_in_reply_order(&b) {
        let name = if port == 80 { "http" } else { "unknown" };
        want.push_str(&format!(
            "Timestamp: {UNIX_TIME}\tHost: {ip} ()\tPorts: {port}/open/tcp//{name}//\n"
        ));
    }
    want.push_str("# Masscan done at Fri Jan 15 11:25:45 2027\n");
    assert_eq!(out, want);
}

/// Р8: файл не открылся (каталог вместо файла) - exit 1, текст C без обёртки, ни одного кадра и ни одного ARP.
#[test]
fn open_failure_sends_no_frame() {
    let scratch = Scratch::new();
    let dir = scratch.dir();
    for (extra, word) in [
        (&[][..], "writing"),
        (&["--append-output"][..], "appending"),
    ] {
        let b = FakeBackend::new();
        let mut args = with(&LIVE, extra);
        args.extend(["-oL", dir.to_str().unwrap()]);
        let (r, out, _) = cli(&b, &args);
        let e = r.unwrap_err();
        let mut lines = e.lines();
        assert_eq!(
            lines.next(),
            Some(format!("out: could not open file for {word}").as_str())
        );
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with(&format!("{}: ", dir.display())),
            "{e}"
        );
        assert_eq!(rmasscan_cli::error_text(&e), e, "C form, no wrapper");
        assert!(out.is_empty());
        assert!(b.attempts().is_empty(), "no adapter was opened");
        assert!(b.tx_journal().is_empty(), "no frame, not even ARP");
    }
}

/// main.c:1720-1742: цели и порты проверяются до `main_scan` и до `output_create` (output.c:799-803), поэтому
/// отказ по целям/портам идёт раньше отказа «нет файла вывода».
#[test]
fn target_and_port_refusal_precedes_the_output_file_refusal() {
    for (args, want) in [
        (
            &["--output-format", "json"][..],
            "target IP address list empty",
        ),
        (
            &["-p80", "--output-format", "json"][..],
            "target IP address list empty",
        ),
        (
            &["198.51.100.1", "--output-format", "json"][..],
            "no ports were specified",
        ),
    ] {
        let b = FakeBackend::new();
        let (r, out, log) = cli(&b, args);
        let e = r.unwrap_err();
        assert!(!e.contains("no output file"), "{args:?}: {e}");
        assert!(e.contains(want), "{args:?}: {e}");
        assert!(out.is_empty() && log.is_empty(), "{args:?}: {log}");
        assert!(b.attempts().is_empty() && b.tx_journal().is_empty());
    }
}

/// Решение 2 контроллера: реальный формат без имени файла отклоняется до обнаружения ARP и кадров.
#[test]
fn file_format_without_a_filename_sends_no_frame() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["--output-format", "json"]));
    assert_eq!(
        r.unwrap_err(),
        "[-] ERR: no output file, use `--output-filename <filename>` to set one\n\
         [-] ERR: for `stdout`, use `--output-filename -`"
    );
    assert!(out.is_empty() && log.is_empty(), "{log}");
    assert!(b.attempts().is_empty() && b.tx_journal().is_empty());
    // `none` скан идёт, но ничего не пишет: ни stdout, ни файла.
    let b = FakeBackend::new();
    let (r, out, _) = cli(&b, &with(&LIVE, &["--output-format", "none"]));
    r.unwrap();
    assert_eq!(out, "");
    assert_eq!(
        syns_and_one_rst_per_reply(&b.opened()[1].adapter.sent_frames()).len(),
        4
    );
}

/// stdout, который отказывает (не EPIPE) после `limit` байт.
struct FailAfter {
    bytes: Vec<u8>,
    limit: usize,
}

impl std::io::Write for FailAfter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len() + b.len() > self.limit {
            return Err(std::io::Error::other("No space left on device"));
        }
        self.bytes.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Review Focus 1: ошибка записи посреди скана останавливает engine, `[+] finished:` с `sent` печатается, итог `Err`
/// (exit 1); подвал после ошибки не пишется.
#[test]
fn write_error_mid_scan_stops_and_fails() {
    let b = FakeBackend::new();
    let header_and_one = "#masscan\n".len() + list_line((T1, 80)).len();
    let mut out = FailAfter {
        bytes: Vec::new(),
        limit: header_and_one,
    };
    let mut log = Vec::new();
    let r = rmasscan_cli::run(&parse(&with(&LIVE, &["-oL", "-"])), &b, &mut out, &mut log);
    let log = String::from_utf8(log).unwrap();
    let e = r.unwrap_err();
    assert_eq!(e, "write failed: No space left on device");
    let first = open_in_reply_order(&b)[0];
    assert_eq!(
        String::from_utf8(out.bytes).unwrap(),
        format!("#masscan\n{}", list_line(first))
    );
    let fin = plus_lines(&log).last().copied().unwrap_or_default();
    assert!(fin.starts_with("[+] finished: "), "{log}");
    // `sent` это зонды; RST без состояния (Р8), успевшие уйти до Stop, в него не входят.
    assert!(
        fin.contains(&format!("sent {}", syn_count(&b.opened()[1].adapter))),
        "{log}"
    );
}

/// `--readscan` не открывает адаптер и не читает таблицы ОС.
#[test]
fn readscan_opens_nothing_and_reads_no_tables() {
    let mut b = FakeBackend::new();
    b.tables_panic = true;
    b.panic_on_open = true;
    let scratch = Scratch::new();
    let missing = scratch.path("missing.scan");
    let (r, out, log) = cli(&b, &["--readscan", missing.to_str().unwrap(), "-oL", "-"]);
    assert_eq!(rmasscan_cli::error_text(&r.unwrap_err()), "");
    assert!(out.is_empty());
    assert!(log.contains("[-] FAIL: --readscan\n"), "{log}");
    assert!(b.lookups().is_empty() && b.attempts().is_empty());
}

/// Все `.rs` под `dir`, рекурсивно, в стабильном порядке.
fn rs_files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            found.extend(rs_files_under(&p));
        } else if p.extension().is_some_and(|e| e == "rs") {
            found.push(p);
        }
    }
    found
}

/// Исходник вне `main.rs` и `os_backend.rs` не знает `OsBackend`: ни модуля, ни открытия адаптеров, ни таблиц ОС.
fn assert_no_os_backend_reach(name: &str, src: &str) {
    assert!(!src.contains("mod os_backend"), "{name}");
    assert!(
        !src.contains("open_explicit("),
        "{name} must not open adapters"
    );
    assert!(!src.contains("os_route_table("), "{name}");
    assert!(!src.contains("os_interfaces("), "{name}");
}

/// `OsBackend` недостижим из тестов: модуль и `fn main` бинарника под `cfg(not(test))`, библиотека его не знает,
/// а `open_explicit` зовёт только `os_backend.rs` (compile-time отсутствие экспорта проверяет doctest
/// `compile_fail` в `lib.rs`).
#[test]
fn os_backend_is_absent_under_test() {
    let main = include_str!("../src/main.rs");
    assert!(main.contains("#[cfg(not(test))]\nmod os_backend;"));
    assert!(main.contains("#[cfg(not(test))]\nfn main("));
    assert!(!main.contains("#[test]"), "unit tests live in the library");
    // Каждый `.rs` под `src/` (кроме `main.rs` и `os_backend.rs`, у которых свои утверждения): новый модуль
    // попадает под проверку сам, без правки списка.
    let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = rs_files_under(&src_dir);
    assert!(
        files.len() >= 10,
        "the walk must see the whole tree: {files:?}"
    );
    for path in files {
        let name = path.strip_prefix(&src_dir).unwrap().to_string_lossy();
        if name == "main.rs" || name == "os_backend.rs" {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        assert_no_os_backend_reach(&name, &src);
    }
    let os = include_str!("../src/os_backend.rs");
    assert!(os.contains("open_explicit("));
}

const LIVE5: [&str; 4] = ["198.51.100.1-198.51.100.2", "-p80,81", "--wait", "5"];

/// Фрагменты статуса (`\r`-терминированные) из stderr.
fn status_fragments(log: &str) -> Vec<&str> {
    log.split(['\r', '\n'])
        .filter(|l| l.starts_with("rate:") || l.starts_with("{\"state\""))
        .collect()
}

#[test]
fn status_lines_on_stderr_by_default() {
    let b = FakeBackend::new();
    // Каждый sleep ManualClock двигает время; ждём достаточно долго, чтобы прошли отсчёты по 250 мс.
    let (r, _, log) = cli(&b, &with(&LIVE5, &[]));
    r.unwrap();
    let frags = status_fragments(&log);
    assert!(!frags.is_empty(), "no status line: {log:?}");
    assert!(frags.iter().all(|f| f.contains("-kpps")), "{frags:?}");
    // Последний фрагмент затёрт 77 пробелами, после него отдельная строка [+] finished.
    let last = log.lines().last().unwrap();
    assert!(
        last.starts_with(&" ".repeat(77)) || last.contains(&format!("{}\r", " ".repeat(77))),
        "{last:?}"
    );
    assert!(
        normalize_stderr_line(last).starts_with("[+] finished: "),
        "{last:?}"
    );
}

#[test]
fn nostatus_prints_elapsed_to_stdout() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["--nostatus"]));
    r.unwrap();
    assert!(!log.contains("rate:") && !log.contains('\r'), "{log:?}");
    let last = out.lines().last().unwrap();
    let ms = last.strip_suffix(" milliseconds elapsed").unwrap();
    assert!(ms.parse::<u64>().is_ok(), "{out:?}");
    assert!(out.ends_with(" milliseconds elapsed\n"));
}

/// `-oJ - --nostatus`: stdout это файл вывода. C закрывает его в `close_rotate` (`fp = stdout` из `output.c:216`,
/// `fclose` на `output.c:268`) до `printf` времени скана (`main.c:1551`), поэтому в stdout только документ JSON. С
/// настоящим файлом строка времени остаётся в stdout.
#[test]
fn nostatus_with_stdout_format_keeps_stdout_pure() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE, &["-oJ", "-", "--nostatus"]));
    r.unwrap();
    assert!(!log.contains("rate:") && !log.contains('\r'), "{log:?}");
    let open = open_replies(&b);
    assert_eq!(open.len(), 2);
    assert_eq!(out, json_file(&open));

    let scratch = Scratch::new();
    let path = scratch.path("nostatus.json");
    let b = FakeBackend::new();
    let (r, out, _) = cli(
        &b,
        &with(&LIVE, &["-oJ", path.to_str().unwrap(), "--nostatus"]),
    );
    r.unwrap();
    let ms = out.strip_suffix(" milliseconds elapsed\n").unwrap();
    assert!(ms.parse::<u64>().is_ok(), "{out:?}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        json_file(&open_replies(&b))
    );
}

#[test]
fn ndjson_status_lines() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &with(&LIVE5, &["--ndjson-status"]));
    r.unwrap();
    let frags = status_fragments(&log);
    assert!(!frags.is_empty(), "no ndjson status: {log:?}");
    assert!(
        frags
            .iter()
            .all(|f| f.ends_with("}}") || f.ends_with("}}}")),
        "{frags:?}"
    );
    assert!(!out.contains("milliseconds elapsed"), "{out:?}");
    assert!(!log.contains("rate:"), "{log:?}");
}

/// Процент тика статуса `rate: …, P% done, …`.
fn status_percent(f: &str) -> f64 {
    f.split("-kpps, ")
        .nth(1)
        .and_then(|r| r.split("% done").next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("no percent in {f:?}"))
}

/// Minor 1 финального ревью: с `--retries` позиция переходит `range` уже на 1/(retries+1) передачи, а SYN ещё уходят.
/// Обратный отсчёт `--wait` начинается с конца передачи (позиция дошла до `effective_end` = `(retries + 1) * range`,
/// тот же момент, от которого engine отсчитывает ожидание), а процент по-прежнему считается от `range`, как у C
/// (`main.c:1427-1437`: `status_print(min_index, range, …)`, отсюда 141.67% у оракула).
#[test]
fn wait_countdown_starts_at_the_end_of_transmission_with_retries() {
    let mut b = FakeBackend::new();
    // range 4, `--retries 1`: позиции 0..8, на позицию два SYN (16 SYN); после 12-го SYN позиция 5 или 6 из 8, и
    // передача стоит, пока цикл событий не сделает `STALL_POLLS` итераций.
    b.stall_tx_at = Some(12);
    let (r, _, log) = cli(&b, &with(&LIVE5, &["--retries", "1"]));
    r.unwrap();
    // 16 SYN; RST без состояния получают 4 свежих ответа, повторы ответа на повторы зондов глушит дедуп (Р8).
    let frames = b.opened().last().unwrap().adapter.sent_frames();
    assert_eq!(syns_and_one_rst_per_reply(&frames).len(), 16);
    assert_eq!(frames.len(), 20);
    let frags = status_fragments(&log);
    let (waiting, running): (Vec<&str>, Vec<&str>) =
        frags.iter().partition(|f| f.contains(" waiting "));
    // Остановка видна: тик передачи за `range` (100%) и до конца передачи (200%).
    assert!(
        running
            .iter()
            .any(|f| status_percent(f) > 100.0 && status_percent(f) < 200.0),
        "{frags:?}"
    );
    // Ни одного тика ожидания до конца передачи.
    assert!(
        waiting.iter().all(|f| status_percent(f) >= 200.0),
        "{waiting:?}"
    );
}

// ---------- Ctrl-C (Р18) ----------

/// Ожидание `--wait 3600` идёт по `ManualClock` (72 000 пустых `recv`): скан не успевает закончиться сам раньше, чем
/// цикл событий увидит нажатие, поэтому итог `Stopped` детерминирован.
const LONG_WAIT: [&str; 4] = ["198.51.100.1-198.51.100.2", "-p80,81", "--wait", "3600"];

/// Короткое окно `--wait` (20 с часов = 400 пустых `recv`) для тестов паузы: нажатие приходит из потока TX, пока передача
/// ещё идёт (`PressInTx`), и скан после паузы быстро заканчивается.
const SHORT_WAIT: [&str; 4] = ["198.51.100.1-198.51.100.2", "-p80,81", "--wait", "20"];

/// Строка C первого Ctrl-C (`main.c:1136–1139`): текст, 44 пробела, `\n`.
fn waiting_line() -> String {
    format!("waiting several seconds to exit...{}\n", " ".repeat(44))
}

/// Конвейер вывода, который «нажимает Ctrl-C» на первом открытом ответе: счётчик fake поднимается посреди первой
/// пачки `Results`, цикл событий увидит его на следующей итерации. Запоминает каждый переданный ответ.
struct PressOnFirstOpen<'a> {
    pipeline: Pipeline<'a>,
    presses: Arc<AtomicU32>,
    reported: Vec<Reply>,
}

impl Sink for PressOnFirstOpen<'_> {
    fn open(&mut self) -> Result<(), String> {
        self.pipeline.open()
    }
    fn report(&mut self, reply: &Reply) -> Result<(), String> {
        self.pipeline.report(reply)?;
        if reply.status == PortStatus::Open {
            self.presses.fetch_max(1, Ordering::SeqCst);
        }
        self.reported.push(*reply);
        Ok(())
    }
    fn report_banner(&mut self, b: &BannerRecord) -> Result<(), String> {
        self.pipeline.report_banner(b)
    }
    fn report_reply_banner(&mut self, b: BannerRecord) -> Result<(), String> {
        Sink::report_reply_banner(&mut self.pipeline, b)
    }
    fn report_connection_banner(&mut self, b: BannerRecord) -> Result<(), String> {
        Sink::report_connection_banner(&mut self.pipeline, b)
    }
    fn finish(&mut self) -> Result<(), String> {
        self.pipeline.finish()
    }
}

/// Ответы `open` фиктивной сети в порядке SYN адаптера скана, как их видит приёмник (`reply_to_syn`: TTL 64).
fn open_replies(b: &FakeBackend) -> Vec<Reply> {
    open_in_reply_order(b)
        .into_iter()
        .map(|(ip, port)| Reply {
            remote_ip: u32::from(ip),
            remote_port: port,
            local_ip: u32::from(MY_IP),
            local_port: TIME_PORT,
            status: PortStatus::Open,
            tcp_flags: 0x12,
            ttl: 64,
            ip_proto: 6,
            mac: None,
            ip6: None,
        })
        .collect()
}

/// `-oJ` с записями `open` (время стенки fake): `[`, записи через `,`, `]`.
fn json_file(open: &[Reply]) -> String {
    let records: Vec<String> = open
        .iter()
        .map(|r| {
            format!(
                "{{   \"ip\": \"{}\",   \"timestamp\": \"{UNIX_TIME}\", \"ports\": [ {{\"port\": {}, \"proto\": \
                 \"tcp\", \"status\": \"open\", \"reason\": \"syn-ack\", \"ttl\": {}}} ] }}\n",
                Ipv4Addr::from(r.remote_ip),
                r.remote_port,
                r.ttl
            )
        })
        .collect();
    format!("[\n{}]\n", records.join(",\n"))
}

/// `-oX` с записями `open`: заголовок, записи и подвал `runstats` (`2027-01-15 11:25:45` это `UNIX_TIME` в UTC).
fn xml_file(open: &[Reply]) -> String {
    let mut s = format!(
        "<?xml version=\"1.0\"?>\r\n<!-- masscan v1.0 scan -->\r\n<nmaprun scanner=\"masscan\" \
         start=\"{UNIX_TIME}\" version=\"1.0-BETA\"  xmloutputversion=\"1.03\">\r\n\
         <scaninfo type=\"syn\" protocol=\"tcp\" />\r\n"
    );
    for r in open {
        s.push_str(&format!(
            "<host endtime=\"{UNIX_TIME}\"><address addr=\"{}\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" \
             portid=\"{}\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"{}\"/></port></ports></host>\r\n",
            Ipv4Addr::from(r.remote_ip),
            r.remote_port,
            r.ttl
        ));
    }
    let n = open.len();
    s.push_str(&format!(
        "<runstats>\r\n<finished time=\"{UNIX_TIME}\" timestr=\"2027-01-15 11:25:45\" elapsed=\"0\" />\r\n\
         <hosts up=\"{n}\" down=\"0\" total=\"{n}\" />\r\n</runstats>\r\n</nmaprun>\r\n"
    ));
    s
}

/// Р18, Р4: первое Ctrl-C посреди передачи печатает строку C и ставит engine на паузу; приёмник дописывает записи и
/// подвал (`-oJ` закрыт `]\n`, `-oX` закрыт `</nmaprun>\r\n`), `[+] finished: Paused`, `Ok` (exit 0). Ни один принятый
/// ответ не теряется: в файле ровно открытые ответы, переданные приёмнику, включая пачки после остановки.
#[test]
fn first_interrupt_pauses_and_finishes_outputs() {
    for format in ["-oJ", "-oX"] {
        let scratch = Scratch::new();
        let path = scratch.path(&format!("interrupt{format}"));
        let mut b = FakeBackend::new();
        b.press_in_tx = Some(PressInTx {
            at: 2,
            late_first: false,
        });
        let parsed = parse(&with(&SHORT_WAIT, &[format, path.to_str().unwrap()]));
        let (mut stdout, mut log) = (Vec::new(), Vec::new());
        let (r, reported) = {
            let env = OutputEnv {
                wall: &b,
                services: ServiceNames::empty(),
                ports: Vec::new(),
                scan_started: None,
            };
            let mut sink = PressOnFirstOpen {
                pipeline: Pipeline::new(parsed.output_options().unwrap(), &mut stdout, env),
                presses: Arc::new(AtomicU32::new(0)),
                reported: Vec::new(),
            };
            let r = live::run_live(&parsed.to_config().unwrap(), &b, &mut sink, &mut log);
            (r, sink.reported)
        };
        let log = String::from_utf8(log).unwrap();
        assert_eq!(
            r.unwrap().reason,
            Reason::Paused,
            "{format}: {:?}",
            plus_lines(&log)
        );
        assert_eq!(b.presses(), 1, "one press");
        assert_eq!(
            log.matches(&waiting_line()).count(),
            1,
            "{:?}",
            plus_lines(&log)
        );
        let open: Vec<Reply> = reported
            .iter()
            .copied()
            .filter(|r| r.status == PortStatus::Open)
            .collect();
        assert!(
            !open.is_empty(),
            "the first two probes include an open reply"
        );
        // `sent` строки это зонды; RST без состояния на ответы (Р8) идут и после паузы, в окне `--wait`.
        let sent = syns_and_one_rst_per_reply(&b.opened()[1].adapter.sent_frames()).len();
        let finished = format!(
            "[+] finished: Paused, sent {sent}, replies {}, open {}",
            reported.len(),
            open.len()
        );
        assert_eq!(plus_lines(&log).last().copied(), Some(finished.as_str()));
        assert!(log.find(&waiting_line()).unwrap() < log.find("[+] finished: ").unwrap());
        assert!(stdout.is_empty(), "stdout is silent with a file format");
        let want = if format == "-oJ" {
            json_file(&open)
        } else {
            xml_file(&open)
        };
        assert_eq!(std::fs::read_to_string(&path).unwrap(), want, "{format}");
    }
}

/// Review Focus 5, Р18 (`main.c:1131-1154`): Ctrl-C во время ARP (ответ уже пришёл) до первой записи: файл остаётся
/// 0 байт, без заголовка и подвала, `[+] finished: Stopped, sent 0, replies 0, open 0`, exit 0, адаптер скана не
/// открывается и ни один SYN не уходит. Обработчик ставится ровно один раз, до открытия адаптера ARP.
#[test]
fn interrupt_without_records_leaves_empty_file() {
    for format in ["-oJ", "-oX"] {
        let scratch = Scratch::new();
        let path = scratch.path(&format!("interrupt-empty{format}"));
        let mut b = FakeBackend::new();
        b.press_during_arp = true;
        b.silent_targets = true;
        let (r, out, log) = cli(&b, &with(&LONG_WAIT, &[format, path.to_str().unwrap()]));
        r.unwrap();
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"", "{format}");
        assert_eq!(b.presses(), 1, "one press");
        assert_eq!(
            log.matches(&waiting_line()).count(),
            1,
            "{:?}",
            plus_lines(&log)
        );
        assert_eq!(
            plus_lines(&log).last().copied(),
            Some("[+] finished: Stopped, sent 0, replies 0, open 0")
        );
        assert_eq!(b.opened().len(), 1, "only the ARP adapter is opened");
        assert!(
            b.tx.lock().unwrap().iter().all(|f| is_arp(f)),
            "no SYN leaves the host"
        );
        assert_eq!(
            b.opened()[0].polls_before,
            1,
            "the handler is installed once, before the ARP adapter opens"
        );
    }
}

/// Р18: Ctrl-C при молчащем роутере (ARP без ответа): сразу `Ok` и `Stopped`, а не отказ `ARP timed-out` через
/// 10 с; адаптер скана не открывается, SYN нет, файл 0 байт.
#[test]
fn interrupt_during_unanswered_arp_stops_instead_of_timing_out() {
    let scratch = Scratch::new();
    let path = scratch.path("interrupt-silent-arp.json");
    let mut b = FakeBackend::new();
    b.neighbors.clear();
    b.press_during_arp = true;
    let t0 = b.clock.now_micros();
    let (r, out, log) = cli(&b, &with(&LONG_WAIT, &["-oJ", path.to_str().unwrap()]));
    r.unwrap_or_else(|e| panic!("{e}\n{log}"));
    assert!(out.is_empty(), "{out:?}");
    assert!(!log.contains("timed-out"), "{log}");
    assert_eq!(std::fs::read(&path).unwrap(), b"");
    assert_eq!(
        plus_lines(&log).last().copied(),
        Some("[+] finished: Stopped, sent 0, replies 0, open 0")
    );
    assert_eq!(log.matches(&waiting_line()).count(), 1, "{log:?}");
    assert_eq!(b.opened().len(), 1, "only the ARP adapter is opened");
    assert!(b.tx.lock().unwrap().iter().all(|f| is_arp(f)));
    assert!(
        b.clock.now_micros() - t0 < 10_000_000,
        "the press ends ARP before the 10 s timeout"
    );
}

/// Р18: Ctrl-C до ARP (счётчик уже ненулевой при старте): ни адаптера, ни кадра.
#[test]
fn interrupt_before_arp_opens_no_adapter() {
    let b = FakeBackend::new();
    b.presses.store(1, Ordering::SeqCst);
    let (r, out, log) = live_run(&b, &LIVE);
    assert_eq!(r.unwrap().reason, Reason::Stopped);
    assert!(out.is_empty() || !out.contains("Discovered"), "{out:?}");
    assert!(b.opened().is_empty(), "no adapter is opened");
    assert!(b.tx.lock().unwrap().is_empty());
    assert_eq!(
        plus_lines(&log).last().copied(),
        Some("[+] finished: Stopped, sent 0, replies 0, open 0")
    );
}

/// Ctrl-C перехватывает только живой скан: `--readscan`, `-sL`, `--echo`, `--offline` и `--iflist` не ставят
/// обработчик (поведение ОС по умолчанию), `interrupts()` у них не зовётся ни разу.
#[test]
fn only_a_live_scan_traps_ctrl_c() {
    let scratch = Scratch::new();
    let path = scratch.path("trap.scan");
    let file = path.to_str().unwrap();
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &with(&LIVE, &["-oB", file]));
    r.unwrap();
    assert_eq!(b.opened()[0].polls_before, 1, "installed before ARP");
    assert!(b.polls() > 1, "the event loop polls the counter");
    for args in [
        &["--readscan", file, "-oL", "-"][..],
        &["-sL", "198.51.100.1", "-p80", "--seed", "1"][..],
        &["--echo", "198.51.100.1", "-p80", "--seed", "1"][..],
        &TRACE[..],
        &["--iflist"][..],
    ] {
        let b = FakeBackend::new();
        let (r, _, log) = cli(&b, args);
        assert!(r.is_ok(), "{args:?}: {r:?} {log}");
        assert_eq!(b.polls(), 0, "{args:?}");
    }
}

/// Где ломается stderr (`BrokenPipe`, как EPIPE от умершего читателя `2>&1 | tee`).
#[derive(Clone, Copy)]
enum Breaks {
    /// Каждая запись после строки первого Ctrl-C.
    AfterWaitingLine,
    /// Только затирание строки статуса в конце (`status_finish`: 77 пробелов и `\r`).
    OnStatusFinish,
}

struct BrokenStderr {
    bytes: Vec<u8>,
    breaks: Breaks,
}

impl BrokenStderr {
    fn new(breaks: Breaks) -> Self {
        BrokenStderr {
            bytes: Vec::new(),
            breaks,
        }
    }
}

impl std::io::Write for BrokenStderr {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let broken = match self.breaks {
            Breaks::AfterWaitingLine => {
                String::from_utf8_lossy(&self.bytes).contains(&waiting_line())
            }
            Breaks::OnStatusFinish => b == format!("{}\r", " ".repeat(77)).as_bytes(),
        };
        if broken {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Broken pipe",
            ));
        }
        self.bytes.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Сбой stderr после первого Ctrl-C (`… -oJ out.json 2>&1 | tee scan.log`, SIGINT убил и `tee`): запись в `log`
/// best-effort (util-logger.c:25-31, main.c:1136-1140 игнорируют ошибки stderr), приёмник дописывает записи и подвал
/// `]\n`, итог `Ok` (exit 0). Строка `[+] finished` в мёртвый stderr не попадает.
#[test]
fn broken_stderr_after_the_first_press_still_finishes_the_file() {
    let scratch = Scratch::new();
    let path = scratch.path("interrupt-broken-stderr.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 2,
        late_first: false,
    });
    let parsed = parse(&with(&SHORT_WAIT, &["-oJ", path.to_str().unwrap()]));
    let mut stdout = Vec::new();
    let mut log = BrokenStderr::new(Breaks::AfterWaitingLine);
    let (r, reported) = {
        let env = OutputEnv {
            wall: &b,
            services: ServiceNames::empty(),
            ports: Vec::new(),
            scan_started: None,
        };
        let mut sink = PressOnFirstOpen {
            pipeline: Pipeline::new(parsed.output_options().unwrap(), &mut stdout, env),
            presses: Arc::new(AtomicU32::new(0)),
            reported: Vec::new(),
        };
        let r = live::run_live(&parsed.to_config().unwrap(), &b, &mut sink, &mut log);
        (r, sink.reported)
    };
    r.unwrap();
    let text = String::from_utf8(log.bytes).unwrap();
    assert_eq!(
        text.matches(&waiting_line()).count(),
        1,
        "{:?}",
        plus_lines(&text)
    );
    assert!(!text.contains("[+] finished"), "{:?}", plus_lines(&text));
    let open: Vec<Reply> = reported
        .iter()
        .copied()
        .filter(|r| r.status == PortStatus::Open)
        .collect();
    assert!(!open.is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), json_file(&open));
}

/// Сбой только последней записи строки статуса (скан закончился сам; main-status.c:216-280 игнорирует ошибки
/// stderr): файл `-oJ` закрыт `]\n`, итог `Ok` (exit 0).
#[test]
fn status_finish_failure_still_finishes_the_file() {
    let scratch = Scratch::new();
    let path = scratch.path("status-finish-broken.json");
    let b = FakeBackend::new();
    let mut out = Vec::new();
    let mut log = BrokenStderr::new(Breaks::OnStatusFinish);
    let r = rmasscan_cli::run(
        &parse(&with(&LIVE, &["-oJ", path.to_str().unwrap()])),
        &b,
        &mut out,
        &mut log,
    );
    r.unwrap();
    let open = open_replies(&b);
    assert_eq!(open.len(), 2);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), json_file(&open));
    assert!(out.is_empty());
}

/// stderr, мёртвый с первого байта (EPIPE: читатель канала ушёл до первой записи): каждая запись и сброс отказывают.
/// Настоящий `2>&-` сюда не годится: стандартный `stderr` Rust глотает EBADF и ошибки не видит.
struct ClosedStderr;

impl std::io::Write for ClosedStderr {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from_raw_os_error(9))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(9))
    }
}

/// Мёртвый с первого байта stderr (EPIPE) на живом скане (util-logger.c:25-31, main-status.c:216-280): все пробы отправлены, скан не остановлен
/// раньше времени, файл `-oJ` полон, итог `Ok`.
#[test]
fn closed_stderr_live_scan_completes_all_probes() {
    let scratch = Scratch::new();
    let path = scratch.path("closed-stderr.json");
    let b = FakeBackend::new();
    let mut out = Vec::new();
    let r = rmasscan_cli::run(
        &parse(&with(&LIVE, &["-oJ", path.to_str().unwrap()])),
        &b,
        &mut out,
        &mut ClosedStderr,
    );
    r.unwrap();
    assert_eq!(
        syns_and_one_rst_per_reply(&b.opened()[1].adapter.sent_frames()).len(),
        4
    );
    let open = open_replies(&b);
    assert_eq!(open.len(), 2);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), json_file(&open));
    assert!(out.is_empty());
}

/// Мёртвый с первого байта stderr (EPIPE) на `--readscan` (in-binary.c:488-637 игнорирует ошибки stderr): записи дошли до stdout, итог `Ok`.
#[test]
fn closed_stderr_readscan_still_reports() {
    let scratch = Scratch::new();
    let path = scratch.path("closed-stderr.scan");
    let file = path.to_str().unwrap();
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &with(&LIVE, &["-oB", file]));
    r.unwrap();
    let mut out = Vec::new();
    let r = rmasscan_cli::run(
        &parse(&["--readscan", file, "-oL", "-"]),
        &b,
        &mut out,
        &mut ClosedStderr,
    );
    r.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("#masscan\n"), "{out}");
    assert_eq!(out.matches("open tcp").count(), 2, "{out}");
}

// ---------- Пауза по Ctrl-C и фаза `--wait` (Р4, Задача 4) ----------

/// `--wait 300` (6000 пустых `recv`, не меньше 0,6 с реального времени): запись `paused.conf` обязана попасть в начало
/// окна ожидания, а не в его конец.
const PAUSE_WAIT: [&str; 4] = ["198.51.100.1-198.51.100.2", "-p80,81", "--wait", "300"];

/// Строка C `masscan_save_state` (`main-conf.c:398-399`): 70 пробелов, `\r`, текст.
fn saving_line() -> String {
    format!("{}\rsaving resume file to: paused.conf\n", " ".repeat(70))
}

/// Числа N всех фрагментов `waiting N-secs` в `stderr`.
fn waiting_secs(log: &str) -> Vec<i64> {
    log.match_indices("waiting ")
        .filter_map(|(i, _)| {
            let rest = &log[i + "waiting ".len()..];
            let (n, tail) = rest.split_once("-secs")?;
            let _ = tail;
            n.parse().ok()
        })
        .collect()
}

/// Запускает скан с `-oJ`, сценарием `PressInTx` и записью всех ответов приёмника; возвращает итог, `stderr`, файл
/// `-oJ` и ответы, переданные приёмнику.
fn pause_run(
    b: &FakeBackend,
    args: &[&str],
    path: &std::path::Path,
) -> (Result<Outcome, String>, String, String, Vec<Reply>) {
    let parsed = parse(&with(args, &["-oJ", path.to_str().unwrap()]));
    let (mut stdout, mut log) = (Vec::new(), Vec::new());
    let (r, reported) = {
        let env = OutputEnv {
            wall: b,
            services: ServiceNames::empty(),
            ports: Vec::new(),
            scan_started: None,
        };
        let mut sink = PressOnFirstOpen {
            pipeline: Pipeline::new(parsed.output_options().unwrap(), &mut stdout, env),
            presses: Arc::new(AtomicU32::new(0)),
            reported: Vec::new(),
        };
        let mode = parsed.status_mode();
        let r = live::run_live_with(&parsed.to_config().unwrap(), b, &mut sink, &mut log, mode)
            .map(|(o, _)| o);
        (r, sink.reported)
    };
    let file = std::fs::read_to_string(path).unwrap_or_default();
    (r, String::from_utf8(log).unwrap(), file, reported)
}

/// Р4 (`main.c:1447-1540`, `main-conf.c:395-416`): Ctrl-C после 2 из 4 SYN. Передача встаёт, `paused.conf` пишется с
/// нормализованным `resume-index = 2` и эффективным `seed`, приёмник ещё `--wait` секунд берёт поздний SYN-ACK на
/// первый SYN, строка статуса отсчитывает `waiting N-secs`, подвал `-oJ` закрыт, итог `Paused`, `Ok`.
#[test]
fn first_ctrl_c_pauses_saves_conf_waits_for_late_reply_and_closes_footer() {
    let scratch = Scratch::new();
    let path = scratch.path("paused.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 2,
        late_first: true,
    });
    let (r, log, file, reported) = pause_run(&b, &PAUSE_WAIT, &path);
    let outcome = r.unwrap();
    assert_eq!(outcome.reason, Reason::Paused, "{:?}", plus_lines(&log));
    assert_eq!(b.presses(), 1, "one press");
    assert_eq!(log.matches(&waiting_line()).count(), 1, "{log:?}");
    assert_eq!(log.matches(&saving_line()).count(), 1, "{log:?}");
    assert!(log.find(&waiting_line()).unwrap() < log.find(&saving_line()).unwrap());
    // Review Focus 3: файл записан до первого тика отсчёта `waiting N-secs`.
    assert!(
        log.find(&saving_line()).unwrap() < log.find("-secs").unwrap(),
        "{log:?}"
    );
    // Ровно один файл, нормализованный индекс и эффективный seed (иначе возобновление пойдёт по другой перестановке).
    let writes = b.paused_writes();
    assert_eq!(writes.len(), 1, "paused.conf is written once");
    let conf = &writes[0].1;
    assert!(conf.contains("resume-index = 2\n"), "{conf}");
    assert!(conf.contains(&format!("seed = {ENTROPY}\n")), "{conf}");
    // C не пишет `wait` в `paused.conf` (`masscan_echo` его не знает), поэтому его нет и здесь.
    assert!(!conf.contains("wait ="), "{conf}");
    assert_eq!(outcome.progress.next_index, 2);
    // Поздний ответ на первый SYN дошёл до приёмника внутри окна ожидания и попал в файл.
    let first_syn = syn_dst(&b.opened()[1].adapter.sent_frames()[0]);
    assert!(
        reported.iter().any(|r| r.status == PortStatus::Open
            && (Ipv4Addr::from(r.remote_ip), r.remote_port) == first_syn),
        "late reply to {first_syn:?} missing: {reported:?}"
    );
    let open: Vec<Reply> = reported
        .iter()
        .copied()
        .filter(|r| r.status == PortStatus::Open)
        .collect();
    assert_eq!(file, json_file(&open));
    assert!(file.ends_with("]\n"), "{file:?}");
    // Отсчёт ожидания стартует с `--wait` и убывает.
    let secs = waiting_secs(&log);
    assert!(
        secs.iter().any(|n| *n < 300) && secs.iter().all(|n| (0..=300).contains(n)),
        "{secs:?}"
    );
    // Р8: и поздний SYN-ACK из окна `--wait` получает свой RST без состояния (TX дожёвывает очередь до конца приёма).
    let frames = b.opened()[1].adapter.sent_frames();
    let sent = syns_and_one_rst_per_reply(&frames).len();
    assert_eq!((sent, frames.len()), (2, 4));
    let finished = format!(
        "[+] finished: Paused, sent {sent}, replies {}, open {}",
        reported.len(),
        open.len()
    );
    assert_eq!(plus_lines(&log).last().copied(), Some(finished.as_str()));
}

/// Review Focus 3 (`main.c:1399, 1530`): при `--nostatus` обратный отсчёт `--wait` не привязан к печати статуса и не
/// зависает, а `paused.conf` записан до первого тика ожидания: показание часов на момент записи отстоит от конца скана
/// не меньше чем на половину окна. Так второе нажатие (немедленный `exit(1)` из обработчика) не теряет файл.
#[test]
fn first_ctrl_c_waits_with_nostatus_and_writes_paused_conf_before_wait() {
    let scratch = Scratch::new();
    let path = scratch.path("paused-nostatus.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 2,
        late_first: true,
    });
    let args = with(&PAUSE_WAIT, &["--nostatus"]);
    let (r, log, file, reported) = pause_run(&b, &args, &path);
    assert_eq!(r.unwrap().reason, Reason::Paused, "{:?}", plus_lines(&log));
    let end = b.clock.now_micros();
    let writes = b.paused_writes();
    assert_eq!(writes.len(), 1);
    assert!(
        writes[0].1.contains("resume-index = 2\n"),
        "{}",
        writes[0].1
    );
    assert!(
        end - writes[0].0 >= 150_000_000,
        "paused.conf was written {} us before the end of a 300 s wait",
        end - writes[0].0
    );
    assert!(waiting_secs(&log).is_empty(), "{log:?}");
    assert_eq!(log.matches(&saving_line()).count(), 1, "{log:?}");
    let open: Vec<Reply> = reported
        .iter()
        .copied()
        .filter(|r| r.status == PortStatus::Open)
        .collect();
    assert_eq!(file, json_file(&open));
}

/// `main.c:1447`: если передача к моменту Ctrl-C уже закончилась (`min_index >= range`), `paused.conf` не пишется,
/// скан дожидается `--wait` и заканчивается `Completed`.
#[test]
fn ctrl_c_after_tx_done_skips_paused_conf() {
    let scratch = Scratch::new();
    let path = scratch.path("completed.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 4,
        late_first: false,
    });
    let (r, log, file, reported) = pause_run(&b, &SHORT_WAIT, &path);
    assert_eq!(
        r.unwrap().reason,
        Reason::Completed,
        "{:?}",
        plus_lines(&log)
    );
    assert!(b.paused_writes().is_empty(), "no paused.conf after tx done");
    assert!(!log.contains("saving resume file"), "{log:?}");
    assert_eq!(log.matches(&waiting_line()).count(), 1, "{log:?}");
    let open: Vec<Reply> = reported
        .iter()
        .copied()
        .filter(|r| r.status == PortStatus::Open)
        .collect();
    assert_eq!(file, json_file(&open));
}

/// Через весь CLI (`rmasscan_cli::run`) `paused.conf` несёт опции вывода и режим статуса из командной строки, чтобы
/// `--resume paused.conf` писал туда же, куда писал прерванный скан.
#[test]
fn paused_conf_carries_output_options_and_ndjson_status() {
    let scratch = Scratch::new();
    let path = scratch.path("paused-cli.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 2,
        late_first: false,
    });
    let args = with(
        &SHORT_WAIT,
        &["-oJ", path.to_str().unwrap(), "--ndjson-status"],
    );
    let (r, _, log) = cli(&b, &args);
    r.unwrap();
    let writes = b.paused_writes();
    assert_eq!(writes.len(), 1, "{log:?}");
    let conf = &writes[0].1;
    assert!(conf.contains("resume-index = 2\n"), "{conf}");
    assert!(conf.contains("output-format = json\n"), "{conf}");
    assert!(
        conf.contains(&format!("output-filename = {}\n", path.to_str().unwrap())),
        "{conf}"
    );
    assert!(conf.contains("ndjson-status = true\n"), "{conf}");
}

/// T2 M-5: `ndjson-status = true` из файла `--resume` применяется (строка статуса NDJSON) и снова попадает в
/// `paused.conf` следующей паузы; `--ndjson-status=false` правее файла его переопределяет (ключ правее файла сильнее).
#[test]
fn ndjson_status_from_a_resume_file_is_applied_and_saved_again() {
    let dir = Scratch::new();
    let file = dir.write(
        "paused.conf",
        b"\n# resume information\nresume-index = 0\nseed = 7\nrate = 100\nwait = 20\nndjson-status = true\n\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = 80,81\nrange = 198.51.100.1-198.51.100.2\n",
    );
    let f = file.to_str().unwrap();
    for (args, ndjson) in [
        (&["--resume", f][..], true),
        (&["--resume", f, "--ndjson-status=false"][..], false),
    ] {
        let mut b = FakeBackend::new();
        b.press_in_tx = Some(PressInTx {
            at: 2,
            late_first: false,
        });
        let (r, _, log) = cli(&b, args);
        r.unwrap();
        let frags = status_fragments(&log);
        let json = frags.iter().filter(|f| f.starts_with("{\"state\"")).count();
        assert!(!frags.is_empty(), "{args:?}: {log:?}");
        assert_eq!(json == frags.len(), ndjson, "{args:?}: {frags:?}");
        assert_eq!(json == 0, !ndjson, "{args:?}: {frags:?}");
        let writes = b.paused_writes();
        assert_eq!(writes.len(), 1, "{args:?}: {log:?}");
        assert!(
            writes[0].1.contains("resume-index = 2\n"),
            "{}",
            writes[0].1
        );
        assert_eq!(
            writes[0].1.contains("ndjson-status = true\n"),
            ndjson,
            "{args:?}: {}",
            writes[0].1
        );
    }
}

/// Р1: отказ записи `paused.conf` печатает строки C, но не рвёт фазу `--wait`: поздний ответ принят, подвал `-oJ`
/// закрыт, `[+] finished: Paused` напечатан; процесс при этом завершается кодом 1 (`Err`), а не молчаливым 0.
#[test]
fn paused_conf_write_failure_exits_one() {
    let scratch = Scratch::new();
    let path = scratch.path("paused-fail.json");
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 2,
        late_first: true,
    });
    b.paused_write_error = Some("Permission denied".into());
    let (r, log, file, reported) = pause_run(&b, &PAUSE_WAIT, &path);
    let e = r.unwrap_err();
    assert!(e.contains("Permission denied"), "{e}");
    assert!(
        log.contains("[-] FAIL: saving resume file\n[-] paused.conf: Permission denied\n"),
        "{log:?}"
    );
    assert!(b.paused_writes().is_empty());
    assert!(
        plus_lines(&log)
            .last()
            .unwrap()
            .starts_with("[+] finished: Paused"),
        "{:?}",
        plus_lines(&log)
    );
    let first_syn = syn_dst(&b.opened()[1].adapter.sent_frames()[0]);
    assert!(
        reported
            .iter()
            .any(|r| (Ipv4Addr::from(r.remote_ip), r.remote_port) == first_syn)
    );
    let open: Vec<Reply> = reported
        .iter()
        .copied()
        .filter(|r| r.status == PortStatus::Open)
        .collect();
    assert_eq!(file, json_file(&open));
}

/// `--infinite` (Р5, `main.c:225-228, 445-449, 1447`): диапазон из 3 целей проходится заново с `seed + 1`, пока не
/// придёт Ctrl-C; прерывание штатно завершает скан (exit 0) и не пишет `paused.conf`.
#[test]
fn infinite_scan_runs_multiple_passes_until_ctrl_c() {
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 10,
        late_first: false,
    });
    let args = [
        "198.51.100.1-198.51.100.3",
        "-p80",
        "--wait",
        "1",
        "--seed",
        "7",
        "--infinite",
    ];
    let (r, _, log) = cli(&b, &args);
    r.unwrap();
    assert_eq!(b.presses(), 1);
    assert!(log.contains("finished: Paused"), "{:?}", plus_lines(&log));
    assert!(!log.contains("saving resume file"), "{log}");
    assert!(
        b.paused_writes().is_empty(),
        "no paused.conf for --infinite"
    );
    // Проходы это SYN; RST без состояния (Р8) идут на свежие ответы и в перестановку не входят.
    let all = b.opened()[1].adapter.sent_frames();
    assert!(
        all.iter()
            .all(|f| is_syn(f) || parse_ours(f, 0).unwrap().flags == TCP_RST),
        "SYNs and stateless RSTs only"
    );
    let frames = syns(&all);
    assert!(frames.len() >= 9, "sent {}", frames.len());
    let first: BTreeSet<_> = frames[..3].iter().map(|f| syn_dst(f)).collect();
    assert_eq!(first.len(), 3, "pass 1 covers each target once");
    let (passes, _) = frames.as_chunks::<3>();
    for pass in passes {
        let set: BTreeSet<_> = pass.iter().map(|f| syn_dst(f)).collect();
        assert_eq!(set, first, "every pass is a permutation of the range");
    }
}

/// `-sL --infinite` (C зацикливает список, `main-listscan.c:68`) отвергается явно, а не молча даёт один проход.
#[test]
fn list_scan_with_infinite_is_refused() {
    for list in ["-sL", "--list"] {
        let r = Cli::try_parse_masscan([
            "rmasscan",
            list,
            "--infinite",
            "10.0.0.0/30",
            "-p80",
            "--seed",
            "1",
        ]);
        assert!(r.is_err(), "{list} --infinite must be refused");
    }
}

/// Т6 (Р6): `--adapter-ip A-B` с шириной степени двойки ротирует адрес источника в `--packet-trace`
/// (main.c:378-385); ширина 3 отклоняется до скана (main-conf.c:2483).
#[test]
fn adapter_ip_range_rotates_the_packet_trace_source_and_rejects_other_widths() {
    let b = hermetic();
    let mut args = TRACE.to_vec();
    args[2] = "10.0.0.0/28";
    args[7] = "10.255.0.4-10.255.0.7";
    let (r, out, _) = cli(&b, &args);
    r.unwrap();
    let sources: std::collections::BTreeSet<&str> = out
        .lines()
        .filter(|l| l.starts_with("SENT"))
        .map(|l| l.split(['[', ']']).nth(1).unwrap())
        .collect();
    assert_eq!(out.lines().count(), 32);
    assert!(
        sources.len() > 1
            && sources
                .iter()
                .all(|s| ["10.255.0.4", "10.255.0.5", "10.255.0.6", "10.255.0.7"].contains(s)),
        "{sources:?}"
    );
    args[7] = "10.255.0.4-10.255.0.6";
    let (r, out, _) = cli(&b, &args);
    assert!(r.unwrap_err().contains("--adapter-ip"), "{out}");
}

/// Записи `.pcap` после 24-байтового заголовка: `(ts_sec, ts_usec, incl_len, orig_len, кадр)`.
fn pcap_records(bytes: &[u8]) -> Vec<(u32, u32, u32, u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 24;
    while at < bytes.len() {
        let w = |i: usize| u32::from_le_bytes(bytes[at + i..at + i + 4].try_into().unwrap());
        let (sec, usec, incl, orig) = (w(0), w(4), w(8), w(12));
        let frame = bytes[at + 16..at + 16 + incl as usize].to_vec();
        out.push((sec, usec, incl, orig, frame));
        at += 16 + incl as usize;
    }
    assert_eq!(at, bytes.len(), "trailing bytes in the capture");
    out
}

/// Задача 7, Р8, `main.c:829, 935, 943-951`: захват пишет входящие кадры на наш `ip:port` до проверки cookie. Валидный
/// SYN-ACK и RST с плохим cookie попадают в файл, ответ на чужой адрес нет; заголовок файла и записи верны.
#[test]
fn pcap_captures_inbound_frames_to_scanner_only() {
    let mut b = FakeBackend::new();
    b.inject_noise = true;
    let (r, _, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p80",
            "--wait",
            "1",
            "--seed",
            "7",
            "--pcap",
            "cap.pcap",
        ],
    );
    r.unwrap();
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["cap.pcap"]);
    let bytes = b.pcap_bytes();
    assert_eq!(
        bytes[..24],
        [
            0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0,
            0, 1, 0, 0, 0
        ]
    );
    let recs = pcap_records(&bytes);
    assert_eq!(recs.len(), 2, "SYN-ACK and the bad-cookie RST only: {log}");
    // Тот же порядок, что у ответчика: SYN-ACK, затем RST.
    assert_eq!(recs[0].4[47], 0x12, "first record is the SYN-ACK");
    assert_eq!(recs[1].4[47], 0x04, "second record is the RST");
    for (sec, _, incl, orig, frame) in &recs {
        assert_eq!((*incl, *orig), (frame.len() as u32, frame.len() as u32));
        assert_eq!(&frame[30..34], &MY_IP.octets(), "addressed to our ip");
        assert!(*sec >= UNIX_TIME as u32, "wall-clock seconds");
    }
    // Чужой кадр не записан и не принят.
    assert!(
        !recs.iter().any(|r| r.4[30..34] == [192, 0, 2, 99]),
        "foreign frame leaked into the capture"
    );
}

/// `--pcap` только для живого скана (Р8): с `--offline` и `-sL` отказ до открытия файла.
#[test]
fn pcap_is_refused_with_offline_and_list() {
    let b = FakeBackend::new();
    for extra in [
        &["--offline", "--seed", "1"][..],
        &["-sL", "--seed", "1"][..],
    ] {
        let mut args = vec!["198.51.100.1", "-p80", "--pcap", "cap.pcap"];
        args.extend_from_slice(extra);
        let (r, out, _) = cli(&b, &args);
        let e = r.unwrap_err();
        assert!(e.contains("--pcap"), "{extra:?}: {e}");
        assert!(out.is_empty(), "{extra:?}: {out}");
    }
    assert!(b.pcap_opened.lock().unwrap().is_empty());
    assert!(b.attempts().is_empty());
}

/// `pcap-filename` из `--resume`-файла (раньше разбирался и не использовался) включает захват.
#[test]
fn pcap_filename_from_a_resume_file_is_honoured() {
    let dir = Scratch::new();
    let file = dir.write(
        "paused.conf",
        b"\n# resume information\nresume-index = 0\nseed = 7\nrate = 100\nwait = 1\n\
pcap-filename = from-file.pcap\nnocapture = servername\nnocapture = servername\n\n\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = 80\nrange = 198.51.100.1\n",
    );
    let mut b = FakeBackend::new();
    b.inject_noise = true;
    let (r, _, _) = cli(&b, &["--resume", file.to_str().unwrap()]);
    r.unwrap();
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["from-file.pcap"]);
    assert_eq!(pcap_records(&b.pcap_bytes()).len(), 2);
    // Ключ правее файла переопределяет его.
    let mut b = FakeBackend::new();
    b.inject_noise = true;
    let (r, _, _) = cli(
        &b,
        &["--resume", file.to_str().unwrap(), "--pcap", "cli.pcap"],
    );
    r.unwrap();
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["cli.pcap"]);
}

/// `-c FILE` и `-iL FILE` end-to-end (Р7): цели, порты и `pcap-filename` из файла, дополнительные цели из `-iL`;
/// ключ правее файла (`--pcap`) переопределяет его.
#[test]
fn conf_file_and_includefile_drive_a_live_scan() {
    let dir = Scratch::new();
    let conf = dir.write(
        "scan.conf",
        b"# live scan from a file\nseed = 7\nports = 80\nrange = 198.51.100.1\nwait = 10\npcap-filename = from-conf.pcap\n",
    );
    let inc = dir.write("more.txt", b"198.51.100.2 # second target\n");
    let (c, i) = (conf.to_str().unwrap(), inc.to_str().unwrap());
    let mut b = FakeBackend::new();
    b.inject_noise = true;
    let (r, _, log) = cli(&b, &["-c", c, "-iL", i]);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    // Шум (RST с плохим cookie, ответ на чужой адрес) RST без состояния не получает: только два настоящих ответа.
    let frames = b.opened().last().unwrap().adapter.sent_frames();
    assert_eq!(syns_and_one_rst_per_reply(&frames).len(), 2);
    assert_eq!(frames.len(), 4);
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["from-conf.pcap"]);

    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &["-c", c, "--pcap", "cli.pcap"]);
    r.unwrap();
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["cli.pcap"]);
    // Левее файла файл побеждает.
    let b = FakeBackend::new();
    let (r, _, _) = cli(&b, &["--pcap", "cli.pcap", "-c", c]);
    r.unwrap();
    assert_eq!(*b.pcap_opened.lock().unwrap(), ["from-conf.pcap"]);
}

const ETH1_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 6);
const ETH1_MAC: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 3];

fn eth1() -> Iface {
    Iface {
        name: "eth1".to_string(),
        index: 3,
        device_id: "eth1".to_string(),
        description: None,
        mac: Some(ETH1_MAC),
        mac_masked: false,
        ethernet: true,
        up: true,
        ipv4: vec![ETH1_IP],
    }
}

/// Два адаптера, шлюз задан `--router-mac[i]` (ARP не нужен).
fn two_nic_backend() -> FakeBackend {
    let mut b = FakeBackend::new();
    b.ifaces.push(eth1());
    b
}

/// ICMP Echo (`--ping`, Задача 3) идёт тем же путём адаптера, что TCP: живой скан находит хосты фиктивной сети,
/// кадры это 90-байтные Echo Request, а результаты печатаются как `icmp` с портом 0.
#[test]
fn live_ping_scan_finds_hosts_with_90_byte_echo_requests() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(&b, &["198.51.100.1-198.51.100.2", "--ping", "--wait", "1"]);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let opened = b.opened();
    let sent = opened.last().unwrap().adapter.sent_frames();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|f| is_echo_request(f)), "{sent:?}");
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines.len(), 2, "{out}");
    for (l, ip) in lines.iter().zip([T1, T2]) {
        assert!(l.contains(&format!("0/icmp on {ip}")), "{l}");
    }
}

/// Multi-NIC: ICMP Echo делится между `--adapter[0]` и `--adapter[1]` по чётности внешнего индекса, как TCP,
/// и каждый адаптер шлёт со своего адреса.
#[test]
fn live_ping_scan_splits_probes_across_two_adapters() {
    let b = two_nic_backend();
    let mut args = TWO_NICS.to_vec();
    args[1] = "--ping";
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let opened = b.opened();
    assert_eq!(opened.len(), 2);
    for (k, ip) in [MY_IP, ETH1_IP].into_iter().enumerate() {
        let sent = opened[k].adapter.sent_frames();
        assert_eq!(sent.len(), 1, "nic {k}");
        assert!(is_echo_request(&sent[0]), "nic {k}");
        assert_eq!(sent[0][26..30], ip.octets(), "nic {k}");
    }
    assert_eq!(out.lines().count(), 2, "{out}");
}

/// UDP (`-pU:53,U:59999`, Задача 4) идёт тем же путём адаптера: кадры с нагрузкой DNS (73 байта) и пустые (42 байта),
/// ответная датаграмма это `open`, ICMP Port Unreachable от шлюза это `closed` с протоколом `udp`.
#[test]
fn live_udp_scan_reports_open_and_closed_and_sends_payload_frames() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1-198.51.100.2",
            "-pU:53,U:59999",
            "--wait",
            "1",
            "--show",
            "closed",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let opened = b.opened();
    let sent = opened.last().unwrap().adapter.sent_frames();
    assert_eq!(sent.len(), 4);
    let dst_port = |f: &[u8]| u16::from_be_bytes([f[36], f[37]]);
    assert_eq!(
        sent.iter()
            .filter(|f| f[23] == 17 && dst_port(f) == 53 && f.len() == 73)
            .count(),
        2
    );
    assert_eq!(
        sent.iter()
            .filter(|f| f[23] == 17 && dst_port(f) == 59999 && f.len() == 42)
            .count(),
        2
    );
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    // T1:53 отвечает датаграммой; T2:53 и оба 59999 закрыты по ICMP 3/3
    assert_eq!(lines.len(), 4, "{out}");
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("open port 53/udp on 198.51.100.1"))
            .count(),
        1,
        "{out}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("closed port 53/udp on 198.51.100.2"))
            .count(),
        1,
        "{out}"
    );
    for ip in [T1, T2] {
        let want = format!("closed port 59999/udp on {ip}");
        assert_eq!(
            lines.iter().filter(|l| l.contains(&want)).count(),
            1,
            "{want}: {out}"
        );
    }
}

/// SCTP (`-pS:2905,S:9`, Задача 5) идёт тем же путём адаптера: 66-байтовые INIT, ответ INIT-ACK это `open`, ABORT
/// это `closed` с протоколом `sctp`.
#[test]
fn live_sctp_scan_reports_open_and_closed_and_sends_init_frames() {
    let b = FakeBackend::new();
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1-198.51.100.2",
            "-pS:2905,S:9",
            "--wait",
            "1",
            "--show",
            "closed",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let opened = b.opened();
    let sent = opened.last().unwrap().adapter.sent_frames();
    assert_eq!(sent.len(), 4);
    assert!(
        sent.iter()
            .all(|f| f.len() == 66 && f[23] == 132 && f[46..50] == [1, 0, 0, 0x14]),
        "{sent:?}"
    );
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    // T2:2905 отвечает INIT-ACK; T1:2905 и оба :9 закрыты по ABORT
    assert_eq!(lines.len(), 4, "{out}");
    let count = |want: &str| lines.iter().filter(|l| l.contains(want)).count();
    assert_eq!(count("open port 2905/sctp on 198.51.100.2"), 1, "{out}");
    assert_eq!(count("closed port 2905/sctp on 198.51.100.1"), 1, "{out}");
    assert_eq!(count("closed port 9/sctp on 198.51.100.1"), 1, "{out}");
    assert_eq!(count("closed port 9/sctp on 198.51.100.2"), 1, "{out}");
}

/// `--offline --packet-trace -pS:2905` печатает для SCTP строку C `main-ptrace.c:108-111` (ветка `default`): в C нет
/// `FOUND_SCTP`, поэтому `packet_trace()` пишет `UNK`, `[src]:port`, `[dst]:port` и `[7]` (номер `FOUND_SCTP`); поле
/// второго адреса дополняется до 21 символа и отделяется от `[7]` одним пробелом. Образец снят с C 8e6b3b0: `packet_trace()` на кадре `template_set_target_ipv4`
/// (198.18.2.1 <- 198.18.2.99:40001, порт 2905) вывел `SENT (0.0000) UNK  [198.18.2.99]:40001   > [198.18.2.1]:2905
/// [7]` и перевод строки.
#[test]
fn offline_packet_trace_prints_the_c_unk_line_for_sctp() {
    let b = hermetic();
    let args: Vec<&str> = TRACE
        .iter()
        .map(|a| match *a {
            "-p80,443" => "-pS:2905,S:9",
            "--source-port=40000-40003" => "--source-port=40000",
            other => other,
        })
        .collect();
    let (r, out, _) = cli(&b, &args);
    r.unwrap();
    let mut lines: Vec<&str> = out.split_inclusive('\n').collect();
    lines.sort_unstable();
    let mut want = Vec::new();
    for n in 0..4 {
        for (port, pad) in [(2905, "      "), (9, "         ")] {
            want.push(format!(
                "SENT (0.0000) UNK  [10.255.0.1]:40000    > [10.0.0.{n}]:{port}{pad} [7]\n"
            ));
        }
    }
    want.sort_unstable();
    assert_eq!(lines, want.iter().map(String::as_str).collect::<Vec<_>>());
}

/// `--offline --packet-trace -pU:53,U:59999` печатает для UDP строку C `main-ptrace.c:57-59`: `UDP`, `[src]:port`,
/// `[dst]:port`, после второго адреса пробел. Образец снят с C 8e6b3b0: `packet_trace()` на кадре
/// `template_set_target_ipv4` (10.0.0.1 <- 10.255.0.1:40000) вывел
/// `SENT (T) UDP  [10.255.0.1]:40000    > [10.0.0.1]:53         ` и `...:59999      ` с переводом строки; время `T`
/// в образце секунды от `pt_start`, здесь 0.0000, как у остальных golden-строк.
#[test]
fn offline_packet_trace_prints_the_c_udp_sent_line() {
    let b = hermetic();
    let args: Vec<&str> = TRACE
        .iter()
        .map(|a| match *a {
            "-p80,443" => "-pU:53,U:59999",
            "--source-port=40000-40003" => "--source-port=40000",
            other => other,
        })
        .collect();
    let (r, out, _) = cli(&b, &args);
    r.unwrap();
    let mut lines: Vec<&str> = out.split_inclusive('\n').collect();
    lines.sort_unstable();
    let mut want = Vec::new();
    for n in 0..4 {
        for (port, pad) in [(53, "         "), (59999, "      ")] {
            want.push(format!(
                "SENT (0.0000) UDP  [10.255.0.1]:40000    > [10.0.0.{n}]:{port}{pad}\n"
            ));
        }
    }
    want.sort_unstable();
    assert_eq!(lines, want.iter().map(String::as_str).collect::<Vec<_>>());
}

/// `--offline --packet-trace` печатает для ICMP Echo строку C `main-ptrace.c:67-70`: `ICMP`, `[src]:type`
/// (8), `[dst]:code` (0), после второго адреса пробел. Образец снят с C 8e6b3b0: `packet_trace()` на кадре
/// `template_set_target_ipv4` (10.0.0.1 <- 10.255.0.1) вывел
/// `SENT (0.0000) ICMP [10.255.0.1]:8        > [10.0.0.1]:0          ` и перевод строки.
#[test]
fn offline_packet_trace_prints_the_c_icmp_sent_line() {
    let b = hermetic();
    let args: Vec<&str> = TRACE
        .iter()
        .map(|a| if *a == "-p80,443" { "-pI:0" } else { *a })
        .collect();
    let (r, out, _) = cli(&b, &args);
    r.unwrap();
    let mut lines: Vec<&str> = out.split_inclusive('\n').collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "SENT (0.0000) ICMP [10.255.0.1]:8        > [10.0.0.0]:0          \n",
            "SENT (0.0000) ICMP [10.255.0.1]:8        > [10.0.0.1]:0          \n",
            "SENT (0.0000) ICMP [10.255.0.1]:8        > [10.0.0.2]:0          \n",
            "SENT (0.0000) ICMP [10.255.0.1]:8        > [10.0.0.3]:0          \n",
        ]
    );
}

/// `--wait 10` по той же причине, что у [`LIVE`].
const TWO_NICS: [&str; 13] = [
    "198.51.100.1-198.51.100.2",
    "-p80,81",
    "--wait",
    "10",
    "--seed",
    "7",
    "--adapter[0]",
    "eth0",
    "--adapter[1]",
    "eth1",
    "--router-mac[0]",
    "02-aa-00-00-00-02",
    "--router-mac[1]=02-aa-00-00-00-02",
];

/// Review Focus 4 и T3 M-8. Индекс адаптера вне `0..=7` отказывает (exit 1) до любого кадра. `--adapter[0]` и
/// `--adapter[1]` на двух `FakeAdapter` делят зонды по чётности внешнего индекса (`main.c:269`: `start = nic_index`,
/// `increment = nic_count`) и пишут ответы в единый `Sink`.
#[test]
fn adapter_index_out_of_bounds_fails() {
    let mut b = FakeBackend::new();
    b.panic_on_open = true;
    for bad in [
        &["--adapter[8]", "eth0"][..],
        &["--adapter[-1]", "eth0"][..],
        &["--adapter-ip[8]=192.0.2.9"][..],
    ] {
        let (r, out, log) = cli(&b, &with(&LIVE, bad));
        let e = r.unwrap_err();
        assert!(e.contains("adapter"), "{bad:?}: {e}");
        assert!(out.is_empty() && log.is_empty(), "{bad:?}: {log}");
    }

    // Поток одного адаптера: внешние индексы 0..4 по порядку.
    let b1 = FakeBackend::new();
    let (r, _, _) = cli(&b1, &with(&LIVE, &["--seed", "7"]));
    r.unwrap();
    let all = syns_and_one_rst_per_reply(&b1.opened().last().unwrap().adapter.sent_frames());
    assert_eq!(all.len(), 4);

    let b = two_nic_backend();
    let (r, out, log) = cli(&b, &TWO_NICS);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let opened = b.opened();
    assert_eq!(opened.len(), 2, "no ARP adapter: both routers are given");
    // Р8: RST без состояния уходит с того адаптера, чей приём взял ответ, то есть с адаптера его SYN.
    let dsts = |k: usize| -> Vec<(Ipv4Addr, u16)> {
        syns_and_one_rst_per_reply(&opened[k].adapter.sent_frames())
            .iter()
            .map(|f| syn_dst(f))
            .collect()
    };
    let stream: Vec<_> = all.iter().map(|f| syn_dst(f)).collect();
    assert_eq!(
        dsts(0),
        [stream[0], stream[2]],
        "even outer indices go to nic 0"
    );
    assert_eq!(
        dsts(1),
        [stream[1], stream[3]],
        "odd outer indices go to nic 1"
    );
    // Каждый адаптер шлёт со своего адреса.
    for (k, ip) in [MY_IP, ETH1_IP].into_iter().enumerate() {
        assert!(
            opened[k]
                .adapter
                .sent_frames()
                .iter()
                .all(|f| f[26..30] == ip.octets()),
            "nic {k}"
        );
        assert_eq!(opened[k].binding.source_ipv4, u32::from(ip));
    }
    // Один `Sink`: обе открытые цели (T1:80, T2:81) напечатаны, хотя их принимают разные адаптеры.
    let mut got: Vec<&str> = out.lines().collect();
    got.sort_unstable();
    assert_eq!(got.len(), 2, "{out}");
    assert!(
        got[0].contains("198.51.100.1") && got[1].contains("198.51.100.2"),
        "{out}"
    );
    // Строки `[+]` второго адаптера несут суффикс `[1]`.
    for key in [
        "interface[1] = eth1 (given)",
        "source-ip[1] = 192.0.2.6 (detected)",
    ] {
        assert!(log.contains(key), "{key}: {log}");
    }
}

/// `--pcap` с двумя адаптерами: один писатель, кадры обоих адаптеров, ни один чужой.
#[test]
fn pcap_with_two_adapters_shares_one_writer() {
    let mut b = two_nic_backend();
    b.inject_noise = true;
    let (r, _, _) = cli(&b, &with(&TWO_NICS, &["--pcap", "cap.pcap"]));
    r.unwrap();
    let recs = pcap_records(&b.pcap_bytes());
    // 4 зонда: 4 ответа обычных (SYN-ACK или RST) + по одному RST с плохим cookie на каждый SYN; чужие не пишутся.
    assert_eq!(recs.len(), 8, "{} records", recs.len());
    let to = |ip: Ipv4Addr| recs.iter().filter(|r| r.4[30..34] == ip.octets()).count();
    assert_eq!((to(MY_IP), to(ETH1_IP)), (4, 4));
    assert!(!recs.iter().any(|r| r.4[30..34] == [192, 0, 2, 99]));
}

/// `--vlan` переживает паузу: тег каждого адаптера попадает в `paused.conf`, и `--resume` шлёт остаток с теми же
/// тегами 802.1Q. Без ключа (как у C, `masscan_echo_nic` его не печатает) остаток молча ушёл бы без тега, в чужую сеть.
#[test]
fn vlan_survives_pause_and_resume() {
    // Каждый кадр адаптера `k` несёт свой тег; возвращает число кадров.
    let tagged = |b: &FakeBackend| -> [usize; 2] {
        let o = b.opened();
        assert_eq!(o.len(), 2);
        [(0, 42), (1, 43)].map(|(k, id)| {
            let frames = o[k].adapter.sent_frames();
            for f in &frames {
                assert_eq!(f[12..16], [0x81, 0x00, 0x00, id], "nic {k}: {f:02x?}");
            }
            frames.len()
        })
    };
    let mut b = two_nic_backend();
    b.press_in_tx = Some(PressInTx {
        at: 1,
        late_first: false,
    });
    b.hold_for_peer = Some(2);
    let (r, _, log) = cli(
        &b,
        &with(&TWO_NICS, &["--vlan[0]", "42", "--vlan[1]", "43"]),
    );
    r.unwrap();
    assert!(tagged(&b).iter().all(|n| *n > 0), "{log}");
    let writes = b.paused_writes();
    assert_eq!(writes.len(), 1, "{log}");
    let conf = &writes[0].1;

    let dir = Scratch::new();
    let file = dir.write("paused.conf", conf.as_bytes());
    let b2 = two_nic_backend();
    let (r, _, log) = cli(&b2, &["--resume", file.to_str().unwrap()]);
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    assert!(tagged(&b2).iter().all(|n| *n > 0), "{log}");
}

/// T3/T4: `paused.conf` с несколькими адаптерами пишется и читается обратно (раньше возобновление отказывало
/// «until T7»). Ctrl-C посреди передачи второго адаптера; возобновление из записанного файла досылает остаток, и
/// вместе оба прогона покрывают весь набор зондов.
#[test]
fn multi_adapter_paused_conf_round_trips_and_resumes() {
    let whole = {
        let b = two_nic_backend();
        let (r, _, _) = cli(&b, &TWO_NICS);
        r.unwrap();
        let o = b.opened();
        let mut v: Vec<(Ipv4Addr, u16)> = o
            .iter()
            .flat_map(|x| syns_and_one_rst_per_reply(&x.adapter.sent_frames()))
            .map(|f| syn_dst(&f))
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(whole.len(), 4);

    let mut b = two_nic_backend();
    b.press_in_tx = Some(PressInTx {
        at: 1,
        late_first: false,
    });
    // nic 1 встаёт после первого кадра и не нажимает Ctrl-C, пока nic 0 не отправил оба своих.
    b.hold_for_peer = Some(2);
    let (r, _, log) = cli(&b, &TWO_NICS);
    r.unwrap();
    assert!(log.contains("saving resume file to: paused.conf"), "{log}");
    let writes = b.paused_writes();
    assert_eq!(writes.len(), 1);
    let conf = &writes[0].1;
    for key in [
        "adapter[0] = eth0",
        "adapter[1] = eth1",
        "router-mac-ipv4[1] = 02-aa-00-00-00-02",
    ] {
        assert!(conf.contains(key), "{key}: {conf}");
    }
    // Сценарий известен: адаптер 0 закончил оба своих зонда (внешние индексы 0 и 2), адаптер 1 встал после первого
    // (индекс 1). Исчерпанный адаптер в минимум не входит (T7 I-2), база возобновления это база адаптера 1:
    // позиция 3 минус смещение 1.
    let dsts = |b: &FakeBackend, k: usize| -> Vec<(Ipv4Addr, u16)> {
        syns_and_one_rst_per_reply(&b.opened()[k].adapter.sent_frames())
            .iter()
            .map(|f| syn_dst(f))
            .collect()
    };
    let stream: Vec<(Ipv4Addr, u16)> = {
        let b1 = FakeBackend::new();
        let (r, _, _) = cli(&b1, &with(&LIVE, &["--seed", "7"]));
        r.unwrap();
        let o = b1.opened();
        syns_and_one_rst_per_reply(&o.last().unwrap().adapter.sent_frames())
            .iter()
            .map(|f| syn_dst(f))
            .collect()
    };
    assert_eq!(
        dsts(&b, 0),
        [stream[0], stream[2]],
        "nic 0 finished its stream"
    );
    assert_eq!(
        dsts(&b, 1),
        [stream[1]],
        "nic 1 paused after its first probe"
    );
    assert!(conf.contains("resume-index = 2\n"), "{conf}");
    let first: Vec<(Ipv4Addr, u16)> = (0..2).flat_map(|k| dsts(&b, k)).collect();

    // Возобновление: файл читается, второй адаптер не отвергается, остаток отправляется.
    let dir = Scratch::new();
    let file = dir.write("paused.conf", conf.as_bytes());
    let b2 = two_nic_backend();
    let (r, _, log2) = cli(&b2, &["--resume", file.to_str().unwrap()]);
    r.unwrap();
    assert!(log2.contains("finished: Completed"), "{log2}");
    // the port comes from paused.conf for both adapters (adapter 1 inherits adapter 0's): both say so
    let port_lines: Vec<&str> = log2
        .lines()
        .filter(|l| l.starts_with("[+] source-port"))
        .collect();
    assert_eq!(port_lines.len(), 2, "{log2}");
    assert!(
        port_lines.iter().all(|l| l.ends_with("(given)")),
        "{port_lines:?}"
    );
    assert_eq!(b2.opened().len(), 2);
    // Адаптер 0 был впереди минимума: он заново шлёт индекс 2; адаптер 1 шлёт 3.
    assert_eq!(
        dsts(&b2, 0),
        [stream[2]],
        "resumed nic 0 re-sends its probe past the min"
    );
    assert_eq!(dsts(&b2, 1), [stream[3]]);
    let second: Vec<(Ipv4Addr, u16)> = (0..2).flat_map(|k| dsts(&b2, k)).collect();

    // Без потерь: объединение равно всему потоку; ни один зонд не отправлен больше двух раз; единственный
    // дубликат (индекс 2) принадлежит адаптеру, бывшему впереди минимума.
    let mut union: Vec<_> = first.iter().chain(&second).copied().collect();
    union.sort_unstable();
    let mut whole = stream.clone();
    whole.sort_unstable();
    let mut deduped = union.clone();
    deduped.dedup();
    assert_eq!(deduped, whole, "no probe is lost");
    for probe in &whole {
        let n = union.iter().filter(|p| *p == probe).count();
        assert!(n <= 2, "{probe:?} sent {n} times");
        assert_eq!(
            n == 2,
            *probe == stream[2],
            "only nic 0's probe past the min repeats"
        );
    }
}

/// Сосед ARP-сегмента: его ответ на `who-has` это результат скана (`198.18.0.0/15` документационный адрес).
const ARP_T1: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const ARP_T2: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const ARP_T2_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const ARP_TARGETS: &str = "198.18.0.1-198.18.0.2";
const ARP_PORT_REFUSAL: &str = "FAIL: cannot arpscan and portscan at the same time";

/// Review Focus 3 (Задача 6). `--arp` с портом отказывает текстом C (`main.c:1224-1229`) с кодом 1 до открытия
/// адаптера; одиночный ARP-скан не резолвит шлюз (`main-initadapter.c:170-189`), шлёт 42-байтные who-has
/// (`templ-pkt.c:162-176`) и печатает ответивших; тихий сегмент заканчивается чисто.
#[test]
fn arp_scan_skips_gateway_arp_and_rejects_port_mix() {
    // 1. Смесь с портом: тот же отказ при любом порядке и при `-p I:2` вместе с другими портами; ни одного кадра и
    // ни одного адаптера, ОС не опрашивается.
    for args in [
        vec![ARP_TARGETS, "--arp", "-p80"],
        vec![ARP_TARGETS, "-p80", "--arp"],
        vec![ARP_TARGETS, "--arpscan", "-pU:53"],
        vec![ARP_TARGETS, "-pI:2,80"],
        vec![ARP_TARGETS, "-pI:2,I:0"],
        vec![ARP_TARGETS, "--arp", "--ping"],
    ] {
        let b = hermetic();
        let (r, out, log) = cli(&b, &args);
        let e = r.unwrap_err();
        assert_eq!(e, ARP_PORT_REFUSAL, "{args:?}");
        assert_eq!(rmasscan_cli::error_text(&e), ARP_PORT_REFUSAL, "{args:?}");
        assert!(out.is_empty() && log.is_empty(), "{args:?}: {out}{log}");
        assert!(b.attempts().is_empty(), "{args:?}");
        // --offline это тот же main_scan: тот же отказ
        let mut off = args.clone();
        off.extend(["--offline", "--seed", "1"]);
        assert_eq!(cli(&hermetic(), &off).0.unwrap_err(), ARP_PORT_REFUSAL);
    }
    // -sL и --echo не доходят до main_scan: отказа нет
    assert!(
        cli(
            &hermetic(),
            &[ARP_TARGETS, "--arp", "-p80", "-sL", "--seed", "1"]
        )
        .0
        .is_ok()
    );
    assert!(
        cli(
            &hermetic(),
            &[ARP_TARGETS, "--arp", "-p80", "--echo", "--seed", "1"]
        )
        .0
        .is_ok()
    );

    // 2. Сосед отвечает: ни одного ARP к шлюзу, один адаптер, кадры who-has на цели, строка Discovered с MAC.
    let mut b = FakeBackend::new();
    b.neighbors = vec![(ARP_T2, ARP_T2_MAC)];
    let (r, out, log) = cli(&b, &[ARP_TARGETS, "--arp", "--wait", "1"]);
    r.unwrap();
    let opened = b.opened();
    assert_eq!(opened.len(), 1, "no gateway ARP adapter: {log}");
    assert_eq!(opened[0].binding.next_hop_mac, [0xff; 6]);
    let sent = opened[0].adapter.sent_frames();
    assert_eq!(sent.len(), 2);
    let mut targets: Vec<Ipv4Addr> = sent
        .iter()
        .map(|f| {
            assert_eq!(f.len(), 42, "who-has is 42 bytes");
            assert_eq!(&f[0..6], &[0xff; 6], "broadcast");
            assert_eq!(&f[6..12], &MY_MAC);
            let a = decode(f).unwrap();
            assert_eq!(a.op, ArpOp::Request);
            assert_eq!((a.sender_mac, a.sender_ip), (MY_MAC, u32::from(MY_IP)));
            assert_eq!(a.target_mac, [0; 6]);
            Ipv4Addr::from(a.target_ip)
        })
        .collect();
    targets.sort_unstable();
    assert_eq!(targets, [ARP_T1, ARP_T2]);
    assert!(
        !b.tx_journal()
            .iter()
            .any(|f| decode(f).is_ok_and(|a| a.target_ip == u32::from(GW))),
        "the gateway is never asked"
    );
    let plus = plus_lines(&log);
    assert!(
        plus.contains(&"[+] router-mac = ff-ff-ff-ff-ff-ff (given)"),
        "{log}"
    );
    assert_eq!(
        out,
        format!(
            "{:<79}\n",
            "Discovered up port 0/arp on 198.18.0.2 (02:aa:bb:cc:dd:ee) "
        )
    );
    assert!(
        log.contains("finished: Completed, sent 2, replies 1, open 0"),
        "{log}"
    );

    // 3. Тихий сегмент: код 0, ни одной записи, в файле вывода только рамка формата.
    let b = FakeBackend::new();
    let dir = Scratch::new();
    let file = dir.path("quiet.txt");
    let (r, out, log) = cli(
        &b,
        &[
            ARP_TARGETS,
            "--arp",
            "--wait",
            "1",
            "-oL",
            file.to_str().unwrap(),
        ],
    );
    r.unwrap();
    assert!(out.is_empty(), "{out}");
    assert!(
        log.contains("finished: Completed, sent 2, replies 0, open 0"),
        "{log}"
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.lines().all(|l| l.starts_with('#')),
        "no records, only the list-format frame: {text:?}"
    );
}

/// Два адаптера делят зонды ARP по чётности внешнего индекса (как TCP) и берут ответы любого из них; без шлюзового
/// ARP.
#[test]
fn arp_scan_splits_probes_across_two_adapters_and_takes_replies_of_both() {
    let mut b = two_nic_backend();
    b.neighbors = vec![
        (ARP_T1, [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]),
        (ARP_T2, ARP_T2_MAC),
    ];
    let mut args = TWO_NICS.to_vec();
    args[0] = ARP_TARGETS;
    args[1] = "--arp";
    let (r, out, log) = cli(&b, &args);
    r.unwrap();
    let opened = b.opened();
    assert_eq!(opened.len(), 2, "no ARP adapters: {log}");
    for (k, o) in opened.iter().enumerate() {
        assert_eq!(o.adapter.sent_frames().len(), 1, "nic {k}");
        assert_eq!(o.binding.next_hop_mac, [0xff; 6], "nic {k}");
    }
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].starts_with("Discovered up port 0/arp on 198.18.0.1 (02:aa:bb:cc:dd:01)"));
    assert!(lines[1].starts_with("Discovered up port 0/arp on 198.18.0.2 (02:aa:bb:cc:dd:ee)"));
}

/// `-p I:2` ведёт себя как `--arp` (решение R1 и C): тот же кадр и приём.
#[test]
fn port_i2_behaves_like_arp() {
    let mut b = FakeBackend::new();
    b.neighbors = vec![(ARP_T2, ARP_T2_MAC)];
    let (r, out, _) = cli(&b, &[ARP_TARGETS, "-pI:2", "--wait", "1"]);
    r.unwrap();
    assert_eq!(b.opened().len(), 1);
    assert!(
        out.contains("0/arp on 198.18.0.2 (02:aa:bb:cc:dd:ee)"),
        "{out}"
    );
}

/// `--offline --packet-trace --arp` печатает строку C `main-ptrace.c:44-54`: `ARP`, `[spa]` и `[tpa]` без порта
/// (`*strchr(.., ':') = '\0'`), поля по 21 символу, тип `request` (opcode 1).
#[test]
fn offline_packet_trace_prints_the_c_arp_sent_line() {
    let b = hermetic();
    let args: Vec<&str> = TRACE
        .iter()
        .map(|a| if *a == "-p80,443" { "--arp" } else { *a })
        .collect();
    let (r, out, _) = cli(&b, &args);
    r.unwrap();
    let mut lines: Vec<&str> = out.split_inclusive('\n').collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "SENT (0.0000) ARP  [10.255.0.1]          > [10.0.0.0]            request\n",
            "SENT (0.0000) ARP  [10.255.0.1]          > [10.0.0.1]            request\n",
            "SENT (0.0000) ARP  [10.255.0.1]          > [10.0.0.2]            request\n",
            "SENT (0.0000) ARP  [10.255.0.1]          > [10.0.0.3]            request\n",
        ]
    );
}

/// `--echo --arp` побайтно как C 8e6b3b0 (`main-conf.c:1088-1102`): `arpscan = true` сразу после `seed`, `router-mac`
/// `ff-ff-ff-ff-ff-ff` и порт `I:2`. Образец снят с `masscan --echo --arp 198.18.0.0/30 --seed 1`.
#[test]
fn echo_prints_arpscan_true_like_c() {
    let want = "seed = 1\narpscan = true\nrate = 100       \nshard = 1/1\nnocapture = servername\n\
nocapture = servername\n\n\nrouter-mac-ipv4 = ff-ff-ff-ff-ff-ff\nrouter-mac-ipv6 = ff-ff-ff-ff-ff-ff\n\
# TARGET SELECTION (IP, PORTS, EXCLUDES)\nports = I:2\nrange = 198.18.0.0/30\n";
    for flag in ["--arp", "--arpscan"] {
        let (r, out, _) = cli(
            &hermetic(),
            &["--echo", flag, "198.18.0.0/30", "--seed", "1"],
        );
        r.unwrap();
        assert_eq!(out, want, "{flag}");
    }
    // `--router-mac` правее `--arp` побеждает (порядок argv, как у C); `-p I:2` без флага не пишет `arpscan`
    let (_, out, _) = cli(
        &hermetic(),
        &[
            "--echo",
            "--arp",
            "--router-mac",
            "02-00-00-00-00-01",
            "198.18.0.0/30",
            "--seed",
            "1",
        ],
    );
    assert!(
        out.contains("router-mac-ipv4 = 02-00-00-00-00-01\n"),
        "{out}"
    );
    let (_, out, _) = cli(
        &hermetic(),
        &["--echo", "-pI:2", "198.18.0.0/30", "--seed", "1"],
    );
    assert!(
        !out.contains("arpscan") && out.contains("ports = I:2\n"),
        "{out}"
    );
}

/// Вывод `--echo --arp` читается обратно как конфигурация (`arpscan = true`, `ports = I:2`, `router-mac`) и даёт тот же
/// ARP-скан без шлюзового ARP; ключ `arp = true` в файле работает как `--arp` (псевдоним C, main-conf.c:2373).
#[test]
fn arpscan_key_and_echo_output_round_trip_through_a_conf_file() {
    let (r, echo, _) = cli(
        &hermetic(),
        &["--echo", "--arp", ARP_TARGETS, "--seed", "7"],
    );
    r.unwrap();
    let dir = Scratch::new();
    for (name, text) in [
        ("echo.conf", echo.clone()),
        ("key.conf", format!("arp = true\nrange = {ARP_TARGETS}\n")),
    ] {
        let file = dir.write(name, text.as_bytes());
        let mut b = FakeBackend::new();
        b.neighbors = vec![(ARP_T2, ARP_T2_MAC)];
        let (r, out, log) = cli(&b, &["-c", file.to_str().unwrap(), "--wait", "1"]);
        r.unwrap();
        assert_eq!(b.opened().len(), 1, "{name}: {log}");
        assert!(
            out.contains("0/arp on 198.18.0.2 (02:aa:bb:cc:dd:ee)"),
            "{name}: {out}"
        );
    }
}

/// Задача 6: живой скан UDP с `--banners`. Каждая запись `Discovered open port N/udp` идёт перед своими строками
/// `Banner on port N/udp on IP: [app] текст` (`src/output.c:903-923`): `T1:53` даёт `dns-ver`, `T1:9999` (порт без
/// парсера) первые 64 байта и сырой баннер. Без `--banners` тот же скан печатает только записи статуса
/// (`out->is_banner`, `src/output.c:898-899`), с `--rawudp` у DNS добавляется сырой баннер.
#[test]
fn live_udp_banners_follow_their_discovered_line() {
    let args = |extra: &[&'static str]| {
        let mut v = vec!["198.51.100.1-198.51.100.2", "-pU:53,U:9999", "--wait", "1"];
        v.extend_from_slice(extra);
        v
    };
    let mut b = FakeBackend::new();
    b.udp_banners = true;
    let (r, out, log) = cli(&b, &args(&["--banners"]));
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let pad = |s: String| format!("{s:<79}\n");
    let open = |port: u16| pad(format!("Discovered open port {port}/udp on {T1}"));
    let banner = |port: u16, app: &str, text: &str| {
        pad(format!("Banner on port {port}/udp on {T1}: [{app}] {text}"))
    };
    let dns = [open(53), banner(53, "dns-ver", "9.18.24")].concat();
    let other = [
        open(9999),
        banner(9999, "unknown", "hello"),
        banner(9999, "unknown", "hello"),
    ]
    .concat();
    assert!(
        out == [dns.clone(), other.clone()].concat() || out == [other.clone(), dns].concat(),
        "{out}"
    );

    let b = {
        let mut b = FakeBackend::new();
        b.udp_banners = true;
        b
    };
    let (r, out, _) = cli(&b, &args(&[]));
    r.unwrap();
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines.iter().all(|l| l.starts_with("Discovered open port")),
        "{out}"
    );

    let b = {
        let mut b = FakeBackend::new();
        b.udp_banners = true;
        b
    };
    let (r, out, _) = cli(&b, &args(&["--rawudp"]));
    r.unwrap();
    let dns_lines: Vec<&str> = out.lines().filter(|l| l.contains("53/udp")).collect();
    assert_eq!(dns_lines.len(), 3, "{out}");
    assert!(dns_lines[1].contains("[dns-ver] 9.18.24"), "{out}");
    assert!(dns_lines[2].contains("[unknown] "), "{out}");
}

/// Время записи баннера равно времени её записи статуса (у C оба `secs` одного кадра, справка A0; у rmasscan время
/// статуса это момент обработки пачки, Р9 этапа вывода). Часы фейка прибавляют секунду на каждое чтение, поэтому
/// второе чтение для баннера дало бы другое число; записи статуса между собой различаются.
#[test]
fn timestamp_of_banner_equals_its_status() {
    let mut b = FakeBackend::new();
    b.udp_banners = true;
    b.tick_time = true;
    let (r, out, _) = cli(
        &b,
        &[
            "198.51.100.1-198.51.100.2",
            "-pU:53,U:9999",
            "--wait",
            "1",
            "--banners",
            "--seed",
            "7",
            "--source-port",
            "40000",
            "-oJ",
            "-",
        ],
    );
    r.unwrap();
    let records: Vec<(bool, &str)> = out
        .lines()
        .filter_map(|l| {
            let ts = l.split("\"timestamp\": \"").nth(1)?.split('"').next()?;
            Some((l.contains("\"service\""), ts))
        })
        .collect();
    assert_eq!(records.len(), 5, "{out}");
    let mut status_times = Vec::new();
    let mut last_status = None;
    for (is_banner, ts) in &records {
        if *is_banner {
            assert_eq!(Some(*ts), last_status, "{out}");
        } else {
            last_status = Some(*ts);
            status_times.push(*ts);
        }
    }
    status_times.dedup();
    assert_eq!(
        status_times.len(),
        2,
        "the fake clock ticks between records: {out}"
    );
}

/// Ошибка записи баннера (не EPIPE) останавливает скан так же, как ошибка записи статуса: `[+] finished` с `sent`
/// движка, затем ошибка приёмника (код 1).
#[test]
fn banner_sink_error_stops_the_scan_and_fails() {
    let mut b = FakeBackend::new();
    b.udp_banners = true;
    let mut log = Vec::new();
    let mut sink = FailingSink {
        reports: 0,
        on_finish: false,
        on_banner: true,
        banners: 0,
    };
    let args = [
        "198.51.100.1-198.51.100.2",
        "-pU:53",
        "--banners",
        "--wait",
        "1",
    ];
    let r = live::run_live(&config(&args), &b, &mut sink, &mut log);
    let log = String::from_utf8(log).unwrap();
    assert_eq!(r.unwrap_err(), SINK_ERROR);
    assert_eq!(sink.banners, 1);
    let fin = plus_lines(&log).last().copied().unwrap_or_default();
    assert!(fin.starts_with("[+] finished: "), "{log}");
    assert!(fin.ends_with(", open 1"), "{log}");
}

// ---------- TCP-баннеры с настоящим стеком (задача 14) ----------

/// ISN пира: тот же, что у `reply_to_syn`.
const PEER_ISN: u32 = 0x0bad_f00d;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

/// Кадр Ethernet/IPv4/TCP.
fn is_tcp4(f: &[u8]) -> bool {
    f.get(12..14) == Some(&[0x08, 0x00][..]) && f.get(23) == Some(&6)
}

// Сценарии стека на `FakeAdapter` (ревью задачи 14, I3). Часы `ManualClock` двигает опрос приёма: пустой `recv` это
// 50 мс часов за ~100 мкс реального времени, а TX опрашивает свою очередь по реальному времени. Под нагрузкой TX стоит,
// пока часы уходят на секунды, поэтому всё, что зависит от задержки TX в часах движка, меняется: hello (+2 с) уходит
// раньше, чем сервер ответил на наш ACK; неподтверждённый сегмент успевает повториться на тике +2 с; кадр не успевает
// уйти до конца короткого `--wait`. Правило сценариев: окно `--wait 20` (меньше тика жизни +32 с), сервер, который
// говорит первым, говорит вместе с SYN-ACK (`on_syn`), повтор сегмента допускается, а номера, байты и флаги
// проверяются точно. Сетку тиков точно закрепляют тесты таблицы `rmasscan-proto` (`tcp/stack.rs`).

/// Один сегмент пира; номера ведёт [`TcpPeer`].
#[derive(Clone, Debug)]
enum PeerAct {
    Data(Vec<u8>),
    Fin,
    Rst,
    Ack,
}

/// Сценарий порта: что послать сразу за SYN-ACK (не дожидаясь нашего ACK), на наш ACK SYN-ACK (сервер говорит первым),
/// на наш первый сегмент с данными (hello или ответ парсера) и на наш FIN. Наш сегмент с данными без ответа сценария
/// получает голый ACK, как у настоящего сервера.
#[derive(Clone, Debug, Default)]
struct PeerScript {
    on_syn: Vec<PeerAct>,
    on_connect: Vec<PeerAct>,
    on_data: Vec<PeerAct>,
    on_fin: Vec<PeerAct>,
}

/// Наш сегмент TCP поверх IPv4 глазами пира и момент его отправки по `ManualClock`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sent {
    at: u64,
    to: (Ipv4Addr, u16),
    from_port: u16,
    flags: u8,
    seq: u32,
    ack: u32,
    window: u16,
    payload: Vec<u8>,
}

/// Состояние соединения у пира: их следующий номер и наш следующий номер (их ack).
struct PeerConn {
    next: u32,
    ours: u32,
    connected: bool,
    answered: bool,
}

/// Пир TCP с настоящими номерами: SYN на порт со сценарием получает SYN-ACK (ISN [`PEER_ISN`]), SYN на прочие порты
/// RST; дальше сегменты пира по [`PeerScript`]. Записывает каждый наш кадр TCP.
struct TcpPeer {
    scripts: Vec<(u16, PeerScript)>,
    conns: std::collections::HashMap<(Ipv4Addr, u16), PeerConn>,
    sent: Vec<Sent>,
}

impl TcpPeer {
    fn new(scripts: Vec<(u16, PeerScript)>) -> Arc<Mutex<TcpPeer>> {
        Arc::new(Mutex::new(TcpPeer {
            scripts,
            conns: std::collections::HashMap::new(),
            sent: Vec::new(),
        }))
    }

    fn script(&self, port: u16) -> Option<&PeerScript> {
        self.scripts
            .iter()
            .find(|(p, _)| *p == port)
            .map(|(_, s)| s)
    }

    fn respond(&mut self, f: &[u8], now: u64) -> Vec<Vec<u8>> {
        let Some(s) = parse_ours(f, now) else {
            return vec![];
        };
        self.sent.push(s.clone());
        if s.flags == TCP_SYN {
            if self.script(s.to.1).is_none() {
                return reply_to_syn(f, TCP_RST).into_iter().collect();
            }
            let on_syn = self
                .script(s.to.1)
                .map(|p| p.on_syn.clone())
                .unwrap_or_default();
            let mut c = PeerConn {
                next: PEER_ISN.wrapping_add(1),
                ours: s.seq.wrapping_add(1),
                connected: false,
                answered: false,
            };
            let mut out: Vec<Vec<u8>> = reply_to_syn(f, TCP_SYN | TCP_ACK).into_iter().collect();
            out.extend(c.segments(f, on_syn));
            self.conns.insert(s.to, c);
            return out;
        }
        let Some(script) = self.script(s.to.1).cloned() else {
            return vec![];
        };
        let Some(c) = self.conns.get_mut(&s.to) else {
            return vec![];
        };
        if s.flags & TCP_RST != 0 {
            return vec![];
        }
        let fin = u32::from(s.flags & TCP_FIN != 0);
        let end = s.seq.wrapping_add(s.payload.len() as u32).wrapping_add(fin);
        if end.wrapping_sub(c.ours) < 0x8000_0000 {
            c.ours = end;
        }
        let acts = if fin != 0 {
            script.on_fin
        } else if !s.payload.is_empty() {
            match std::mem::replace(&mut c.answered, true) {
                false if !script.on_data.is_empty() => script.on_data,
                _ => vec![PeerAct::Ack],
            }
        } else if !std::mem::replace(&mut c.connected, true) {
            script.on_connect
        } else {
            vec![]
        };
        c.segments(f, acts)
    }
}

impl PeerConn {
    /// Сегменты пира по порядку; номер их следующего байта растёт на данные и FIN.
    fn segments(&mut self, f: &[u8], acts: Vec<PeerAct>) -> Vec<Vec<u8>> {
        let c = self;
        acts.into_iter()
            .map(|a| {
                let (flags, payload) = match a {
                    PeerAct::Data(p) => (TCP_PSH | TCP_ACK, p),
                    PeerAct::Fin => (TCP_FIN | TCP_ACK, Vec::new()),
                    PeerAct::Rst => (TCP_RST | TCP_ACK, Vec::new()),
                    PeerAct::Ack => (TCP_ACK, Vec::new()),
                };
                let frame = peer_frame(f, flags, c.next, c.ours, &payload);
                c.next = c
                    .next
                    .wrapping_add(payload.len() as u32)
                    .wrapping_add(u32::from(flags & TCP_FIN != 0));
                frame
            })
            .collect()
    }
}

/// Наш кадр TCP поверх IPv4: адресат, флаги, номера и нагрузка (по длине IP: кадры короче 60 байт добиты нулями).
fn parse_ours(f: &[u8], at: u64) -> Option<Sent> {
    if !is_tcp4(f) {
        return None;
    }
    let ihl = usize::from(f[14] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([f[16], f[17]]));
    let tcp = 14 + ihl;
    let doff = usize::from(f.get(tcp + 12)? >> 4) * 4;
    let be32 = |i: usize| u32::from_be_bytes(f[i..i + 4].try_into().unwrap());
    Some(Sent {
        at,
        to: (
            Ipv4Addr::new(f[30], f[31], f[32], f[33]),
            u16::from_be_bytes([f[tcp + 2], f[tcp + 3]]),
        ),
        from_port: u16::from_be_bytes([f[tcp], f[tcp + 1]]),
        flags: f[tcp + 13],
        seq: be32(tcp + 4),
        ack: be32(tcp + 8),
        window: u16::from_be_bytes([f[tcp + 14], f[tcp + 15]]),
        payload: f.get(tcp + doff..14 + total)?.to_vec(),
    })
}

/// Сегмент пира в ответ на наш кадр `ours`: MAC, адреса и порты наоборот, TTL 64, окно 1024, верные суммы.
fn peer_frame(ours: &[u8], flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    use rmasscan_core::checksum::{checksum_ipv4, ip_header_checksum};
    let ihl = usize::from(ours[14] & 0x0f) * 4;
    let tcp = 14 + ihl;
    let me = u32::from_be_bytes(ours[26..30].try_into().unwrap());
    let them = u32::from_be_bytes(ours[30..34].try_into().unwrap());
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&ours[tcp + 2..tcp + 4]);
    t[2..4].copy_from_slice(&ours[tcp..tcp + 2]);
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&1024u16.to_be_bytes());
    t.extend_from_slice(payload);
    let sum = checksum_ipv4(them, me, 6, &t);
    t[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&(20 + t.len() as u16).to_be_bytes());
    i[8] = 64;
    i[9] = 6;
    i[12..16].copy_from_slice(&them.to_be_bytes());
    i[16..20].copy_from_slice(&me.to_be_bytes());
    let s = !ip_header_checksum(&i, 0, 20);
    i[10..12].copy_from_slice(&s.to_be_bytes());
    let mut f = Vec::new();
    f.extend_from_slice(&ours[6..12]);
    f.extend_from_slice(&ours[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&t);
    f
}

impl FakeBackend {
    /// Наши кадры TCP, которые видел пир, по порядку.
    fn peer_sent(&self) -> Vec<Sent> {
        self.tcp_peer.as_ref().unwrap().lock().unwrap().sent.clone()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Каталог эталонов C `tests/golden/tcp-banners`.
fn tcp_golden(rel: &str) -> String {
    let path = format!(
        "{}/../../tests/golden/tcp-banners/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Поток сервера эталона C (`cases/<name>.in.txt`, сегменты подряд) и блок `run whole` его `.out`: вывод
/// `banner1_parse` C на неразрезанном потоке (Р13, Р14).
fn c_case(name: &str) -> (Vec<u8>, String) {
    let input = tcp_golden(&format!("cases/{name}.in.txt"));
    let stream = input
        .lines()
        .filter_map(|l| l.strip_prefix("segment "))
        .flat_map(unhex)
        .collect();
    let out = tcp_golden(&format!("cases/{name}.out"));
    let whole = out
        .split("run whole")
        .nth(1)
        .and_then(|r| r.split("\nend").next())
        .map(|r| format!("run whole{r}\nend"))
        .unwrap_or_else(|| panic!("{name}.out has no whole run"));
    (stream, whole)
}

/// Hello порта из таблицы `banner1_create` C (`hellos.out`).
fn c_hello(port: u16) -> Vec<u8> {
    let table = tcp_golden("hellos.out");
    let line = table
        .lines()
        .find(|l| l.starts_with(&format!("hello port={port} ")))
        .unwrap_or_else(|| panic!("no hello for port {port}"));
    unhex(line.rsplit(' ').next().unwrap())
}

/// Наши кадры к `to` после SYN (без SYN).
fn after_syn(sent: &[Sent], to: (Ipv4Addr, u16)) -> Vec<Sent> {
    sent.iter()
        .filter(|s| s.to == to && s.flags != TCP_SYN)
        .cloned()
        .collect()
}

/// Момент нашего SYN к `to`.
fn syn_at(sent: &[Sent], to: (Ipv4Addr, u16)) -> u64 {
    sent.iter()
        .find(|s| s.to == to && s.flags == TCP_SYN)
        .unwrap_or_else(|| panic!("no SYN to {to:?}: {sent:?}"))
        .at
}

/// Строки `-oL` баннеров адреса `ip` порта `port` (текст после времени), по порядку файла.
fn list_banners(file: &str, port: u16, ip: Ipv4Addr) -> Vec<String> {
    let prefix = format!("banner tcp {port} {ip} {UNIX_TIME} ");
    file.lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .map(str::to_string)
        .collect()
}

/// Решение задачи 14: отказ 4a (`--banners` с портом TCP) снят: живой скан и `--offline` с `--banners` или `--rawudp`
/// и портом TCP идут до конца, текста отказа больше нет.
#[test]
fn tcp_banners_no_longer_refused() {
    for extra in [
        &["-p80,81", "--banners"][..],
        &["-p80,U:53", "--rawudp"],
        &["--banners", "-pU:53,T:443"],
    ] {
        let b = FakeBackend::new();
        let (r, _, log) = cli(
            &b,
            &with(&["198.51.100.1-198.51.100.2", "--wait", "1"], extra),
        );
        r.unwrap_or_else(|e| panic!("{extra:?}: {e}"));
        assert!(log.contains("finished: Completed"), "{extra:?}: {log}");
        assert!(!log.contains("next sub-stage"), "{log}");
        let (r, _, log) = cli(
            &hermetic(),
            &with(
                &[
                    "--offline",
                    "198.51.100.1",
                    "--seed",
                    "1",
                    "--adapter-ip",
                    "10.255.0.1",
                    "--adapter-mac",
                    "00-11-22-33-44-55",
                    "--source-port",
                    "40000",
                ],
                extra,
            ),
        );
        r.unwrap_or_else(|e| panic!("offline {extra:?}: {e}"));
        assert!(!log.contains("next sub-stage"), "{log}");
    }
}

/// Р8 (`src/main.c:1094-1100`, справка A7): без `--banners` за каждым свежим ответом SYN-ACK и RST идёт один RST без
/// состояния (seq = ack ответа, ack 0, флаги `0x04`); `--noreset` его снимает; с `--banners` его нет и без
/// `--noreset` (C: `tcpcon != NULL`), вместо него стек отвечает на SYN-ACK своим ACK.
///
/// Ревью задачи 14, I3: часы `ManualClock` двигает опрос приёма по реальному времени, поэтому под нагрузкой они
/// уходят вперёд, пока TX стоит. Окно `--wait 10` ([`LIVE`], вместо 1) оставляет TX время отправить каждый RST; ветка
/// `--banners` не считает кадры (hello порта 80 и его повторы уходят, если часы ушли за 2 с) и берёт
/// `--connection-timeout 3600`, чтобы RST по сроку жизни не появился при любом уходе часов: проверяются пустые ACK
/// стека и отсутствие любого RST.
#[test]
fn stateless_rst_by_default_off_with_noreset_and_banners() {
    let scan = |extra: &[&str]| {
        let b = FakeBackend::new();
        let (r, _, log) = cli(&b, &with(&LIVE, extra));
        r.unwrap();
        assert!(
            log.contains("finished: Completed, sent 4, replies 4, open 2"),
            "{log}"
        );
        b.opened()[1].adapter.sent_frames()
    };
    let rst_of = |f: &[u8]| {
        let s = parse_ours(f, 0).unwrap();
        (s.to, s.flags, s.seq, s.ack, s.payload.len())
    };
    let default = scan(&[]);
    let syns: Vec<&Vec<u8>> = default.iter().filter(|f| is_syn(f)).collect();
    assert_eq!(syns.len(), 4);
    let rsts: Vec<_> = default
        .iter()
        .filter(|f| !is_syn(f))
        .map(|f| rst_of(f))
        .collect();
    let mut want: Vec<_> = syns
        .iter()
        .map(|f| {
            let s = parse_ours(f, 0).unwrap();
            (s.to, TCP_RST, s.seq.wrapping_add(1), 0, 0)
        })
        .collect();
    let mut got = rsts.clone();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want, "one RST per fresh SYN-ACK and RST reply");
    for extra in [&["--noreset"][..], &["--noreset=true"]] {
        let frames = scan(extra);
        assert_eq!(frames.len(), 4, "{extra:?}: SYNs only");
        assert!(frames.iter().all(|f| is_syn(f)));
    }
    let off = scan(&["--noreset", "--noreset=false"]);
    assert_eq!(off.len(), 8, "--noreset=false keeps the RSTs");
    let life = ["--connection-timeout", "3600"];
    for extra in [&["--banners"][..], &["--banners", "--noreset"]] {
        let frames = scan(&with(extra, &life));
        let ours: Vec<_> = frames
            .iter()
            .filter(|f| !is_syn(f))
            .map(|f| parse_ours(f, 0).unwrap())
            .collect();
        assert!(
            ours.iter().all(|s| s.flags & TCP_RST == 0),
            "{extra:?}: no RST with --banners: {ours:?}"
        );
        let mut acks: Vec<_> = ours
            .iter()
            .filter(|s| s.payload.is_empty())
            .map(|s| (s.to, s.flags, s.ack))
            .collect();
        acks.sort_unstable();
        let want: Vec<_> = OPEN.iter().map(|&to| (to, TCP_ACK, PEER_ISN + 1)).collect();
        assert_eq!(
            acks, want,
            "{extra:?}: the stack ACKs each SYN-ACK once, nothing else is empty: {ours:?}"
        );
        // Сегменты с данными это только hello открытого порта 80 (байты C) и его повторы; у 81 hello нет.
        assert!(
            ours.iter()
                .filter(|s| !s.payload.is_empty())
                .all(|s| s.to == (T1, 80) && s.payload == c_hello(80)),
            "{extra:?}: {ours:?}"
        );
    }
}

/// Сценарий HTTP: SYN-ACK, через 2 с по `ManualClock` уходит hello порта 80 (`GET` 99 байт, `src/stack-tcp-app.c:76`,
/// байты `banner1_create` C), ответ с `Server` и `<title>` и FIN; `-oL` даёт `open`, затем `http.server`, `title` и
/// `http` в порядке banout C с байтами `banner1_parse` C на этом потоке (эталон `http-gws`).
///
/// Ревью задачи 14, I3: момент отправки hello проверяется только снизу (не раньше 2 с от SYN). Сверху его держит TX,
/// которого под нагрузкой можно не дождаться, пока опрос приёма двигает часы; сетку тиков точно закрепляет
/// `hello_two_seconds_after_synack_when_server_silent` (`rmasscan-proto`). Повтор hello (TX опоздал на 2 с) допустим:
/// проверяется первый сегмент с данными.
#[test]
fn live_fake_http_banner_end_to_end() {
    let (stream, whole) = c_case("http-gws");
    assert_eq!(
        whole,
        "run whole calls=1\napp_proto 4\nrecord 31 3 \"gws\"\nrecord 17 1 \"x\"\nrecord 4 31 =stream\nend"
    );
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        80,
        PeerScript {
            on_data: vec![PeerAct::Data(stream.clone()), PeerAct::Fin],
            on_fin: vec![PeerAct::Ack],
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p80",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    assert!(
        log.contains("finished: Completed, sent 1, replies 1, open 1"),
        "{log}"
    );
    let header = String::from_utf8_lossy(&stream[..31])
        .replace('\r', "\\x0d")
        .replace('\n', "\\x0a");
    assert_eq!(
        out,
        format!(
            "#masscan\nopen tcp 80 {T1} {UNIX_TIME}\n\
             banner tcp 80 {T1} {UNIX_TIME} http.server gws\n\
             banner tcp 80 {T1} {UNIX_TIME} title x\n\
             banner tcp 80 {T1} {UNIX_TIME} http {header}\n# end\n"
        )
    );
    let sent = b.peer_sent();
    let to = (T1, 80);
    let ours = after_syn(&sent, to);
    let hello = ours
        .iter()
        .find(|s| !s.payload.is_empty())
        .expect("the hello");
    assert_eq!(hello.payload, c_hello(80));
    assert_eq!(hello.payload.len(), 99);
    assert!(hello.payload.starts_with(b"GET / HTTP/1.0\r\n"));
    let delay = hello.at - syn_at(&sent, to);
    assert!(
        delay >= 2_000_000,
        "the hello leaves no earlier than 2 s after the SYN-ACK: {delay} us"
    );
    // ACK на SYN-ACK до hello; FIN нашей стороны после FIN сервера (CLOSE_WAIT -> LAST_ACK).
    assert_eq!((ours[0].flags, ours[0].ack), (TCP_ACK, PEER_ISN + 1));
    assert!(ours.iter().any(|s| s.flags & TCP_FIN != 0), "{ours:?}");
    assert!(ours.iter().all(|s| s.flags & TCP_RST == 0), "{ours:?}");
}

/// Сервер говорит первым (`App_ReceiveHello` + `RECV_PAYLOAD`, справка B5): hello порта (здесь `--hello http`, иначе
/// у 22 его нет) не уходит никогда; ответ парсера SSH (`SSH-2.0-OPENSSH_7.9`, эталон `ssh2`) уходит, запись `ssh` это
/// весь поток. Контроль: молчащий сервер на том же порту получает hello через 2 с.
///
/// Сервер шлёт приветствие вместе с SYN-ACK (`on_syn`): если бы он ждал нашего ACK, то TX, опоздавший под нагрузкой на
/// 2 с часов, отдал бы ACK уже после тика hello. Каждый наш сегмент с данными это ответ парсера (повтор допустим).
#[test]
fn live_fake_ssh_server_first() {
    let (stream, whole) = c_case("ssh2");
    assert_eq!(
        whole,
        "run whole calls=1\napp_proto 3\naction send flags=0 21 \"SSH-2.0-OPENSSH_7.9\\x0d\\x0a\"\nrecord 3 21 =stream\nend"
    );
    let run = |on_syn: Vec<PeerAct>| {
        let mut b = FakeBackend::new();
        b.tcp_peer = Some(TcpPeer::new(vec![(
            22,
            PeerScript {
                on_syn,
                ..PeerScript::default()
            },
        )]));
        let (r, out, log) = cli(
            &b,
            &[
                "198.51.100.1",
                "-p22",
                "--banners",
                "--hello",
                "http",
                "--wait",
                "20",
                "-oL",
                "-",
            ],
        );
        r.unwrap();
        assert!(log.contains("finished: Completed"), "{log}");
        (
            after_syn(&b.peer_sent(), (T1, 22)),
            out,
            syn_at(&b.peer_sent(), (T1, 22)),
        )
    };
    let (ours, out, _) = run(vec![PeerAct::Data(stream.clone())]);
    let sends: Vec<&[u8]> = ours
        .iter()
        .filter(|s| !s.payload.is_empty())
        .map(|s| s.payload.as_slice())
        .collect();
    assert!(!sends.is_empty(), "the parser's reply leaves: {ours:?}");
    assert!(
        sends
            .iter()
            .all(|p| *p == b"SSH-2.0-OPENSSH_7.9\r\n".as_slice()),
        "no hello, only the parser's reply: {sends:?}"
    );
    assert_eq!(
        list_banners(&out, 22, T1),
        ["ssh SSH-2.0-OpenSSH_9.6\\x0d\\x0a"]
    );
    let (ours, out, syn) = run(vec![]);
    let hello = ours.iter().find(|s| !s.payload.is_empty()).expect("hello");
    assert_eq!(hello.payload, c_hello(80), "--hello http on port 22");
    assert!(hello.at - syn >= 2_000_000);
    assert!(list_banners(&out, 22, T1).is_empty(), "{out}");
}

/// Парсер закрывает соединение (IMAP4 после `* OK`, `src/proto-imap4.c:54-55`, эталон `imap4`): наш FIN уходит с
/// ack за приветствием, сервер подтверждает его, запись `imap` (`* OK`) сбрасывается (`APP_CLOSE`).
#[test]
fn live_fake_parser_close_sends_our_fin() {
    let (stream, whole) = c_case("imap4");
    assert_eq!(
        whole,
        "run whole calls=1\napp_proto 13\naction close\naction close\nrecord 13 4 =stream\nend"
    );
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        143,
        PeerScript {
            on_connect: vec![PeerAct::Data(stream.clone())],
            on_fin: vec![PeerAct::Ack, PeerAct::Fin],
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p143",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let sent = b.peer_sent();
    let ours = after_syn(&sent, (T1, 143));
    let syn = sent.iter().find(|s| s.flags == TCP_SYN).unwrap();
    let after_greeting = PEER_ISN + 1 + stream.len() as u32;
    let fin = ours
        .iter()
        .find(|s| s.flags & TCP_FIN != 0)
        .unwrap_or_else(|| panic!("our FIN: {ours:?}"));
    assert_eq!(
        (fin.seq, fin.ack, fin.payload.len()),
        (syn.seq + 1, after_greeting, 0),
        "{ours:?}"
    );
    assert!(
        ours.iter().all(|s| s.payload.is_empty()),
        "no hello on 143: {ours:?}"
    );
    assert!(ours.iter().all(|s| s.flags & TCP_RST == 0), "{ours:?}");
    assert_eq!(list_banners(&out, 143, T1), ["imap * OK"]);
}

/// RST сервера посреди ответа (справка A4: RST уничтожает блок): накопленное сбрасывается как у C на этом потоке
/// (эталон `http-incomplete-header`: `http.server` и неполный заголовок), после RST мы ничего не шлём: последний наш
/// кадр это ACK данных сервера, выданный до разбора RST. Повтор hello (TX опоздал на 2 с) встаёт в очередь раньше этого
/// ACK: данные сервера подтверждают hello, и после них повторять нечего.
#[test]
fn live_fake_peer_rst_mid_reply_flushes() {
    let (stream, whole) = c_case("http-incomplete-header");
    assert_eq!(
        whole,
        "run whole calls=1\napp_proto 4\nrecord 31 3 \"gws\"\nrecord 4 25 =stream\nend"
    );
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        80,
        PeerScript {
            on_data: vec![PeerAct::Data(stream.clone()), PeerAct::Rst],
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p80",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let header = String::from_utf8_lossy(&stream[..25])
        .replace('\r', "\\x0d")
        .replace('\n', "\\x0a");
    assert_eq!(
        list_banners(&out, 80, T1),
        ["http.server gws".to_string(), format!("http {header}")]
    );
    let ours = after_syn(&b.peer_sent(), (T1, 80));
    // ACK на SYN-ACK, hello (и, может быть, его повтор), ACK данных сервера; после RST ни кадра, своего RST и FIN нет.
    assert_eq!(
        (ours[0].flags, ours[0].ack),
        (TCP_ACK, PEER_ISN + 1),
        "{ours:?}"
    );
    let last = ours.last().unwrap();
    assert_eq!(
        (last.flags, last.ack, last.payload.len()),
        (TCP_ACK, PEER_ISN + 1 + stream.len() as u32, 0),
        "the ACK of the server's data is our last frame: {ours:?}"
    );
    let middle = &ours[1..ours.len() - 1];
    assert!(!middle.is_empty(), "{ours:?}");
    assert!(
        middle.iter().all(|s| s.payload == c_hello(80)),
        "only the hello in between: {ours:?}"
    );
    assert!(
        ours.iter().all(|s| s.flags & (TCP_RST | TCP_FIN) == 0),
        "{ours:?}"
    );
}

/// Срок жизни (`src/stack-tcp-core.c:1970-1980`, Р6): с `--connection-timeout 6` молчащее после приветствия соединение
/// получает наш RST на тике +8 с (сетка 2 с от SYN-ACK, `created + 6 < tick`), seq наш следующий номер, ack их
/// следующий; накопленный баннер (`unknown`, порт без парсера) сбрасывается. `--noreset` этот RST не снимает (Р8).
///
/// Ревью задачи 14, I3: момент RST проверяется только снизу (не раньше +8 с от SYN): тик +8 с, а не +6 и не +10, точно
/// закрепляет `lifetime_rst_on_tick_after_timeout_with_late_processing` (`rmasscan-proto`), а отправку под нагрузкой
/// держит TX, пока опрос приёма двигает часы. `--wait 30` (вместо 12) оставляет TX запас часов, чтобы RST ушёл до конца
/// приёма. Сервер здоровается вместе с SYN-ACK (`on_syn`), так что ack нашего RST не зависит от того, когда TX отдал
/// наш ACK.
#[test]
fn live_fake_lifetime_rst_at_timeout() {
    for noreset in [false, true] {
        let mut b = FakeBackend::new();
        b.tcp_peer = Some(TcpPeer::new(vec![(
            9999,
            PeerScript {
                on_syn: vec![PeerAct::Data(b"hello".to_vec())],
                ..PeerScript::default()
            },
        )]));
        let mut args = vec![
            "198.51.100.1",
            "-p9999",
            "--banners",
            "--connection-timeout",
            "6",
            "--wait",
            "30",
            "-oL",
            "-",
        ];
        if noreset {
            args.push("--noreset");
        }
        let (r, out, log) = cli(&b, &args);
        r.unwrap();
        assert!(log.contains("finished: Completed"), "{log}");
        let sent = b.peer_sent();
        let to = (T1, 9999);
        let syn = sent.iter().find(|s| s.flags == TCP_SYN).unwrap().clone();
        let ours = after_syn(&sent, to);
        let rst: Vec<&Sent> = ours.iter().filter(|s| s.flags & TCP_RST != 0).collect();
        assert_eq!(rst.len(), 1, "noreset {noreset}: {ours:?}");
        assert_eq!(
            (rst[0].flags, rst[0].seq, rst[0].ack),
            (TCP_RST, syn.seq + 1, PEER_ISN + 1 + 5),
            "{ours:?}"
        );
        let delay = rst[0].at - syn.at;
        assert!(
            delay >= 8_000_000,
            "noreset {noreset}: lifetime RST no earlier than +8 s, got {delay} us"
        );
        assert_eq!(*ours.last().unwrap(), *rst[0], "nothing after the RST");
        assert_eq!(list_banners(&out, 9999, T1), ["unknown hello"]);
    }
}

/// Review Focus 1, Р6: сервер HTTP/1.1 держит соединение (`--wait 20` короче тика жизни +32 с); баннеры сбрасываются в
/// конце окна ожидания без FIN и RST (`tcpcon_destroy_table`, `src/stack-tcp-core.c:933-961`), как у C на этом потоке
/// (эталон `http-status`), и итог `Completed`.
#[test]
fn live_fake_keepalive_flushed_at_end_of_wait() {
    let (stream, whole) = c_case("http-status");
    assert_eq!(
        whole,
        "run whole calls=1\napp_proto 4\nrecord 31 3 \"lab\"\nrecord 4 31 =stream\nend"
    );
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        80,
        PeerScript {
            on_data: vec![PeerAct::Data(stream.clone())],
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p80",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let header = String::from_utf8_lossy(&stream[..31])
        .replace('\r', "\\x0d")
        .replace('\n', "\\x0a");
    assert_eq!(
        out,
        format!(
            "#masscan\nopen tcp 80 {T1} {UNIX_TIME}\n\
             banner tcp 80 {T1} {UNIX_TIME} http.server lab\n\
             banner tcp 80 {T1} {UNIX_TIME} http {header}\n# end\n"
        )
    );
    let ours = after_syn(&b.peer_sent(), (T1, 80));
    assert!(
        ours.iter().all(|s| s.flags & (TCP_RST | TCP_FIN) == 0),
        "the end-of-scan flush sends nothing: {ours:?}"
    );
}

/// Поток сервера эталона TLS (`tests/golden/tls-records`) по имени кейса.
fn tls_stream_of(case: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(format!(
        "{}/../../tests/golden/tls-records/cases/{case}.in.txt",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    text.lines()
        .filter_map(|l| l.strip_prefix("segment "))
        .flat_map(unhex)
        .collect()
}

/// Поток пира сегментами не длиннее 1200 байт: кадр целиком не влезает в приёмный буфер движка (2048) и
/// был бы молча обрезан, как на проводе не бывает.
fn data_acts(stream: &[u8]) -> Vec<PeerAct> {
    stream
        .chunks(1200)
        .map(|c| PeerAct::Data(c.to_vec()))
        .collect()
}

/// Баннеры TLS вживую: SYN-ACK, через 2 с ClientHello по умолчанию с FIN за ним (`SF__close`), реконнект со
/// следующего порта источника шлёт hello TLS 1.3; ServerHello и цепочка `ssl_test_case_3` дают записи `ssl`,
/// `X509`, `X509CA` в `-oL` (порядок banout как эталон C).
#[test]
fn live_fake_tls_banner_end_to_end() {
    let stream = tls_stream_of("case3-capture");
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        443,
        PeerScript {
            on_data: [data_acts(&stream), vec![PeerAct::Fin]].concat(),
            on_fin: vec![PeerAct::Ack],
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p443",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    // SYN-ACK второго соединения — второй свежий ответ и второй open: дедуп C ключует и по порту источника
    // (`dedup_is_duplicate(..., ip_me, port_me)`, `src/main-dedup.c:292-300`), как здесь.
    assert!(
        log.contains("finished: Completed, sent 1, replies 2, open 2"),
        "{log}"
    );
    let lines = list_banners(&out, 443, T1);
    assert!(
        lines.iter().any(|l| l.starts_with(
            "ssl TLS/1.0 cipher:0x88, ubuntu.localdomain, puppet, puppet.localdomain"
        )),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("X509 MIIF")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("X509CA MIIF")),
        "{lines:?}"
    );
    // Два SYN с разных портов источника пула {p, p+16}: первый по хэшу Builder, второй по _next_IP_port от него.
    let sent = b.peer_sent();
    let syns: Vec<&Sent> = sent
        .iter()
        .filter(|s| s.flags == TCP_SYN && s.to == (T1, 443))
        .collect();
    assert_eq!(syns.len(), 2, "{sent:?}");
    assert_ne!(syns[0].from_port, syns[1].from_port, "{sent:?}");
    let expected_next = match syns[0].from_port {
        p if p == TIME_PORT => TIME_PORT + 1,
        p => {
            assert_eq!(p, TIME_PORT + 16);
            TIME_PORT
        }
    };
    assert_eq!(syns[1].from_port, expected_next);
    let hello_a = sent
        .iter()
        .find(|s| s.from_port == syns[0].from_port && s.payload.len() == 198)
        .expect("first ClientHello");
    assert!(hello_a.payload.starts_with(b"\x16\x03\x01\x00\xc1"));
    let hello_b = sent
        .iter()
        .find(|s| s.from_port == syns[1].from_port && s.payload.len() == 287)
        .expect("TLS 1.3 hello of the second connection");
    assert!(hello_b.payload.starts_with(b"\x16\x03\x01\x01\x1a"));
}

#[test]
fn live_fake_incomplete_certificate_record_retains_output_on_fin_rst_and_finish() {
    let mut stream = tls_stream_of("hello-noext");
    stream.extend(tls_stream_of("complete-cert-truncated-record"));
    for ending in [Some(PeerAct::Fin), Some(PeerAct::Rst), None] {
        let mut on_data = data_acts(&stream);
        on_data.extend(ending);
        let mut backend = FakeBackend::new();
        backend.tcp_peer = Some(TcpPeer::new(vec![(
            443,
            PeerScript {
                on_data,
                ..PeerScript::default()
            },
        )]));
        let (result, out, log) = cli(
            &backend,
            &[
                "198.51.100.1",
                "-p443",
                "--source-port",
                "40000",
                "--banners",
                "--wait",
                "20",
                "-oL",
                "-",
            ],
        );
        result.unwrap();
        assert!(log.contains("finished: Completed"), "{log}");
        let lines = list_banners(&out, 443, T1);
        assert!(
            lines.iter().any(|l| l.ends_with(", early.test")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("X509 ") && l.len() == 1005),
            "{lines:?}"
        );
    }
}

/// Every client gets 16 captured certificates and one SSL record. Exercise the
/// production parser, stack flush and engine result queue together.
#[test]
fn live_fake_flushes_many_long_certificate_chains() {
    let mut stream = tls_stream_of("hello-noext");
    let certificates = tls_stream_of("two-cert-messages");
    for _ in 0..8 {
        stream.extend_from_slice(&certificates);
    }
    let mut backend = FakeBackend::new();
    backend.tcp_peer = Some(TcpPeer::new(vec![(
        443,
        PeerScript {
            on_data: data_acts(&stream),
            ..PeerScript::default()
        },
    )]));
    let (result, output, log) = cli(
        &backend,
        &[
            "198.51.100.1-198.51.100.16",
            "-p443",
            "--source-port",
            "40000",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    result.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    for n in 1..=16 {
        let lines = list_banners(&output, 443, Ipv4Addr::new(198, 51, 100, n));
        assert_eq!(lines.len(), 17, "host {n}: {lines:?}");
        assert_eq!(lines.iter().filter(|line| *line == "X509 YWJj").count(), 16);
    }
}

/// Сервер говорит первым ServerHello до нашего hello: совпадение SSL3 отвергнуто закрытым гейтом
/// (`is_sent_sslhello`), записи `ssl` нет; hello всё равно уходит по таймауту (справка B1.2, B5).
#[test]
fn live_fake_tls_server_first_no_hello() {
    let stream = tls_stream_of("case3-capture");
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        443,
        PeerScript {
            on_syn: data_acts(&stream),
            ..PeerScript::default()
        },
    )]));
    let (r, out, _) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p443",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    let lines = list_banners(&out, 443, T1);
    assert!(
        lines
            .iter()
            .all(|l| !l.starts_with("ssl ") && !l.starts_with("X509")),
        "{lines:?}"
    );
}

/// STARTTLS на SMTP: приветствие, EHLO, 250, STARTTLS, 220 — дальше ClientHello и записи `smtp`, затем `ssl`
/// с именем сертификата; второго EHLO с хвоста нет (правило E2.8').
#[test]
fn live_fake_starttls_smtp_banner() {
    let stream = tls_stream_of("case3-capture");
    let mut dialogue = b"250-Hello\r\n250 STARTTLS\r\n220 2.0.0 Ready\r\n".to_vec();
    dialogue.extend_from_slice(&stream);
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        25,
        PeerScript {
            on_syn: vec![PeerAct::Data(b"220 mail.lab ESMTP\r\n".to_vec())],
            on_data: [data_acts(&dialogue), vec![PeerAct::Fin]].concat(),
            on_fin: vec![PeerAct::Ack],
            ..PeerScript::default()
        },
    )]));
    let (r, out, _) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p25",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    let lines = list_banners(&out, 25, T1);
    assert!(
        lines.iter().any(|l| l.starts_with("smtp 220 mail.lab")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("ssl TLS/1.0 cipher:0x88")),
        "{lines:?}"
    );
    let sent = b.peer_sent();
    let ours = after_syn(&sent, (T1, 25));
    let payloads: Vec<&Vec<u8>> = ours
        .iter()
        .map(|s| &s.payload)
        .filter(|p| !p.is_empty())
        .collect();
    assert!(
        payloads[0].starts_with(b"EHLO ") && payloads[0].ends_with(b"\r\n"),
        "{:?}",
        payloads[0]
    );
    assert_eq!(payloads[1], b"STARTTLS\r\n");
    assert_eq!(payloads[2].len(), 198, "ClientHello after the go-ahead");
    assert!(payloads[2].starts_with(b"\x16\x03\x01"));
}

/// Режим `--heartbleed`: heartbeat-ответ даёт запись `vuln`, кадры после SendFirst с окном 600. Зонд парсера
/// на провод не уходит: первое соединение после `SF__close` в FIN_WAIT, и `tcpapi_send` C там отказывает
/// (wrong state, справка §B2) — паритет, а не потеря.
#[test]
fn live_fake_heartbleed_vuln_record() {
    // ServerHello одной записью и heartbeat-ответ следом в том же ответе пира.
    let mut sh = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
    sh.extend(0u8..32);
    sh.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00]);
    let mut stream = vec![0x16, 0x03, 0x03, 0x00, 0x2a];
    stream.extend_from_slice(&sh);
    stream.extend_from_slice(&[0x18, 0x03, 0x03, 0x00, 0x13, 0x02, 0x00, 0x10]);
    stream.extend_from_slice(b"0123456789abcdef");
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        443,
        PeerScript {
            on_data: vec![PeerAct::Data(stream), PeerAct::Fin],
            on_fin: vec![PeerAct::Ack],
            ..PeerScript::default()
        },
    )]));
    let (r, out, _) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p443",
            "--heartbleed",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    let lines = list_banners(&out, 443, T1);
    assert!(
        lines.iter().any(|l| l.starts_with("vuln SSL[HEARTBLEED]")),
        "{lines:?}"
    );
    let sent = b.peer_sent();
    assert!(
        !sent
            .iter()
            .any(|s| s.payload == b"\x15\x03\x02\x00\x02\x01\x80\x18\x03\x02\x00\x03\x01\x40\x00"),
        "no probe past the FIN of the first connection, as in C"
    );
    let with_payload: Vec<&Sent> = sent.iter().filter(|s| !s.payload.is_empty()).collect();
    assert!(
        with_payload.iter().all(|s| s.window == 600),
        "small window after SendFirst: {:?}",
        with_payload.iter().map(|s| s.window).collect::<Vec<_>>()
    );
}

/// Сервер держит соединение без FIN: баннеры TLS сбрасываются в конце окна ожидания, как HTTP-keepalive.
#[test]
fn live_fake_tls_flushed_at_end_of_wait() {
    let stream = tls_stream_of("case3-capture");
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        443,
        PeerScript {
            on_data: data_acts(&stream),
            ..PeerScript::default()
        },
    )]));
    let (r, out, log) = cli(
        &b,
        &[
            "198.51.100.1",
            "-p443",
            "--banners",
            "--wait",
            "20",
            "-oL",
            "-",
        ],
    );
    r.unwrap();
    assert!(log.contains("finished: Completed"), "{log}");
    let lines = list_banners(&out, 443, T1);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("ssl TLS/1.0 cipher:0x88")),
        "{lines:?}"
    );
}

/// Записи TLS в каждом формате: один сценарий, `-oJ`/`-oX`/`-oG` на stdout и `-oB` в файл несут те же байты
/// баннеров (чтение `-oB` это задача 11).
#[test]
fn tls_records_in_all_formats() {
    let stream = tls_stream_of("case3-capture");
    let run = |args: &[&str]| {
        let mut b = FakeBackend::new();
        b.tcp_peer = Some(TcpPeer::new(vec![(
            443,
            PeerScript {
                on_data: [data_acts(&stream), vec![PeerAct::Fin]].concat(),
                on_fin: vec![PeerAct::Ack],
                ..PeerScript::default()
            },
        )]));
        let (r, out, _) = cli(&b, args);
        r.unwrap();
        out
    };
    for fmt in ["-oJ", "-oX", "-oG"] {
        let out = run(&[
            "198.51.100.1",
            "-p443",
            "--banners",
            "--wait",
            "20",
            fmt,
            "-",
        ]);
        assert!(out.contains("TLS/1.0 cipher:0x88"), "{fmt}: {out}");
    }
    let scratch = Scratch::new();
    let path = scratch.path("tls.scan");
    let out = run(&[
        "198.51.100.1",
        "-p443",
        "--banners",
        "--wait",
        "20",
        "-oB",
        path.to_str().unwrap(),
    ]);
    assert!(out.is_empty(), "{out}");
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        bytes.windows(5).any(|w| w == b"X509\x00" || w == b"MIIFl"),
        "binary output carries the cert record"
    );
}

/// Review Focus 5: Ctrl-C с живым соединением. Пауза останавливает SYN, стек дожёвывает соединение до конца `--wait`,
/// его баннер записан сбросом таблицы в конце (`tcpcon_destroy_table`); `paused.conf` побайтно тот же, что у того же
/// argv с молчащим пиром.
///
/// Сценарий `PressInTx` держит TX внутри отправки первого SYN, пока цикл событий не увидит нажатие, и ещё 500 мс
/// реального времени; приём в это время крутит пустые `recv`, и каждый двигает `ManualClock` на 50 мс (минуты часов
/// движка). Поэтому сервер говорит первым прямо за SYN-ACK (наш ACK и всё, что стек ставит в очередь, ждут TX), а
/// `--connection-timeout 3600` держит соединение живым через этот прогон часов до паузы и окна `--wait`.
#[test]
fn live_fake_pause_with_live_connections() {
    let args = [
        "198.51.100.1-198.51.100.3",
        "-p80",
        "--banners",
        "--connection-timeout",
        "3600",
        "--wait",
        "5",
        "--seed",
        "7",
        "-oL",
        "-",
    ];
    let run = |silent: bool| {
        let mut b = FakeBackend::new();
        b.press_in_tx = Some(PressInTx {
            at: 1,
            late_first: false,
        });
        b.silent_targets = silent;
        b.tcp_peer = Some(TcpPeer::new(vec![(
            80,
            PeerScript {
                on_syn: vec![PeerAct::Data(b"hello\r\n".to_vec())],
                ..PeerScript::default()
            },
        )]));
        let (r, out, log) = cli(&b, &args);
        r.unwrap();
        assert!(log.contains("finished: Paused, sent 1, "), "{log}");
        assert_eq!(b.presses(), 1);
        let writes = b.paused_writes();
        assert_eq!(writes.len(), 1, "{log}");
        let first = syn_dst(&b.opened()[1].adapter.sent_frames()[0]);
        (out, writes[0].1.clone(), first)
    };
    let (out, conf, first) = run(false);
    assert!(conf.contains("resume-index = 1\n"), "{conf}");
    assert_eq!(
        list_banners(&out, 80, first.0),
        ["unknown hello\\x0d\\x0a"],
        "the live connection's banner is written after --wait: {out}"
    );
    assert!(out.ends_with("# end\n"), "{out}");
    let (silent_out, silent_conf, silent_first) = run(true);
    assert_eq!(silent_first, first);
    assert_eq!(
        conf, silent_conf,
        "paused.conf is the same with a silent peer"
    );
    // Ни одной записи: файл C пуст, без заголовка и подвала (`output.c:247-269`).
    assert_eq!(silent_out, "");
}

/// Баннеры UDP с `--banners` не меняются, хотя движку теперь передан и стек TCP (`tcpcon` C при `is_banners`,
/// `src/main.c:605`): те же строки, а на проводе только зонды UDP (ни RST без состояния, ни кадров стека).
#[test]
fn live_fake_udp_banners_unchanged() {
    for extra in [&["--banners"][..], &["--rawudp"]] {
        let mut b = FakeBackend::new();
        b.udp_banners = true;
        let (r, out, log) = cli(
            &b,
            &with(
                &["198.51.100.1-198.51.100.2", "-pU:53,U:9999", "--wait", "1"],
                extra,
            ),
        );
        r.unwrap();
        assert!(
            log.contains("finished: Completed, sent 4, replies 4, open 2"),
            "{log}"
        );
        let frames = b.opened()[1].adapter.sent_frames();
        assert_eq!(frames.len(), 4, "{extra:?}: probes only");
        assert!(frames.iter().all(|f| f.get(23) == Some(&17)), "{extra:?}");
        let pad = |s: String| format!("{s:<79}\n");
        let dns_open = pad(format!("Discovered open port 53/udp on {T1}"));
        let dns = pad(format!("Banner on port 53/udp on {T1}: [dns-ver] 9.18.24"));
        assert!(
            out.contains(&format!("{dns_open}{dns}")),
            "{extra:?}: {out}"
        );
        let other = pad(format!("Banner on port 9999/udp on {T1}: [unknown] hello"));
        assert_eq!(out.matches(&other).count(), 2, "{extra:?}: {out}");
    }
}

/// Строка `--infinite` (`main-status.c:214`) несёт `N-tcbs`, где N это созданные TCB (`status_tcb_count`,
/// `src/main.c:984`), а не 0, как без стека.
#[test]
fn infinite_status_shows_tcbs() {
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 6,
        late_first: false,
    });
    let (r, _, log) = cli(
        &b,
        &with(&LIVE5, &["--infinite", "--banners", "--seed", "7"]),
    );
    r.unwrap();
    let frags = status_fragments(&log);
    assert!(!frags.is_empty(), "{log:?}");
    let tcbs: Vec<u64> = frags
        .iter()
        .filter_map(|f| f.split(", ").find_map(|p| p.strip_suffix("-tcbs")))
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(tcbs.len(), frags.len(), "{frags:?}");
    assert_eq!(
        tcbs.last(),
        Some(&2),
        "two open ports, one TCB each: {frags:?}"
    );
    assert!(tcbs.windows(2).all(|w| w[0] <= w[1]), "{frags:?}");
}

/// `--ndjson-status --infinite` (`json_fmt_infinite`, `src/main-status.c:54-67`): поле `"tcb"` это созданные TCB из
/// `stack_stats()`, а `"tcbps"` их прирост за отсчёт (`:189-191`), ненулевой на отсчёте, где TCB появились.
#[test]
fn json_status_tcb_fields_follow_stack_stats() {
    let mut b = FakeBackend::new();
    b.press_in_tx = Some(PressInTx {
        at: 6,
        late_first: false,
    });
    let (r, _, log) = cli(
        &b,
        &with(
            &LIVE5,
            &["--infinite", "--banners", "--seed", "7", "--ndjson-status"],
        ),
    );
    r.unwrap();
    let frags = status_fragments(&log);
    let field = |f: &str, name: &str| -> f64 {
        let at = f
            .find(&format!("\"{name}\":"))
            .unwrap_or_else(|| panic!("{name} in {f}"));
        f[at + name.len() + 3..]
            .split([',', '}'])
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let tcb: Vec<f64> = frags.iter().map(|f| field(f, "tcb")).collect();
    assert_eq!(tcb.last(), Some(&2.0), "{frags:?}");
    // `tcbps` ненулевой ровно на отсчётах, где число TCB выросло (`current_tcbs = total - status->total_tcbs`).
    let mut last = 0.0;
    for (f, &n) in frags.iter().zip(&tcb) {
        assert_eq!(field(f, "tcbps") > 0.0, n > last, "{f}");
        last = n;
    }
    assert!(tcb.iter().any(|&n| n > 0.0));
}

/// Перенос 3 (ревью задачи 4, N1): ветка `Output::ConnectionBanner` цикла событий CLI, путь ошибки приёмника. Ошибка
/// записи баннера соединения (не EPIPE) останавливает скан, как ошибка записи статуса: `[+] finished` с `sent`
/// движка, затем ошибка приёмника (код 1).
#[test]
fn connection_banner_sink_error_stops_the_scan_and_fails() {
    let mut b = FakeBackend::new();
    b.tcp_peer = Some(TcpPeer::new(vec![(
        9999,
        PeerScript {
            on_connect: vec![PeerAct::Data(b"hello".to_vec()), PeerAct::Fin],
            on_fin: vec![PeerAct::Ack],
            ..PeerScript::default()
        },
    )]));
    let mut log = Vec::new();
    let mut sink = FailingSink {
        reports: 0,
        on_finish: false,
        on_banner: true,
        banners: 0,
    };
    let args = ["198.51.100.1", "-p9999", "--banners", "--wait", "3600"];
    let r = live::run_live(&config(&args), &b, &mut sink, &mut log);
    let log = String::from_utf8(log).unwrap();
    assert_eq!(r.unwrap_err(), SINK_ERROR);
    assert_eq!(sink.banners, 1);
    let fin = plus_lines(&log).last().copied().unwrap_or_default();
    assert!(fin.starts_with("[+] finished: Stopped, sent 1, "), "{log}");
    assert!(fin.ends_with(", open 1"), "{log}");
}

/// Итог счётчиков стека через цикл событий (решение 20): адаптер не принял ACK стека на SYN-ACK (кадр не повторяется,
/// `src/stack-queue.c:74`, и считается в `frames_dropped`), и после строки статуса, до `[+] finished`, идёт ровно одна
/// строка итога. Без потерь строк итога нет, сколько бы кадров ни осталось в очереди к концу `--wait` (ревью задачи 14,
/// I2: они в `frames_left_unsent`, который итог не печатает; под нагрузкой hello через 2 с мог встать в очередь в
/// последний момент окна).
#[test]
fn stack_summary_printed_after_the_event_loop() {
    let run = |script: Vec<TxStep>| {
        let mut b = FakeBackend::new();
        b.tcp_peer = Some(TcpPeer::new(vec![(80, PeerScript::default())]));
        b.scan_tx_script = script;
        // `--wait 10`: ACK стека, который адаптер отказывает, должен успеть уйти до конца приёма и под нагрузкой.
        let (r, _, log) = cli(&b, &["198.51.100.1", "-p80", "--banners", "--wait", "10"]);
        r.unwrap();
        log
    };
    let log = run(vec![TxStep::Sent, TxStep::WouldBlockUnsent]);
    let line = "[-] banners: 1 stack frames dropped (transmit queue full)\n";
    assert_eq!(log.matches("[-] banners:").count(), 1, "{log}");
    let at = log.find(line).unwrap_or_else(|| panic!("{log}"));
    let fin = log.find("[+] finished: Completed").unwrap();
    assert_eq!(at + line.len(), fin, "right before [+] finished: {log}");
    assert!(
        log[..at].ends_with(&format!("{}\r", " ".repeat(77))),
        "after the erased status line: {log:?}"
    );
    let log = run(Vec::new());
    assert!(!log.contains("[-] banners:"), "{log}");
}

/// Ревью задачи 14, M1 и I2: ёмкость таблицы, которую CLI отдаёт движку, это `table_capacity` по `--rate` и
/// `--connection-timeout` (`--rate 220 --connection-timeout 1`: `220 × (1 + 4)` = 1100, а не пол 1024), и строка «table
/// full» итога приходит через цикл событий. 1150 целей молчат до последнего SYN, затем SYN-ACK приходят пачкой: 1100
/// получают соединение, 50 только запись `open`. ACK стека 1100 соединений за `--wait 1` при `--rate 220` уйти не
/// успевают; остаток очереди в конце скана C бросает молча, и строки «stack frames dropped» нет.
#[test]
fn stack_summary_table_full_through_the_event_loop() {
    const TARGETS: usize = 1150;
    let mut b = FakeBackend::new();
    b.synack_burst = Some(TARGETS);
    let (r, _, log) = cli(
        &b,
        &[
            "198.18.0.0-198.18.4.125",
            "-p80",
            "--banners",
            "--rate",
            "220",
            "--connection-timeout",
            "1",
            "--wait",
            "1",
        ],
    );
    r.unwrap();
    assert!(
        log.contains("finished: Completed, sent 1150, replies 1150, open 1150"),
        "{log}"
    );
    let line = "[-] banners: 50 SYN-ACKs got no connection (table full, 1100 entries)\n";
    assert_eq!(log.matches("[-] banners:").count(), 1, "{log}");
    let at = log.find(line).unwrap_or_else(|| panic!("{log}"));
    let fin = log.find("[+] finished: Completed").unwrap();
    assert_eq!(at + line.len(), fin, "right before [+] finished: {log}");
    let frames = b.opened()[1].adapter.sent_frames();
    let syns = frames.iter().filter(|f| is_syn(f)).count();
    assert_eq!(syns, TARGETS);
    let acks: Vec<Sent> = frames
        .iter()
        .filter(|f| !is_syn(f))
        .map(|f| parse_ours(f, 0).unwrap())
        .collect();
    assert!(
        acks.iter()
            .all(|s| s.flags == TCP_ACK && s.payload.is_empty()),
        "only the stack's ACKs: {acks:?}"
    );
    assert!(
        acks.len() < 1100,
        "the end of --wait left stack frames in the queue: {} ACKs sent",
        acks.len()
    );
}
