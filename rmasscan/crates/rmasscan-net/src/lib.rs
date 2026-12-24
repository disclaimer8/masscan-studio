//! Сетевые адаптеры (AGPL-3.0). Linux: AF_PACKET; macOS: BPF (`/dev/bpfN`); Windows: Npcap. Это
//! единственный crate, где допускается `unsafe`, и только в private FFI-модулях с `#[allow(unsafe_code)]` и
//! `// SAFETY:` на каждом блоке:
//!
//! * `linux::socket` (AF_PACKET), `linux::route` (rtnetlink и ioctl интерфейсов для обнаружения);
//! * `macos::{sys, ifinfo, process, route}` (BPF ABI и sysctl, getifaddrs, метрики процесса, route socket);
//! * `windows::{ffi, handle, loader, process, sys}` (Npcap; `process` это телеметрия процесса для harness, в
//!   продуктовой сборке она тоже есть; `sys` также читает адаптеры и маршруты IP Helper для обнаружения);
//! * `unix_sys` (общие примитивы Unix для `linux`, `macos`, `interrupt` и `lab_io`: `socket`, `poll` одного fd,
//!   `setsockopt` целого, `sigaction`, адрес ядра `sockaddr_nl`);
//! * `localtime` (смещение местного времени: `localtime_r`, `SystemTimeToTzSpecificLocalTime`);
//! * `interrupt` (счётчик Ctrl-C живого скана: `_exit`, `SetConsoleCtrlHandler`; `sigaction` через `unix_sys`).
//!
//! Вне продукта: `lab_io::imp` только с feature `lab` (её включает один rmasscan-lab: sigaction-флаг остановки и
//! listener с backlog 0) и тестовые модули (`windows::{tests, live}`). Остальной код безопасный:
//! `discover` и `route_parse` под `forbid(unsafe_code)`, разбор ответов ядра переносим и тестируется на любой ОС;
//! адаптеры тестируются через синтетические швы (`linux::PacketIo`, `linux::IfaceInfo`; `macos::adapter::BpfIo`;
//! подставная таблица функций wpcap). Обнаружение читает состояние ОС в процессе, без привилегий и без запуска
//! `route`/`netstat`/`ip`/`ifconfig`/`arp`.
//!
//! Контракт: каждый вызов `recv`/`health` возвращается не позже
//! `min(timeout, 50 мс)` (абсолютный дедлайн; на Windows внутренний бюджет
//! 42 мс). `send` на Linux ограничен тем же дедлайном; на macOS дедлайн
//! `send` держится только пока `write` на BPF не блокируется, а это НЕ доказано: XNU
//! `bpfwrite` игнорирует `O_NONBLOCK` и выделяет mbuf с `MBUF_WAITOK`, поэтому при нехватке
//! mbuf запись может заблокироваться на любом интерфейсе (на `feth` блокировок не
//! наблюдалось, верхней границы нет). Бюджет `recv`/`health` на macOS 33 мс (внутренний,
//! `IO_BUDGET`); на Windows
//! `pcap_sendpacket` синхронный и не отменяемый (граница измерена, см.
//! `windows::adapter`). Другие платформы и типы канала дают явную ошибку ДО
//! любой отправки.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
// Касты с потерей значения (усечение, смена знака) в продуктовом коде запрещены; тесты свободны.
#![cfg_attr(
    not(test),
    deny(clippy::cast_possible_truncation, clippy::cast_possible_wrap)
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rmasscan_core::probe::AdapterBinding;
use rmasscan_engine::AdapterPair;

// Ширина `usize` на всех целях crate от 32 до 64 бит: переводы `u32` → `usize` и `usize` → `u64`
// (`try_from(..).unwrap_or(MAX)`) не теряют значения, их запасная ветка недостижима.
const _: () = assert!(usize::BITS >= u32::BITS && usize::BITS <= u64::BITS);

// Linux: AF_PACKET. `unsafe` только в `linux::{socket, route}`, они и `open` собираются только на Linux; переносимая
// логика адаптера (номера Linux в `linux::abi`, без `libc`) собирается и в тестах других платформ (seam-тесты).
#[cfg(any(target_os = "linux", test))]
mod linux;

// macOS: BPF (`/dev/bpf*`). `unsafe` только в `macos::{sys, ifinfo, process}`. Переносимые
// части (`abi`, `adapter`) собираются и в тестах других платформ (seam-тесты).
#[cfg(any(target_os = "macos", test))]
mod macos;

// Общий счётчик потерь 32-битного драйверного счётчика (Npcap, BPF).
#[cfg(any(windows, target_os = "macos", test))]
mod drop_counter;

// Windows/Npcap: на Windows это рабочий backend; в тестах других платформ
// собираются портабельные части (ABI, подставная таблица функций). `unsafe`
// разрешён только в FFI-подмодулях (см. `windows/mod.rs`).
#[cfg(any(windows, test))]
mod windows;

// Логика обнаружения адаптера/источника/следующего хопа над швами `RouteTable`/`Interfaces`: безопасная, без ОС.
pub mod discover;
pub mod neighbours;
pub mod network_plan;
pub use neighbours::{NeighbourReport, resolve_neighbours};
pub use network_plan::{
    ExcludedReason, InterfaceObservation, Ipv4Prefix, PhysicalRoutePlan, PhysicalTargets,
    plan_physical,
};

// Синхронный ARP-резолвер следующего хопа над Tx/Rx (безопасный, без ОС; тесты на FakeAdapter).
pub mod arp_resolve;

// NDP-резолвер соседа/шлюза IPv6 с тем же контрактом, что у ARP (Neighbor Solicitation 135 / Advertisement 136).
pub mod ndp_resolve;

// Помощники трёх адаптеров (Linux AF_PACKET, macOS BPF, Windows Npcap): тексты ошибок и проверки в одном месте.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
mod adapter_common;

// Безопасный переносимый разбор ответов ядра о маршрутах (rtnetlink, route socket Darwin, IP Helper).
mod route_parse;

// Общие примитивы Unix: `socket`, `poll` одного fd, `setsockopt` целого, `sigaction`, адрес netlink ядра.
#[cfg(unix)]
#[allow(unsafe_code)]
mod unix_sys;

// Тестовый помощник: флаги одного fd (`F_GETFL`, `FD_CLOEXEC`) для тестов флагов сокетов.
#[cfg(all(test, unix))]
#[allow(unsafe_code)]
mod unix_fd_tests;

// Смещение местного времени от UTC (`localtime_r`, Win32 `SystemTimeToTzSpecificLocalTime`) для подвала `-oX`.
#[allow(unsafe_code)]
pub mod localtime;

// Ctrl-C живого скана (Р18): обработчик только считает нажатия, второе завершает процесс с кодом 1.
#[allow(unsafe_code)]
pub mod interrupt;

// Расширенный ACL открытого файла macOS: проверка `paused.conf` в CLI.
#[allow(unsafe_code)]
pub mod file_acl;

/// Действующий uid процесса; 0 там, где uid нет (Windows).
#[must_use]
pub fn effective_uid() -> u32 {
    #[cfg(unix)]
    return unix_sys::euid();
    #[cfg(not(unix))]
    0
}

pub use discover::{
    DetectError, Detected, DetectedV6, Iface, Interfaces, NextHop, NextHop6, Overrides, Route,
    RouteTable, RouteV6, Targets, Targets6, detect, detect_mixed, detect_offline, detect_v6,
    detect_v6_offline, iflist_text, probe_targets, probe_targets_v6,
};

/// Таблица маршрутов ОС, читаемая в процессе и без привилегий (процессы не запускаются): Linux rtnetlink
/// (`RTM_GETROUTE`), macOS route socket (`RTM_GET`), Windows `GetBestRoute2`/`GetIpForwardTable2`.
#[cfg(target_os = "linux")]
pub fn os_route_table() -> Result<Box<dyn RouteTable>, NetError> {
    Ok(Box::new(linux::route::OsRoutes))
}

#[cfg(target_os = "macos")]
pub fn os_route_table() -> Result<Box<dyn RouteTable>, NetError> {
    Ok(Box::new(macos::route::OsRoutes))
}

#[cfg(windows)]
pub fn os_route_table() -> Result<Box<dyn RouteTable>, NetError> {
    Ok(Box::new(windows::OsRoutes))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn os_route_table() -> Result<Box<dyn RouteTable>, NetError> {
    Err(NetError::UnsupportedPlatform)
}

/// Интерфейсы ОС, читаемые в процессе и без привилегий: Linux `if_nameindex` + ioctl, macOS `getifaddrs`,
/// Windows `GetAdaptersAddresses`.
#[cfg(target_os = "linux")]
pub fn os_interfaces() -> Result<Box<dyn Interfaces>, NetError> {
    Ok(Box::new(linux::route::OsIfaces))
}

#[cfg(target_os = "macos")]
pub fn os_interfaces() -> Result<Box<dyn Interfaces>, NetError> {
    Ok(Box::new(macos::route::OsIfaces))
}

#[cfg(windows)]
pub fn os_interfaces() -> Result<Box<dyn Interfaces>, NetError> {
    Ok(Box::new(windows::OsIfaces))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn os_interfaces() -> Result<Box<dyn Interfaces>, NetError> {
    Err(NetError::UnsupportedPlatform)
}

/// Ошибка открытия адаптера.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    #[error("raw packet I/O is not implemented on this platform")]
    UnsupportedPlatform,
    #[error("unsupported link type: {0}")]
    UnsupportedLink(String),
    #[error("permission denied (raw packet access needs elevated privileges): {0}")]
    PermissionDenied(String),
    #[error("interface does not match the binding: {0}")]
    InterfaceMismatch(String),
    #[error("packet driver unavailable: {0}")]
    DriverUnavailable(String),
    #[error("required packet driver capability is missing: {0}")]
    MissingCapability(String),
    #[error("packet driver ABI mismatch: {0}")]
    AbiMismatch(String),
    #[error("system error: {0}")]
    System(String),
}

/// Идентификатор ABI-слоя Npcap, попадающий в идентичность каждого JSON:
/// динамическая загрузка `wpcap.dll` по полному пути, собственные объявления
/// (без Npcap SDK и import-библиотек), x86_64.
pub const NPCAP_ABI_ID: &str =
    "wpcap.dll dynamic load by full path; own ffi declarations v1; x86_64";

/// Загруженная и проверенная DLL Npcap (путь, версия, хэш содержимого).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DllReport {
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub version: Option<String>,
}

/// Устройство из перечня Npcap. `mac` это MAC того же адаптера в ОС
/// (`None`, если не определён).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceReport {
    pub name: String,
    pub description: Option<String>,
    pub loopback: bool,
    pub mac: Option<[u8; 6]>,
}

/// Результат `--inventory`: что установлено и какие адаптеры видны. Получается
/// без открытия адаптера и без единой отправки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    /// Строка `pcap_lib_version`.
    pub lib_version: String,
    pub utf8_text: bool,
    pub dlls: Vec<DllReport>,
    /// Версия драйвера `npcap.sys`, если файл найден.
    pub driver_version: Option<String>,
    pub devices: Vec<DeviceReport>,
}

/// Идентификатор ABI-слоя BPF macOS, попадающий в идентичность каждого JSON:
/// `/dev/bpf*` через ioctl, собственные объявления поверх `libc`, aarch64.
pub const BPF_ABI_ID: &str = "/dev/bpf* ioctl via libc; own declarations v1; aarch64";

/// Узел `/dev/bpfN` (только `stat`, без открытия).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfDevice {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Интерфейс из `getifaddrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceReport {
    pub name: String,
    pub index: u32,
    pub mac: Option<[u8; 6]>,
    /// ОС скрыла MAC от процесса (macOS 27 отдаёт `02:00:00:00:00:00` без прав):
    /// `mac` тогда `None`, а не плейсхолдер.
    pub mac_masked: bool,
    pub ethernet: bool,
    pub up: bool,
    pub ipv4: Vec<std::net::Ipv4Addr>,
}

/// Результат инвентаря macOS: получается без привилегий, без открытия BPF и
/// без единой отправки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfInventory {
    pub os_version: Option<String>,
    pub kernel_version: Option<String>,
    pub bpf_maxbufsize: Option<u32>,
    pub bpf_maxdevices: Option<u32>,
    pub devices: Vec<BpfDevice>,
    pub interfaces: Vec<IfaceReport>,
    pub instant_clock: &'static str,
}

/// macOS: инвентарь BPF (sysctl, `stat` узлов, `getifaddrs`).
#[cfg(target_os = "macos")]
pub fn inventory_bpf() -> Result<BpfInventory, NetError> {
    macos::inventory()
}

#[cfg(not(target_os = "macos"))]
pub fn inventory_bpf() -> Result<BpfInventory, NetError> {
    Err(NetError::UnsupportedPlatform)
}

/// Накопленные счётчики. `kernel_drops == None` значит «недоступно».
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetStats {
    pub tx_sent: u64,
    pub tx_would_block: u64,
    /// Кадры с исходом `Uncertain`. При исходе `Uncertain` пачки Windows прибавляет все неподтверждённые кадры
    /// (`n − sent`), Linux — единицу, как одиночный путь.
    pub tx_uncertain: u64,
    pub tx_errors: u64,
    pub rx_packets: u64,
    /// Кадры, не поместившиеся в буфер вызывающего (отброшены).
    pub rx_truncated: u64,
    /// Собственные кадры, отброшенные до движка. Linux: кадры с PACKET_OUTGOING.
    /// Windows: кадры с нашим source MAC (у Npcap нет признака направления).
    /// macOS: кадры с нашим source MAC (вторая линия после фильтра ядра).
    pub rx_outgoing: u64,
    /// Кадры с чужим ifindex (отброшены). Linux: считается. Windows и macOS: всегда 0 и
    /// НЕ измерено, а структурно неприменимо: handle привязан к одному
    /// устройству, сравнивать ifindex нечего. Нуль здесь не свидетельство.
    pub rx_wrong_interface: u64,
    pub rx_errors: u64,
    pub kernel_drops: Option<u64>,
    /// Вызовы пакетной передачи. Windows: `pcap_sendqueue_transmit`. Linux:
    /// вызовы `send_batch` с n ≥ 2, дошедшие до ядра (выполнен хотя бы один
    /// `sendmmsg`). macOS: всегда 0, у него пачек нет.
    pub tx_batches: u64,
    /// Наибольшая пачка (кадров) среди этих вызовов; 0, если пачек не было.
    pub tx_batch_max: u64,
    /// Вызовы драйвера (`pcap_sendpacket`/`pcap_sendqueue_transmit`) дольше
    /// `MAX_IO_TIMEOUT` (50 мс) по `Instant`.
    /// Измеряет только Windows (там передача синхронна и не отменяема). Linux
    /// (в том числе пачки `sendmmsg`) и macOS: всегда 0 и НЕ измерено, а
    /// структурно не наблюдается; нуль там не свидетельство соблюдения бюджета.
    pub tx_over_budget: u64,
}

#[derive(Default)]
pub(crate) struct Counters {
    pub tx_sent: AtomicU64,
    pub tx_would_block: AtomicU64,
    pub tx_uncertain: AtomicU64,
    pub tx_errors: AtomicU64,
    pub rx_packets: AtomicU64,
    pub rx_truncated: AtomicU64,
    pub rx_outgoing: AtomicU64,
    pub rx_wrong_interface: AtomicU64,
    pub rx_errors: AtomicU64,
    pub kernel_drops: AtomicU64,
    pub kernel_drops_known: AtomicBool,
    pub tx_batches: AtomicU64,
    pub tx_batch_max: AtomicU64,
    pub tx_over_budget: AtomicU64,
}

#[cfg_attr(
    not(any(target_os = "linux", windows, target_os = "macos")),
    allow(dead_code)
)]
impl Counters {
    pub(crate) fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// Дескриптор статистики. Не владеет fd; счётчики живут в общем `Arc`,
/// поэтому handle переживает закрытие сокетов. Чтение ничего не сбрасывает.
#[derive(Clone)]
pub struct NetStatsHandle {
    counters: Arc<Counters>,
}

impl NetStatsHandle {
    #[cfg_attr(
        not(any(target_os = "linux", windows, target_os = "macos")),
        allow(dead_code)
    )]
    pub(crate) fn new(counters: Arc<Counters>) -> Self {
        Self { counters }
    }

    pub fn snapshot(&self) -> NetStats {
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        NetStats {
            tx_sent: get(&c.tx_sent),
            tx_would_block: get(&c.tx_would_block),
            tx_uncertain: get(&c.tx_uncertain),
            tx_errors: get(&c.tx_errors),
            rx_packets: get(&c.rx_packets),
            rx_truncated: get(&c.rx_truncated),
            rx_outgoing: get(&c.rx_outgoing),
            rx_wrong_interface: get(&c.rx_wrong_interface),
            rx_errors: get(&c.rx_errors),
            kernel_drops: c
                .kernel_drops_known
                .load(Ordering::Acquire)
                .then(|| get(&c.kernel_drops)),
            tx_batches: get(&c.tx_batches),
            tx_batch_max: get(&c.tx_batch_max),
            tx_over_budget: get(&c.tx_over_budget),
        }
    }
}

impl std::fmt::Debug for NetStatsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NetStatsHandle")
            .field(&self.snapshot())
            .finish()
    }
}

/// Как адаптер передаёт кадры. `SendQueue`: пачка до `max_batch` кадров за
/// вызов `send_batch` (Windows — Npcap sendqueue, Linux — `sendmmsg`); `Single`:
/// один кадр на вызов (macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxMode {
    Single,
    SendQueue { max_batch: usize },
}

/// Открытый адаптер: пара TX/RX для движка, независимый handle статистики и
/// режим передачи (для идентичности доказательств).
pub struct OpenedAdapter {
    pub io: AdapterPair,
    pub stats: NetStatsHandle,
    pub tx_mode: TxMode,
}

/// Открывает адаптер по явному binding (имя интерфейса проверяется ОС;
/// никогда не передаётся в shell).
#[cfg(target_os = "linux")]
pub fn open_explicit(binding: &AdapterBinding) -> Result<OpenedAdapter, NetError> {
    linux::open(binding)
}

/// Windows: Npcap (`wpcap.dll` из `System32\Npcap`, загрузка по полному пути).
#[cfg(windows)]
pub fn open_explicit(binding: &AdapterBinding) -> Result<OpenedAdapter, NetError> {
    windows::open(binding)
}

/// macOS: BPF (`/dev/bpfN`, два независимых дескриптора).
#[cfg(target_os = "macos")]
pub fn open_explicit(binding: &AdapterBinding) -> Result<OpenedAdapter, NetError> {
    macos::open(binding)
}

/// Остальные платформы: явная ошибка до любой отправки.
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn open_explicit(_binding: &AdapterBinding) -> Result<OpenedAdapter, NetError> {
    Err(NetError::UnsupportedPlatform)
}

/// Перечень Npcap и адаптеров БЕЗ открытия адаптера и без отправки. Загружает
/// `wpcap.dll` (только чтение), поэтому отсутствие Npcap это `DriverUnavailable`.
#[cfg(windows)]
pub fn inventory() -> Result<Inventory, NetError> {
    windows::inventory::collect()
}

#[cfg(not(windows))]
pub fn inventory() -> Result<Inventory, NetError> {
    Err(NetError::UnsupportedPlatform)
}

/// MAC адаптера ОС по имени Npcap `\Device\NPF_{GUID}`. `None`, если
/// определить нельзя (в том числе вне Windows).
#[cfg(windows)]
pub fn nic_mac(interface_id: &str) -> Option<[u8; 6]> {
    windows::inventory::nic_mac(interface_id)
}

/// macOS: MAC интерфейса по имени (`getifaddrs`/AF_LINK). `None`, если интерфейса нет
/// или ОС скрыла MAC плейсхолдером `02:00:00:00:00:00` (см. `nic_mac_masked`).
#[cfg(target_os = "macos")]
pub fn nic_mac(interface_id: &str) -> Option<[u8; 6]> {
    macos::ifinfo::nic_mac(interface_id)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn nic_mac(_interface_id: &str) -> Option<[u8; 6]> {
    None
}

/// macOS: `Some(true/false)` существует ли интерфейс (`if_nametoindex`, не зависит от MAC);
/// `None`, если ОС не ответила или платформа не macOS.
#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn iface_exists(interface_id: &str) -> Option<bool> {
    macos::ifinfo::iface_exists(interface_id)
}

#[doc(hidden)]
#[cfg(not(target_os = "macos"))]
pub fn iface_exists(_interface_id: &str) -> Option<bool> {
    None
}

/// macOS: ОС вернула плейсхолдер вместо MAC интерфейса (`nic_mac` тогда `None`).
#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn nic_mac_masked(interface_id: &str) -> bool {
    macos::ifinfo::nic_mac_masked(interface_id)
}

#[doc(hidden)]
#[cfg(not(target_os = "macos"))]
pub fn nic_mac_masked(_interface_id: &str) -> bool {
    false
}

/// Версия ОС (`RtlGetVersion`, ревизия из kernel32.dll при совпадении сборки)
/// для привязки доказательств к сборке Windows; `None` вне Windows.
#[cfg(windows)]
pub fn os_version() -> Option<String> {
    windows::inventory::os_version()
}

/// macOS: `kern.osproductversion (kern.osversion)`, например `27.0.1 (26A434)`.
#[cfg(target_os = "macos")]
pub fn os_version() -> Option<String> {
    macos::os_version()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn os_version() -> Option<String> {
    None
}

/// Снимок собственного процесса для harness. `None` значит «не измерено».
/// Служебный API лабораторного harness (не часть продуктового контракта).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessSample {
    pub handles: Option<u64>,
    pub threads: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub peak_working_set_bytes: Option<u64>,
    pub cpu_user_ms: Option<u64>,
    pub cpu_kernel_ms: Option<u64>,
}

/// Флаги токена процесса (только Windows).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenFlags {
    pub elevated: Option<bool>,
    pub restricted: Option<bool>,
}

/// Измерения процесса: Windows (поддерживаемые API) и macOS (`getrusage`, `proc_pidinfo`);
/// на других ОС пусто (Linux harness читает `/proc` сам).
#[doc(hidden)]
#[cfg(windows)]
pub fn process_sample() -> ProcessSample {
    windows::process::process_sample()
}

#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn process_sample() -> ProcessSample {
    macos::process::process_sample()
}

#[doc(hidden)]
#[cfg(not(any(windows, target_os = "macos")))]
pub fn process_sample() -> ProcessSample {
    ProcessSample::default()
}

#[doc(hidden)]
#[cfg(windows)]
pub fn token_flags() -> TokenFlags {
    windows::process::token_flags()
}

#[doc(hidden)]
#[cfg(not(windows))]
pub fn token_flags() -> TokenFlags {
    TokenFlags::default()
}

/// Идентификатор текущего потока ОС (служебный API harness: проверка потоков движка после join).
#[doc(hidden)]
#[cfg(windows)]
pub fn lab_current_thread_id() -> Option<u64> {
    windows::process::current_thread_id()
}

/// Linux: `/proc/thread-self` указывает на `<pid>/task/<tid>`.
#[doc(hidden)]
#[cfg(target_os = "linux")]
pub fn lab_current_thread_id() -> Option<u64> {
    std::fs::read_link("/proc/thread-self")
        .ok()?
        .file_name()?
        .to_str()?
        .parse()
        .ok()
}

#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn lab_current_thread_id() -> Option<u64> {
    macos::process::current_thread_id()
}

#[doc(hidden)]
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn lab_current_thread_id() -> Option<u64> {
    None
}

/// Идентификаторы всех потоков процесса (`None`, если ОС их не даёт).
#[doc(hidden)]
#[cfg(windows)]
pub fn lab_thread_ids() -> Option<Vec<u64>> {
    windows::process::thread_ids()
}

#[doc(hidden)]
#[cfg(target_os = "linux")]
pub fn lab_thread_ids() -> Option<Vec<u64>> {
    let ids: Vec<u64> = std::fs::read_dir("/proc/self/task")
        .ok()?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    (!ids.is_empty()).then_some(ids)
}

#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn lab_thread_ids() -> Option<Vec<u64>> {
    macos::process::thread_ids()
}

#[doc(hidden)]
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn lab_thread_ids() -> Option<Vec<u64>> {
    None
}

/// Laboratory process primitives (stop-flag signal handler, backlog-0 listener): feature `lab`,
/// enabled only by `rmasscan-lab`, never by a product consumer.
#[cfg(feature = "lab")]
pub mod lab_io;
