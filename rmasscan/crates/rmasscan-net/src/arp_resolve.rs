//! Синхронный ARP-резолвер следующего хопа над швами `Tx`/`Rx` (C `stack_arp_resolve`,
//! `stack-arpv4.c`; тексты отказов C `main-initadapter.c:196–198`). Безопасный модуль без ОС: время только
//! через инжектированные [`Clock`], тесты на `FakeAdapter` + `ManualClock`.
//!
//! Единственный передаваемый кадр: `encode_request(my_mac, my_ip, target)` (60 байт, broadcast). Ответом считается
//! только то, что принимает `PendingResolve::offer`. `Rx::health` не вызывается: потери в фазе ARP на результат
//! скана не влияют.
#![forbid(unsafe_code)]

use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use rmasscan_core::arp::PendingResolve;
use rmasscan_core::packet::LinkType;
use rmasscan_core::probe::AdapterBinding;
use rmasscan_core::throttle::Clock;
use rmasscan_engine::engine::MAX_IO_TIMEOUT;
use rmasscan_engine::{AdapterPair, IoError, SendStatus};

use crate::discover::ROUTER_HINTS;

/// Интервал запросов (C: раз в секунду).
pub const ARP_INTERVAL: Duration = Duration::from_secs(1);
/// Общий срок ожидания ответа (C: 10 секунд): запросы в t = 0..9 с, отказ в 10 с.
pub const ARP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPolicy {
    /// Must be at least one microsecond and fit the clock's u64 microsecond range.
    pub interval: Duration,
    /// Must fit the clock range including the absolute start timestamp.
    pub timeout: Duration,
}

impl Default for ArpPolicy {
    fn default() -> Self {
        Self {
            interval: ARP_INTERVAL,
            timeout: ARP_TIMEOUT,
        }
    }
}

/// Кого разрешаем; влияет только на текст отказа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextHopKind {
    Router,
    Target,
}

impl fmt::Display for NextHopKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Router => "router",
            Self::Target => "next hop (target)",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpReport {
    pub mac: [u8; 6],
    pub requests_sent: u32,
    pub elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArpResolveError {
    InvalidPolicy(&'static str),
    Timeout {
        ifname: String,
        target: Ipv4Addr,
        kind: NextHopKind,
        requests_sent: u32,
    },
    Io(IoError),
    Uncertain,
}

impl fmt::Display for ArpResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => write!(f, "FAIL: invalid ARP policy: {reason}"),
            Self::Timeout {
                ifname,
                target,
                kind,
                ..
            } => write!(
                f,
                "FAIL: ARP timed-out resolving MAC address for {kind} {ifname}: \"{target}\"{ROUTER_HINTS}"
            ),
            Self::Io(e) => write!(
                f,
                "FAIL: ARP I/O error: {}\n    [hint] try \"--router-mac 66-55-44-33-22-11\" instead to bypass ARP",
                e.message
            ),
            Self::Uncertain => f.write_str(
                "FAIL: ARP request may or may not have been sent (adapter state unknown)\n    [hint] try \"--router-mac 66-55-44-33-22-11\" instead to bypass ARP",
            ),
        }
    }
}

impl std::error::Error for ArpResolveError {}

/// Broadcast next hop для короткоживущего адаптера фазы ARP (`check_binding` macOS/Windows требует unicast
/// source, отличный от next hop).
pub fn arp_binding(
    device_id: &str,
    source_ipv4: Ipv4Addr,
    source_mac: [u8; 6],
    source_ports: (u16, u16),
) -> AdapterBinding {
    AdapterBinding {
        interface_id: device_id.to_string(),
        link_type: LinkType::Ethernet,
        source_ipv4: u32::from(source_ipv4),
        source_mac,
        next_hop_mac: [0xff; 6],
        source_ports,
    }
}

fn micros(d: Duration) -> Option<u64> {
    u64::try_from(d.as_micros()).ok()
}

/// Разрешает MAC следующего хопа ARP-запросами раз в `policy.interval` до `policy.timeout`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_next_hop(
    io: &mut AdapterPair,
    ifname: &str,
    my_mac: [u8; 6],
    my_ip: Ipv4Addr,
    target: Ipv4Addr,
    kind: NextHopKind,
    policy: &ArpPolicy,
    clock: &dyn Clock,
) -> Result<ArpReport, ArpResolveError> {
    match resolve_next_hop_until(
        io,
        ifname,
        my_mac,
        my_ip,
        target,
        kind,
        policy,
        clock,
        &mut || false,
    )? {
        Some(report) => Ok(report),
        // Недостижимо: `interrupted` всегда `false`. Отказ, а не паника, если это когда-нибудь изменится.
        None => Err(ArpResolveError::Uncertain),
    }
}

/// [`resolve_next_hop`] с прерыванием (Р18; C `main.c:1131–1154`: Ctrl-C останавливает скан, а не ждёт отказа ARP).
/// `interrupted` опрашивается перед каждой отправкой и перед каждым ожиданием ответа (срез не длиннее
/// `MAX_IO_TIMEOUT`); `true` даёт `Ok(None)` без новых кадров и без ожидания остатка `policy.timeout`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_next_hop_until(
    io: &mut AdapterPair,
    ifname: &str,
    my_mac: [u8; 6],
    my_ip: Ipv4Addr,
    target: Ipv4Addr,
    kind: NextHopKind,
    policy: &ArpPolicy,
    clock: &dyn Clock,
    interrupted: &mut dyn FnMut() -> bool,
) -> Result<Option<ArpReport>, ArpResolveError> {
    resolve_next_hop_until_vlan(
        io,
        ifname,
        my_mac,
        my_ip,
        target,
        kind,
        policy,
        clock,
        None,
        interrupted,
    )
}

/// [`resolve_next_hop_until`] с тегом 802.1Q на запросах, когда `vlan_id` задан
/// (`stack_arp_resolve` с `adapter->vlan_id`, stack-arpv4.c:144-152).
#[allow(clippy::too_many_arguments)]
pub fn resolve_next_hop_until_vlan(
    io: &mut AdapterPair,
    ifname: &str,
    my_mac: [u8; 6],
    my_ip: Ipv4Addr,
    target: Ipv4Addr,
    kind: NextHopKind,
    policy: &ArpPolicy,
    clock: &dyn Clock,
    vlan_id: Option<u32>,
    interrupted: &mut dyn FnMut() -> bool,
) -> Result<Option<ArpReport>, ArpResolveError> {
    let interval_us =
        micros(policy.interval)
            .filter(|&us| us != 0)
            .ok_or(ArpResolveError::InvalidPolicy(
                "interval must fit u64 microseconds and be at least one microsecond",
            ))?;
    let timeout_us = micros(policy.timeout).ok_or(ArpResolveError::InvalidPolicy(
        "timeout must fit u64 microseconds",
    ))?;
    let t0 = clock.now_micros();
    let deadline = t0
        .checked_add(timeout_us)
        .ok_or(ArpResolveError::InvalidPolicy(
            "absolute deadline exceeds the clock range",
        ))?;
    let mut pending =
        PendingResolve::new_vlan(my_mac, u32::from(my_ip), u32::from(target), vlan_id);
    let frame = pending.request_frame();
    let max_io_us = u64::try_from(MAX_IO_TIMEOUT.as_micros()).unwrap_or(u64::MAX);
    let mut next_send = t0;
    let mut requests_sent = 0u32;
    let mut buf = [0u8; 2048];
    loop {
        if interrupted() {
            return Ok(None);
        }
        let now = clock.now_micros();
        let elapsed = now.saturating_sub(t0);
        if elapsed >= timeout_us {
            return Err(ArpResolveError::Timeout {
                ifname: ifname.to_string(),
                target,
                kind,
                requests_sent,
            });
        }
        if now >= next_send {
            match io
                .tx
                .send(&frame, MAX_IO_TIMEOUT)
                .map_err(ArpResolveError::Io)?
            {
                SendStatus::Sent => {
                    requests_sent += 1;
                    // No further request is needed at or beyond the deadline.
                    next_send = next_send.saturating_add(interval_us).min(deadline);
                }
                SendStatus::WouldBlockUnsent => {
                    clock.sleep_micros(1000.min(deadline.saturating_sub(clock.now_micros())));
                    continue;
                }
                SendStatus::Uncertain => return Err(ArpResolveError::Uncertain),
            }
        }
        let now = clock.now_micros();
        let until_send = next_send.saturating_sub(now);
        let until_end = deadline.saturating_sub(now);
        let wait = max_io_us.min(until_send).min(until_end);
        let got = io
            .rx
            .recv(&mut buf, Duration::from_micros(wait))
            .map_err(ArpResolveError::Io)?;
        if let Some(n) = got
            && let Some(mac) = pending.offer(&buf[..n])
        {
            return Ok(Some(ArpReport {
                mac,
                requests_sent,
                elapsed: Duration::from_micros(clock.now_micros().saturating_sub(t0)),
            }));
        }
    }
}

#[cfg(test)]
#[path = "arp_resolve_tests.rs"]
mod arp_resolve_tests;
