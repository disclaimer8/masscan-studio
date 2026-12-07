//! Windows/Npcap: TX/RX половины адаптера поверх владеемых [`PcapHandle`].
//! Весь код здесь безопасный; указатели pcap не покидают `handle`.
//!
//! # Контракт
//! * Два НЕЗАВИСИМЫХ handle на одно устройство: TX (`pcap_sendpacket` и sendqueue) и
//!   RX (только чтение). Каждый принадлежит одному потоку движка.
//! * RX явно nonblocking. Один вызов `recv` ждёт кадр до АБСОЛЮТНОГО дедлайна
//!   `min(timeout, 50 мс, IO_BUDGET = 42 мс)`: 42 мс это решение контролёра по
//!   спайку (запас не менее 7.2 мс над худшим измеренным срывом планировщика);
//!   контракт 50 мс не повышается. Мусор (свои кадры, усечённые кадры)
//!   дедлайн не продлевает. Кадр копируется в буфер вызывающего внутри
//!   `PcapHandle::poll_into` до любого следующего вызова pcap.
//! * TX синхронный и НЕ отменяемый: `pcap_sendpacket` rc 0 → `Sent`, любой
//!   другой rc → `Uncertain` (исход неизвестен, повтора нет, checkpoint
//!   запрещён). Пачка из 2…`TX_BATCH_FRAMES` кадров идёт одним
//!   `pcap_sendqueue_transmit` (`sync = 0`): `Sent` только если драйвер принял
//!   ВСЕ поставленные байты. Любой другой счёт (меньше, больше, 0) делает всю
//!   пачку `Uncertain` без префикса и без повтора: при отвергнутой записи драйвер
//!   возвращает 0, хотя первые кадры уже ушли (спайк), поэтому 0 не значит «ничего
//!   не отправлено». Очередь не переживает вызов (`len == 0` после любого исхода).
//!   Граница бюджета это размер пачки, а не `timeout` (transmit не отменяем):
//!   длительность вызова драйвера измеряется, `tx_over_budget` считает вызовы
//!   дольше `MAX_IO_TIMEOUT`. `WouldBlockUnsent` НЕ выдаётся никогда: драйвер не сообщает
//!   «точно не отправлено», а выводить его из текста `pcap_geterr` запрещено.
//!   rc 0 не доказывает доставку (кадр мог уйти в пустоту при потере линка).
//!   Ошибки проверки ДО отправки (длина кадра) это `IoError`.
//! * Свои TX-кадры: Npcap показывает RX-handle собственные отправленные кадры.
//!   Они отсекаются в драйвере фильтром `not ether src <source_mac>` и,
//!   независимо, программно по MAC источника ДО разбора. Фильтр режет только
//!   кадры с НАШИМ source MAC, поэтому SYN-ACK/RST пира (его MAC) проходят.
//!   Из-за этого `source_mac` обязан отличаться от `next_hop_mac`.
//! * TX handle не копит захваченные кадры: фильтр `ret #0` отбрасывает всё в
//!   драйвере (иначе непрочитанный TX handle заполняет буфер и теряет кадры),
//!   плюс минимальные snaplen и буфер.
//! * Режим promiscuous НЕ включается: ответы приходят на MAC самого NIC. Если
//!   `source_mac` в binding задан отличным от MAC адаптера, ответы без
//!   promiscuous до RX не дойдут (ограничение, а не скрытая настройка).
//! * Health: `ps_drop` RX handle (кумулятивно, чтение не сбрасывает, `u32`
//!   оборачивается) через [`DropCounter`]; ошибка `pcap_stats` это `Err`, а не
//!   `Some(0)`. Область: потери в очереди NPF (паритет с `PACKET_STATISTICS`
//!   Linux). Потери ниже NPF (кольцо драйвера NIC, гипервизор) не видны ни
//!   `ps_drop`, ни `ps_ifdrop` (на Npcap он всегда 0): задокументированное
//!   ограничение.

use std::sync::Arc;
use std::sync::atomic::Ordering::{Relaxed, Release};
use std::time::{Duration, Instant};

use rmasscan_core::probe::AdapterBinding;
use rmasscan_engine::{
    AdapterPair, IoError, MAX_IO_TIMEOUT, Rx, RxHealth, SendStatus, Tx, TxBatch, TxBatchError,
};

use super::ffi::SENDQUEUE_RECORD_HEADER;
use super::handle::{OpenParams, PcapHandle, Polled, SendQueue, resolve_device};
use super::loader::NpcapApi;
use crate::adapter_common::{check_binding as common_check_binding, closed_error, mac_text};
use crate::drop_counter::DropCounter;
use crate::{Counters, NetError, NetStatsHandle, OpenedAdapter, TxMode};

/// Внутренний бюджет одного вызова адаптера (решение контролёра по спайку).
pub(crate) const IO_BUDGET: Duration = Duration::from_millis(42);
/// Ethernet-заголовок без полезной нагрузки.
pub(crate) const MIN_TX_FRAME: usize = 14;
/// Максимум кадра на отправку (MTU 1500 + заголовок + VLAN). SYN-пробы много меньше.
pub(crate) const MAX_TX_FRAME: usize = 1518;

/// Кадров в одном `pcap_sendqueue_transmit`: верхняя граница пачки, потому что
/// transmit синхронен и не отменяем, а вызов обязан уложиться в `IO_BUDGET`.
/// Выбрано спайком (`docs/experiments/2026-10-25-rmasscan-windows-sendqueue-spike.md`):
/// наибольшее n ряда 16/64/256/1024/4096 с p99.9 <= 21 мс и max <= 42 мс в обоих
/// условиях (idle, под потоком мусора) на повторах. n = 64: p99.9 и max <= 6.27 мс;
/// n = 256 провалил 2 из 6 ячеек (p99.9 21.93 и 21.04 мс), n >= 1024 проваливает всегда.
pub(crate) const TX_BATCH_FRAMES: usize = 64;
/// Байты очереди: `TX_BATCH_FRAMES` записей максимального размера, поэтому
/// `pcap_sendqueue_queue` не может вернуть -1 на допустимой пачке.
#[allow(
    clippy::cast_possible_truncation,
    reason = "64 records of 16 + 1518 bytes; the assert proves that the total fits u32"
)]
pub(crate) const TX_QUEUE_BYTES: u32 = {
    let bytes = TX_BATCH_FRAMES * (SENDQUEUE_RECORD_HEADER + MAX_TX_FRAME);
    assert!(bytes <= 0xFFFF_FFFF);
    bytes as u32
};

const RX_SNAPLEN: i32 = 2048;
const RX_BUFFER_BYTES: i32 = 4 << 20;
const TX_SNAPLEN: i32 = 64;
const TX_BUFFER_BYTES: i32 = 65_536;
/// До этого остатка спим по 1 мс, затем отдаём квант (`yield_now`): так
/// измерен спайк (Hybrid), без активного кручения на всём дедлайне.
const SPIN_BELOW: Duration = Duration::from_millis(3);

fn publish_drops(counters: &Counters, total: u64) {
    counters.kernel_drops.store(total, Relaxed);
    counters.kernel_drops_known.store(true, Release);
}

/// Исход пачки из `n` кадров по числу байт, принятых `pcap_sendqueue_transmit`.
/// Только `bytes_sent == queued` означает «принято всё». Любое другое число
/// (меньше, больше, 0) даёт `sent: 0, rest: Uncertain`: спайк показал, что при
/// отвергнутой записи драйвер возвращает 0, хотя первые k кадров уже дошли до
/// пира, поэтому `bytes_sent == 0` НЕ значит «ничего не отправлено», а префикс
/// по числу байт не учитывается. Остаток не повторяется.
pub(crate) fn batch_outcome(n: usize, queued: u32, bytes_sent: u32) -> TxBatch {
    if bytes_sent == queued {
        TxBatch {
            sent: n,
            rest: SendStatus::Sent,
        }
    } else {
        TxBatch {
            sent: 0,
            rest: SendStatus::Uncertain,
        }
    }
}

/// TX-половина. Порядок полей важен: поля уничтожаются в порядке объявления,
/// поэтому очередь освобождается раньше `pcap_close` handle, а DLL выгружается
/// последней (`Arc<NpcapApi>` внутри обоих).
pub(crate) struct TxHalf {
    queue: SendQueue,
    handle: PcapHandle,
    counters: Arc<Counters>,
}

impl TxHalf {
    pub(crate) fn new(handle: PcapHandle, queue: SendQueue, counters: Arc<Counters>) -> Self {
        Self {
            queue,
            handle,
            counters,
        }
    }

    /// Длительность вызова в счётчик бюджета.
    fn note_duration(&self, dur: Duration) {
        if dur > MAX_IO_TIMEOUT {
            Counters::bump(&self.counters.tx_over_budget);
        }
    }

    fn check_len(&self, frame: &[u8]) -> Result<(), IoError> {
        if (MIN_TX_FRAME..=MAX_TX_FRAME).contains(&frame.len()) {
            return Ok(());
        }
        Counters::bump(&self.counters.tx_errors);
        Err(IoError::new(format!(
            "frame length {} is outside {MIN_TX_FRAME}..={MAX_TX_FRAME}; nothing was sent",
            frame.len()
        )))
    }

    /// Кадр, длина которого уже проверена (`check_len`): ровно один синхронный вызов, без повторов; `timeout` не
    /// применим: pcap_sendpacket нельзя отменить (граница измерена в спайке).
    fn send_checked(&mut self, frame: &[u8]) -> SendStatus {
        let t = Instant::now();
        let sent = self.handle.send_raw(frame).is_ok();
        self.note_duration(t.elapsed());
        if sent {
            Counters::bump(&self.counters.tx_sent);
            SendStatus::Sent
        } else {
            Counters::bump(&self.counters.tx_uncertain);
            SendStatus::Uncertain
        }
    }
}

impl Tx for TxHalf {
    fn send(&mut self, frame: &[u8], _timeout: Duration) -> Result<SendStatus, IoError> {
        // Проверка ДО вызова драйвера: кадр не уходит, исход известен.
        self.check_len(frame)?;
        Ok(self.send_checked(frame))
    }

    fn max_batch(&self) -> usize {
        TX_BATCH_FRAMES
    }

    fn send_batch(
        &mut self,
        frames: &[&[u8]],
        _timeout: Duration,
    ) -> Result<TxBatch, TxBatchError> {
        if frames.is_empty() {
            return Err(IoError::new("send_batch called with no frames; nothing was sent").into());
        }
        if frames.len() > TX_BATCH_FRAMES {
            return Err(IoError::new(format!(
                "send_batch called with {} frames, more than {TX_BATCH_FRAMES}; nothing was sent",
                frames.len()
            ))
            .into());
        }
        // Все длины проверяются ДО постановки первого кадра.
        for frame in frames {
            self.check_len(frame)?;
        }
        if let [one] = frames {
            // Один кадр: принятый путь `pcap_sendpacket`, очередь не нужна; длина уже проверена выше.
            let rest = self.send_checked(one);
            return Ok(TxBatch {
                sent: usize::from(rest == SendStatus::Sent),
                rest,
            });
        }
        let n = frames.len();
        self.queue.clear();
        for frame in frames {
            if self.queue.push(frame).is_err() {
                self.queue.clear();
                Counters::bump(&self.counters.tx_errors);
                return Err(IoError::new(
                    "sendqueue refused a frame that fits the allocated queue; nothing was sent",
                )
                .into());
            }
        }
        // Один синхронный неотменяемый вызов, `sync = 0`, без повтора остатка.
        let queued = self.queue.queued_bytes();
        let t = Instant::now();
        let bytes = self.handle.transmit_raw(&mut self.queue, false);
        let dur = t.elapsed();
        Counters::bump(&self.counters.tx_batches);
        self.counters
            .tx_batch_max
            .fetch_max(u64::try_from(n).unwrap_or(u64::MAX), Relaxed);
        self.note_duration(dur);
        let out = batch_outcome(n, queued, bytes);
        // Очередь не переживает вызов, в любом исходе.
        self.queue.clear();
        self.counters
            .tx_sent
            .fetch_add(u64::try_from(out.sent).unwrap_or(u64::MAX), Relaxed);
        self.counters
            .tx_uncertain
            .fetch_add(u64::try_from(n - out.sent).unwrap_or(u64::MAX), Relaxed);
        Ok(out)
    }
}

/// RX-половина.
pub(crate) struct RxHalf {
    handle: Option<PcapHandle>,
    own_mac: [u8; 6],
    counters: Arc<Counters>,
    drops: DropCounter,
}

impl RxHalf {
    pub(crate) fn new(
        handle: PcapHandle,
        own_mac: [u8; 6],
        counters: Arc<Counters>,
        baseline_drop: u32,
    ) -> Self {
        Self {
            handle: Some(handle),
            own_mac,
            counters,
            drops: DropCounter::new(baseline_drop),
        }
    }

    /// Пауза до следующего опроса: сон 1 мс, пока остаток больше порога.
    fn wait(deadline: Instant) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left > SPIN_BELOW {
            std::thread::sleep(Duration::from_millis(1));
        } else {
            std::thread::yield_now();
        }
    }

    /// Фатальная ошибка: итог потерь фиксируется, handle закрывается.
    fn fatal(&mut self, msg: String) -> IoError {
        Counters::bump(&self.counters.rx_errors);
        self.flush_drops();
        self.handle = None;
        IoError::new(msg)
    }

    /// Фоновое обновление снимка; ошибку не скрывает навсегда (достоверность
    /// проверяет `health`, который возвращает её вызывающему).
    fn flush_drops(&mut self) {
        if let Some(h) = self.handle.as_mut()
            && let Ok(st) = h.stats_raw()
        {
            publish_drops(&self.counters, self.drops.update(st.ps_drop));
        }
    }
}

impl Rx for RxHalf {
    fn recv(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<Option<usize>, IoError> {
        let deadline = Instant::now() + timeout.min(MAX_IO_TIMEOUT).min(IO_BUDGET);
        loop {
            let Some(h) = self.handle.as_mut() else {
                return Err(closed_error());
            };
            match h.poll_into(buffer) {
                Polled::Frame(n) => {
                    // Свой кадр отсекается ДО дорогого разбора движком.
                    if n >= 12 && buffer[6..12] == self.own_mac {
                        Counters::bump(&self.counters.rx_outgoing);
                    } else {
                        Counters::bump(&self.counters.rx_packets);
                        return Ok(Some(n));
                    }
                }
                Polled::Truncated => Counters::bump(&self.counters.rx_truncated),
                Polled::Empty => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    Self::wait(deadline);
                    continue;
                }
                Polled::Error(rc) => {
                    let text = h.last_error();
                    return Err(self.fatal(format!("pcap_next_ex failed (code {rc}): {text}")));
                }
                Polled::Eof => {
                    return Err(self.fatal("pcap_next_ex reported EOF on a live capture".into()));
                }
                Polled::Malformed(why) => return Err(self.fatal(why.into())),
            }
            // Мусор не продлевает вызов.
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    fn health(&mut self, _timeout: Duration) -> Result<RxHealth, IoError> {
        let Some(h) = self.handle.as_mut() else {
            return Err(closed_error());
        };
        // Один быстрый вызов (спайк: не более 1.3 мс). Ошибка это Err.
        match h.stats_raw() {
            Ok(st) => {
                let total = self.drops.update(st.ps_drop);
                publish_drops(&self.counters, total);
                Ok(RxHealth {
                    kernel_drops: Some(total),
                })
            }
            Err(rc) => Err(IoError::new(format!(
                "pcap_stats failed (code {rc}): {}",
                h.last_error()
            ))),
        }
    }
}

impl Drop for RxHalf {
    fn drop(&mut self) {
        // Итог остаётся в общих счётчиках после закрытия handle.
        self.flush_drops();
    }
}

/// Проверка binding без обращения к Npcap (общая с macOS, имя адаптера вставляется в текст отказа).
pub(crate) fn check_binding(binding: &AdapterBinding) -> Result<(), NetError> {
    common_check_binding(binding, "Windows Npcap adapter")
}

/// Открывает пару TX/RX на `api`. При любой ошибке уже открытые handle
/// закрываются (Drop) раньше, чем отпускается библиотека.
pub(crate) fn open_with(
    api: &Arc<NpcapApi>,
    binding: &AdapterBinding,
) -> Result<OpenedAdapter, NetError> {
    check_binding(binding)?;
    let device = resolve_device(api, &binding.interface_id)?;

    let mut tx = PcapHandle::open_ethernet(
        api,
        &device,
        OpenParams {
            snaplen: TX_SNAPLEN,
            promisc: false,
            timeout_ms: 1,
            immediate: true,
            buffer_bytes: TX_BUFFER_BYTES,
        },
    )?;
    tx.set_drop_all_filter()?;
    // Очередь выделяется один раз, после TX handle и до RX. При ошибке дальше
    // `queue` уничтожается раньше `tx` (обратный порядок объявления).
    let queue = SendQueue::alloc(api, TX_QUEUE_BYTES)?;

    let mut rx = PcapHandle::open_ethernet(
        api,
        &device,
        OpenParams {
            snaplen: RX_SNAPLEN,
            promisc: false,
            timeout_ms: 1,
            immediate: true,
            buffer_bytes: RX_BUFFER_BYTES,
        },
    )?;
    rx.set_nonblock(true)?;
    // Один текст на всё, кроме `Ok(true)`: и «всё ещё блокирующий», и ошибка `pcap_getnonblock`.
    if rx.get_nonblock() != Ok(true) {
        return Err(NetError::System(
            "pcap_setnonblock did not take effect on the RX handle".into(),
        ));
    }
    let expr = format!("not ether src {}", mac_text(&binding.source_mac));
    let mut filter = rx.compile(&expr)?;
    rx.set_filter(&mut filter)?;
    drop(filter); // библиотека скопировала программу
    // Базовое значение попытки: handle новый, но берём измерение, а не 0.
    let baseline = rx.stats_raw().map_err(|rc| {
        NetError::System(format!(
            "pcap_stats failed on the new RX handle (code {rc}): {}",
            rx.last_error()
        ))
    })?;

    let counters = Arc::new(Counters::default());
    Ok(OpenedAdapter {
        io: AdapterPair {
            tx: Box::new(TxHalf::new(tx, queue, Arc::clone(&counters))),
            rx: Box::new(RxHalf::new(
                rx,
                binding.source_mac,
                Arc::clone(&counters),
                baseline.ps_drop,
            )),
        },
        stats: NetStatsHandle::new(counters),
        tx_mode: TxMode::SendQueue {
            max_batch: TX_BATCH_FRAMES,
        },
    })
}

/// Открывает адаптер на настоящем Npcap.
#[cfg(windows)]
pub(crate) fn open(binding: &AdapterBinding) -> Result<OpenedAdapter, NetError> {
    check_binding(binding)?;
    let api = NpcapApi::load()?;
    open_with(&api, binding)
}
