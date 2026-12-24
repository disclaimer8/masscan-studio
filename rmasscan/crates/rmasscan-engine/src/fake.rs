//! Фиктивный адаптер в памяти для тестов: записывает отправленные кадры и
//! выдаёт заранее заданные ответы, ошибки, задержки и дубли. Сокетов и сетевого
//! API здесь нет. Детерминированные часы: [`ManualClock`].

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rmasscan_core::throttle::Clock;

use crate::io::{AdapterPair, IoError, Rx, RxHealth, SendStatus, Tx, TxBatch, TxBatchError};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Детерминированные часы. Время двигают только `advance`, `sleep_micros`
/// (режим по умолчанию: сон мгновенно продвигает время) и фиктивный Rx на
/// простое. В режиме `hold` сон НЕ продвигает время и спит реально по 1 мс:
/// так тест удерживает поток внутри ожидания throttle, пока не выставит отмену.
#[derive(Debug)]
pub struct ManualClock {
    micros: AtomicU64,
    hold: AtomicBool,
    sleeps: AtomicU64,
}

impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            micros: AtomicU64::new(1_000_000),
            hold: AtomicBool::new(false),
            sleeps: AtomicU64::new(0),
        })
    }

    pub fn advance_micros(&self, us: u64) {
        self.micros.fetch_add(us, Ordering::AcqRel);
    }

    pub fn advance(&self, d: Duration) {
        self.advance_micros(d.as_micros() as u64);
    }

    pub fn set_hold(&self, hold: bool) {
        self.hold.store(hold, Ordering::Release);
    }

    /// Сколько раз кто-то вызвал `sleep_micros`.
    pub fn sleep_calls(&self) -> u64 {
        self.sleeps.load(Ordering::Acquire)
    }
}

impl Clock for ManualClock {
    fn now_micros(&self) -> u64 {
        self.micros.load(Ordering::Acquire)
    }

    fn sleep_micros(&self, us: u64) {
        self.sleeps.fetch_add(1, Ordering::AcqRel);
        if self.hold.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        } else {
            self.advance_micros(us);
            std::thread::yield_now();
        }
    }
}

/// Шаг сценария отправки (по умолчанию `Sent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxStep {
    Sent,
    WouldBlockUnsent,
    Uncertain,
    Fail(String),
    /// Сон по часам адаптера, затем `Sent`.
    DelayThenSent(u64),
}

/// Шаг сценария пачки (по умолчанию, когда сценарий пуст, пачка уходит по одному
/// кадру через `send` и сценарий `TxStep`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchStep {
    /// Вся пачка принята.
    All,
    /// Принят префикс из `sent` кадров, остаток описан `rest`.
    Prefix {
        sent: usize,
        rest: SendStatus,
    },
    /// Принят префикс из `sent` кадров, затем фатальная ошибка на кадре `sent`.
    PrefixFail {
        sent: usize,
        message: String,
    },
    Fail(String),
}

/// Шаг сценария приёма. Пустая очередь = таймаут (`Ok(None)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RxStep {
    Frame(Vec<u8>),
    Fail(String),
    /// Столько таймаутов подряд.
    Idle(u32),
}

/// Ответ фиктивного `Rx::health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthStep {
    /// Успешное измерение: кумулятивное число потерь.
    Drops(u64),
    /// Измерить нельзя (`kernel_drops: None`).
    Unavailable,
    /// Ошибка запроса статистики.
    Fail(String),
}

type Responder = Box<dyn FnMut(&[u8]) -> Vec<Vec<u8>> + Send>;
type SendHook = Arc<dyn Fn(usize) + Send + Sync>;

struct State {
    tx_script: VecDeque<TxStep>,
    rx: VecDeque<RxStep>,
    sent: Vec<Vec<u8>>,
    uncertain: Vec<Vec<u8>>,
    would_block: u64,
    send_calls: u64,
    batch_script: VecDeque<BatchStep>,
    max_batch: usize,
    batch_calls: u64,
    batch_sizes: Vec<usize>,
    responder: Option<Responder>,
    hook: Option<SendHook>,
    /// Разовые ответы health; после их исчерпания действует `health`.
    health_script: VecDeque<HealthStep>,
    /// Постоянный ответ health (по умолчанию успешный ноль).
    health: Option<HealthStep>,
    health_calls: u64,
    /// Когда сценарий отправки исчерпан, отвечать `WouldBlockUnsent` вместо `Sent`.
    would_block_forever: bool,
}

/// Фиктивный адаптер. Клонирование даёт второй вид на то же состояние (для
/// теста), handles Tx/Rx берутся через [`FakeAdapter::pair`].
#[derive(Clone)]
pub struct FakeAdapter {
    st: Arc<Mutex<State>>,
    clock: Option<Arc<ManualClock>>,
    alive: Arc<AtomicUsize>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            tx_script: VecDeque::new(),
            rx: VecDeque::new(),
            sent: Vec::new(),
            uncertain: Vec::new(),
            would_block: 0,
            send_calls: 0,
            batch_script: VecDeque::new(),
            max_batch: 1,
            batch_calls: 0,
            batch_sizes: Vec::new(),
            responder: None,
            hook: None,
            health_script: VecDeque::new(),
            health: None,
            health_calls: 0,
            would_block_forever: false,
        }
    }
}

impl Default for FakeAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeAdapter {
    pub fn new() -> Self {
        Self {
            st: Arc::new(Mutex::new(State::default())),
            clock: None,
            alive: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Подключает часы: пустой приём продвигает их на таймаут, задержки
    /// отправки спят по ним.
    pub fn with_clock(mut self, clock: Arc<ManualClock>) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn script_tx(&self, steps: impl IntoIterator<Item = TxStep>) {
        lock(&self.st).tx_script.extend(steps);
    }

    /// Разовые шаги `send_batch`; после их исчерпания пачка идёт по кадрам
    /// через `send` (см. [`BatchStep`]).
    pub fn script_batch(&self, steps: impl IntoIterator<Item = BatchStep>) {
        lock(&self.st).batch_script.extend(steps);
    }

    /// Что вернёт `Tx::max_batch` (по умолчанию 1, не меньше 1).
    pub fn set_max_batch(&self, n: usize) {
        lock(&self.st).max_batch = n.max(1);
    }

    /// Сколько раз вызвали `send_batch`.
    pub fn batch_calls(&self) -> u64 {
        lock(&self.st).batch_calls
    }

    /// Размеры предложенных пачек, по порядку вызовов.
    pub fn batch_sizes(&self) -> Vec<usize> {
        lock(&self.st).batch_sizes.clone()
    }

    /// После исчерпания сценария `send` постоянно отвечает `WouldBlockUnsent`
    /// (моделирует бесконечный backpressure).
    pub fn set_would_block_forever(&self, on: bool) {
        lock(&self.st).would_block_forever = on;
    }

    pub fn push_rx(&self, step: RxStep) {
        lock(&self.st).rx.push_back(step);
    }

    pub fn push_frame(&self, frame: Vec<u8>) {
        self.push_rx(RxStep::Frame(frame));
    }

    /// Сколько шагов приёма (кадров, сбоев, серий таймаутов) ещё ждут `Rx::recv`.
    pub fn rx_pending(&self) -> usize {
        lock(&self.st).rx.len()
    }

    /// Один и тот же кадр `n` раз (дубли).
    pub fn push_frame_n(&self, frame: &[u8], n: usize) {
        let mut st = lock(&self.st);
        for _ in 0..n {
            st.rx.push_back(RxStep::Frame(frame.to_vec()));
        }
    }

    /// Реактивный ответчик: на каждый УСПЕШНО отправленный кадр возвращает
    /// кадры, которые Rx выдаст следом.
    pub fn set_responder(&self, f: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static) {
        lock(&self.st).responder = Some(Box::new(f));
    }

    /// Хук после каждой успешной отправки (аргумент: сколько кадров ушло).
    /// Вызывается в потоке TX вне блокировок адаптера, внутри `send`.
    pub fn set_send_hook(&self, f: impl Fn(usize) + Send + Sync + 'static) {
        lock(&self.st).hook = Some(Arc::new(f));
    }

    /// Постоянный ответ `Rx::health` (по умолчанию: успешный `Drops(0)`).
    pub fn set_health(&self, step: HealthStep) {
        lock(&self.st).health = Some(step);
    }

    /// Разовые ответы `Rx::health`; после них действует [`Self::set_health`].
    pub fn script_health(&self, steps: impl IntoIterator<Item = HealthStep>) {
        lock(&self.st).health_script.extend(steps);
    }

    /// Сколько раз вызывали `Rx::health`.
    pub fn health_calls(&self) -> u64 {
        lock(&self.st).health_calls
    }

    /// Кадры со статусом `Sent`, по порядку.
    pub fn sent_frames(&self) -> Vec<Vec<u8>> {
        lock(&self.st).sent.clone()
    }

    pub fn sent_count(&self) -> usize {
        lock(&self.st).sent.len()
    }

    pub fn uncertain_frames(&self) -> Vec<Vec<u8>> {
        lock(&self.st).uncertain.clone()
    }

    pub fn would_block_count(&self) -> u64 {
        lock(&self.st).would_block
    }

    /// Все вызовы `send`, включая неуспешные.
    pub fn send_calls(&self) -> u64 {
        lock(&self.st).send_calls
    }

    /// Сколько выданных handle ещё не уничтожено (проверка join/освобождения).
    pub fn alive_handles(&self) -> usize {
        self.alive.load(Ordering::Acquire)
    }

    /// Выдаёт новую пару handle (каждый для своего потока).
    pub fn pair(&self) -> AdapterPair {
        self.alive.fetch_add(2, Ordering::AcqRel);
        AdapterPair {
            tx: Box::new(FakeTx {
                a: self.clone(),
                _live: Live(self.alive.clone()),
            }),
            rx: Box::new(FakeRx {
                a: self.clone(),
                _live: Live(self.alive.clone()),
            }),
        }
    }
}

struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct FakeTx {
    a: FakeAdapter,
    _live: Live,
}

impl Tx for FakeTx {
    fn send(&mut self, frame: &[u8], _timeout: Duration) -> Result<SendStatus, IoError> {
        let step = {
            let mut st = lock(&self.a.st);
            st.send_calls += 1;
            let default = if st.would_block_forever {
                TxStep::WouldBlockUnsent
            } else {
                TxStep::Sent
            };
            st.tx_script.pop_front().unwrap_or(default)
        };
        match step {
            TxStep::Sent => {}
            TxStep::DelayThenSent(us) => {
                if let Some(c) = &self.a.clock {
                    c.sleep_micros(us);
                }
            }
            TxStep::WouldBlockUnsent => {
                lock(&self.a.st).would_block += 1;
                return Ok(SendStatus::WouldBlockUnsent);
            }
            TxStep::Uncertain => {
                lock(&self.a.st).uncertain.push(frame.to_vec());
                return Ok(SendStatus::Uncertain);
            }
            TxStep::Fail(m) => return Err(IoError::new(m)),
        }
        self.record_sent(frame);
        Ok(SendStatus::Sent)
    }

    fn max_batch(&self) -> usize {
        lock(&self.a.st).max_batch
    }

    fn send_batch(&mut self, frames: &[&[u8]], timeout: Duration) -> Result<TxBatch, TxBatchError> {
        let step = {
            let mut st = lock(&self.a.st);
            st.batch_calls += 1;
            st.batch_sizes.push(frames.len());
            st.batch_script.pop_front()
        };
        let (sent, rest) = match step {
            None => {
                // Сценария пачки нет: по кадрам через `send`, как по умолчанию.
                for (i, frame) in frames.iter().enumerate() {
                    let status = match self.send(frame, timeout) {
                        Ok(status) => status,
                        Err(error) => return Err(TxBatchError::new(i, error)),
                    };
                    if status != SendStatus::Sent {
                        return Ok(TxBatch {
                            sent: i,
                            rest: status,
                        });
                    }
                }
                return Ok(TxBatch {
                    sent: frames.len(),
                    rest: SendStatus::Sent,
                });
            }
            Some(BatchStep::All) => (frames.len(), SendStatus::Sent),
            Some(BatchStep::Prefix { sent, rest }) => (sent, rest),
            Some(BatchStep::PrefixFail { sent, message }) => {
                for frame in frames.iter().take(sent) {
                    self.record_sent(frame);
                }
                return Err(TxBatchError::new(sent, IoError::new(message)));
            }
            Some(BatchStep::Fail(m)) => return Err(IoError::new(m).into()),
        };
        for frame in frames.iter().take(sent) {
            self.record_sent(frame);
        }
        match (rest, frames.get(sent)) {
            (SendStatus::WouldBlockUnsent, _) => lock(&self.a.st).would_block += 1,
            (SendStatus::Uncertain, Some(frame)) => lock(&self.a.st).uncertain.push(frame.to_vec()),
            _ => {}
        }
        Ok(TxBatch { sent, rest })
    }
}

impl FakeTx {
    /// Записывает принятый кадр, отдаёт его ответчику и вызывает хук.
    fn record_sent(&self, frame: &[u8]) {
        let (count, hook) = {
            let mut st = lock(&self.a.st);
            st.sent.push(frame.to_vec());
            if let Some(r) = st.responder.as_mut() {
                let replies = r(frame);
                st.rx.extend(replies.into_iter().map(RxStep::Frame));
            }
            (st.sent.len(), st.hook.clone())
        };
        if let Some(h) = hook {
            h(count);
        }
    }
}

struct FakeRx {
    a: FakeAdapter,
    _live: Live,
}

impl FakeRx {
    fn idle(&self, timeout: Duration) {
        if let Some(c) = &self.a.clock {
            c.advance(timeout);
        }
        std::thread::sleep(Duration::from_micros(100));
    }
}

impl Rx for FakeRx {
    fn recv(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<Option<usize>, IoError> {
        let step = lock(&self.a.st).rx.pop_front();
        match step {
            Some(RxStep::Frame(f)) => {
                let n = f.len().min(buffer.len());
                buffer[..n].copy_from_slice(&f[..n]);
                Ok(Some(n))
            }
            Some(RxStep::Fail(m)) => Err(IoError::new(m)),
            Some(RxStep::Idle(k)) => {
                if k > 1 {
                    lock(&self.a.st).rx.push_front(RxStep::Idle(k - 1));
                }
                self.idle(timeout);
                Ok(None)
            }
            None => {
                self.idle(timeout);
                Ok(None)
            }
        }
    }

    fn health(&mut self, _timeout: Duration) -> Result<RxHealth, IoError> {
        let step = {
            let mut st = lock(&self.a.st);
            st.health_calls += 1;
            st.health_script
                .pop_front()
                .or_else(|| st.health.clone())
                // Явное решение фейка: без сценария приём считается чистым.
                .unwrap_or(HealthStep::Drops(0))
        };
        match step {
            HealthStep::Drops(n) => Ok(RxHealth {
                kernel_drops: Some(n),
            }),
            HealthStep::Unavailable => Ok(RxHealth { kernel_drops: None }),
            HealthStep::Fail(m) => Err(IoError::new(m)),
        }
    }
}

// ---------------------------------------------------------- frame helper ---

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

/// Строит корректный ответ (Ethernet/IPv4/TCP, верные суммы) на наш SYN-кадр:
/// `flags` 0x12 даёт SYN-ACK, 0x04 даёт RST. ack = seqno + 1, как у
/// настоящего хоста, поэтому проходит проверку cookie. `None`, если вход не
/// похож на наш Ethernet SYN.
pub fn reply_to_syn(syn: &[u8], flags: u8) -> Option<Vec<u8>> {
    if syn.len() < 14 + 20 + 20 || syn[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &syn[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let tcp = ip.get(ihl..ihl + 20)?;
    let (src, dst) = (&ip[12..16], &ip[16..20]);
    let seq = u32::from_be_bytes(tcp[4..8].try_into().ok()?);

    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&tcp[2..4]); // sport = их dport
    t[2..4].copy_from_slice(&tcp[0..2]);
    t[4..8].copy_from_slice(&0x0bad_f00du32.to_be_bytes());
    t[8..12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&1024u16.to_be_bytes());
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&40u16.to_be_bytes());
    i[8] = 64;
    i[9] = 6;
    i[12..16].copy_from_slice(dst); // от цели к нам
    i[16..20].copy_from_slice(src);
    let c = rfc1071(&[&i]);
    i[10..12].copy_from_slice(&c.to_be_bytes());
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&i[12..16]);
    pseudo.extend_from_slice(&i[16..20]);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&20u16.to_be_bytes());
    let c = rfc1071(&[&pseudo, &t]);
    t[16..18].copy_from_slice(&c.to_be_bytes());

    let mut f = Vec::with_capacity(54);
    f.extend_from_slice(&syn[6..12]); // dst mac = наш src mac
    f.extend_from_slice(&syn[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&t);
    Some(f)
}

/// [`reply_to_syn`] для нашего SYN поверх IPv6 (Ethernet `86dd`, без заголовков расширения): адреса и порты
/// меняются местами, ack = seqno + 1, hop limit 64, сумма TCP по RFC 8200. `None`, если вход не наш IPv6 SYN.
pub fn reply_to_syn6(syn: &[u8], flags: u8) -> Option<Vec<u8>> {
    if syn.len() < 14 + 40 + 20 || syn[12..14] != [0x86, 0xdd] || syn[14 + 6] != 6 {
        return None;
    }
    let ip = &syn[14..54];
    let tcp = &syn[54..74];
    let src = u128::from_be_bytes(ip[8..24].try_into().ok()?);
    let dst = u128::from_be_bytes(ip[24..40].try_into().ok()?);
    let seq = u32::from_be_bytes(tcp[4..8].try_into().ok()?);
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&tcp[2..4]);
    t[2..4].copy_from_slice(&tcp[0..2]);
    t[4..8].copy_from_slice(&0x0bad_f00du32.to_be_bytes());
    t[8..12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&1024u16.to_be_bytes());
    let c = rmasscan_core::checksum::checksum_ipv6(dst, src, 6, &t);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(74);
    f.extend_from_slice(&syn[6..12]);
    f.extend_from_slice(&syn[0..6]);
    f.extend_from_slice(&[0x86, 0xdd]);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&20u16.to_be_bytes());
    f.extend_from_slice(&[6, 64]);
    f.extend_from_slice(&dst.to_be_bytes()); // от цели к нам
    f.extend_from_slice(&src.to_be_bytes());
    f.extend_from_slice(&t);
    Some(f)
}

/// Кадр ответа Ethernet/IPv6 (`86dd`, без заголовков расширения) на наш зонд `req`: адреса и MAC меняются местами, hop
/// limit 64, `next` и готовый сегмент L4 как есть. Верных сумм сегмента ждёт от вызывающего.
fn reply_frame6(req: &[u8], next: u8, segment: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(54 + segment.len());
    f.extend_from_slice(&req[6..12]);
    f.extend_from_slice(&req[..6]);
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
    f.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    f.extend_from_slice(&[next, 64]);
    f.extend_from_slice(&req[38..54]); // от цели к нам
    f.extend_from_slice(&req[22..38]);
    f.extend_from_slice(segment);
    f
}

/// Сумма сегмента ответа на `req` по RFC 8200 §8.1; поле суммы сегмента нулевое.
fn reply_sum6(req: &[u8], next: u8, segment: &[u8]) -> u16 {
    let mut pseudo = req[22..54].to_vec();
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next]);
    rfc1071(&[&pseudo, segment])
}

/// Сегмент L4 нашего зонда Ethernet/IPv6 с Next Header `next` и хотя бы `min` байтами; иначе `None`.
fn probe_segment6(req: &[u8], next: u8, min: usize) -> Option<&[u8]> {
    (req.get(12..14) == Some(&[0x86, 0xdd]) && req.get(20) == Some(&next))
        .then(|| req.get(54..))
        .flatten()
        .filter(|s| s.len() >= min)
}

/// [`reply_to_udp`] для зонда UDP поверх IPv6: порты меняются местами, сумма RFC 8200 (0 уходит как `0xFFFF`). `None`,
/// если вход не Ethernet/IPv6/UDP.
pub fn reply_to_udp6(probe: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let udp = probe_segment6(probe, 17, 8)?;
    let mut u = [&udp[2..4], &udp[..2]].concat();
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let c = match reply_sum6(probe, 17, &u) {
        0 => 0xffff,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    Some(reply_frame6(probe, 17, &u))
}

/// [`reply_to_sctp`] для зонда INIT поверх IPv6: чанк `chunk_type` (2 INIT ACK, 6 ABORT), verification tag это
/// `initiate_tag` зонда. `None`, если вход не Ethernet/IPv6/SCTP с чанком INIT.
pub fn reply_to_sctp6(probe: &[u8], chunk_type: u8) -> Option<Vec<u8>> {
    let sctp = probe_segment6(probe, 132, 32)?;
    let mut s = [&sctp[2..4], &sctp[..2], &sctp[16..20], &[0; 4]].concat();
    let body = if chunk_type == 2 { 16 } else { 0 };
    s.extend_from_slice(&[chunk_type, 0, 0, 4 + body]);
    s.resize(s.len() + usize::from(body), 0);
    let crc = rmasscan_core::checksum::sctp_crc32c(&s);
    s[8..12].copy_from_slice(&crc.to_be_bytes());
    Some(reply_frame6(probe, 132, &s))
}

/// [`reply_to_echo`] для зонда ICMPv6 Echo Request: Echo Reply (129) с телом запроса, `[id|seq]` ^ `id_seq_xor`. `None`,
/// если вход не Ethernet/IPv6/Echo Request.
pub fn reply_to_echo6(req: &[u8], id_seq_xor: u32) -> Option<Vec<u8>> {
    let mut m = probe_segment6(req, 58, 8)?.to_vec();
    if m[0] != 128 {
        return None;
    }
    m[0] = 129;
    m[2..4].fill(0);
    let id_seq = u32::from_be_bytes([m[4], m[5], m[6], m[7]]) ^ id_seq_xor;
    m[4..8].copy_from_slice(&id_seq.to_be_bytes());
    let c = reply_sum6(req, 58, &m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    Some(reply_frame6(req, 58, &m))
}

/// Строит Echo Reply (type 0, Ethernet/IPv4/ICMP, верные суммы) на наш Echo Request: адреса и MAC меняются
/// местами, `[id|seq]` и паттерн копируются (как делает настоящий хост). `id_seq_xor` портит cookie
/// (0 оставляет верный). `None`, если вход не Ethernet/IPv4/ICMP Echo Request.
pub fn reply_to_echo(req: &[u8], id_seq_xor: u32) -> Option<Vec<u8>> {
    if req.len() < 14 + 20 + 8 || req[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &req[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ip[9] != 1 || ip.get(ihl).copied() != Some(8) {
        return None;
    }
    let mut icmp = ip.get(ihl..)?.to_vec();
    icmp[0] = 0;
    icmp[2..4].fill(0);
    let idseq = u32::from_be_bytes(icmp[4..8].try_into().ok()?) ^ id_seq_xor;
    icmp[4..8].copy_from_slice(&idseq.to_be_bytes());
    let c = rfc1071(&[&icmp]);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    i[8] = 64;
    i[9] = 1;
    i[12..16].copy_from_slice(&ip[16..20]); // от цели к нам
    i[16..20].copy_from_slice(&ip[12..16]);
    let c = rfc1071(&[&i]);
    i[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 20 + icmp.len());
    f.extend_from_slice(&req[6..12]);
    f.extend_from_slice(&req[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&icmp);
    Some(f)
}

/// Строит ответ UDP (Ethernet/IPv4/UDP, верные суммы) на наш UDP-зонд: адреса, порты и MAC меняются местами,
/// TTL 64. `None`, если вход не Ethernet/IPv4/UDP.
pub fn reply_to_udp(probe: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    reply_to_udp_from_port(probe, None, payload)
}

/// [`reply_to_udp`] с подменой порта источника ответа (`None` оставляет порт зонда): ответ с порта, которого в скане
/// нет, и с верными суммами.
pub fn reply_to_udp_from_port(probe: &[u8], sport: Option<u16>, payload: &[u8]) -> Option<Vec<u8>> {
    if probe.len() < 14 + 20 + 8 || probe[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &probe[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ip[9] != 17 {
        return None;
    }
    let udp = ip.get(ihl..ihl + 8)?;
    let mut u = Vec::new();
    match sport {
        Some(p) => u.extend_from_slice(&p.to_be_bytes()),
        None => u.extend_from_slice(&udp[2..4]),
    }
    u.extend_from_slice(&udp[0..2]);
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    i[8] = 64;
    i[9] = 17;
    i[12..16].copy_from_slice(&ip[16..20]); // от цели к нам
    i[16..20].copy_from_slice(&ip[12..16]);
    let c = rfc1071(&[&i]);
    i[10..12].copy_from_slice(&c.to_be_bytes());
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&i[12..16]);
    pseudo.extend_from_slice(&i[16..20]);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(u.len() as u16).to_be_bytes());
    let c = match rfc1071(&[&pseudo, &u]) {
        0 => 0xffff,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 20 + u.len());
    f.extend_from_slice(&probe[6..12]);
    f.extend_from_slice(&probe[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&u);
    Some(f)
}

/// Строит ответ SCTP (Ethernet/IPv4/SCTP, верные суммы IPv4 и CRC-32C) на наш INIT: адреса, порты и MAC меняются
/// местами, TTL 64, verification tag равен `initiate_tag` INIT (так отвечает настоящий узел). `chunk_type` 2 это
/// INIT-ACK (чанк 20 байт), 6 это ABORT (чанк 4 байта). `None`, если вход не Ethernet/IPv4/SCTP с общим заголовком
/// и INIT.
pub fn reply_to_sctp(probe: &[u8], chunk_type: u8) -> Option<Vec<u8>> {
    if probe.len() < 14 + 20 + 12 + 20 || probe[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &probe[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ip[9] != 132 {
        return None;
    }
    let sctp = ip.get(ihl..ihl + 32)?;
    let mut s = Vec::new();
    s.extend_from_slice(&sctp[2..4]);
    s.extend_from_slice(&sctp[0..2]);
    s.extend_from_slice(&sctp[16..20]); // verification tag = initiate_tag нашего INIT
    s.extend_from_slice(&[0; 4]);
    let body = if chunk_type == 2 { 16 } else { 0 };
    s.extend_from_slice(&[chunk_type, 0]);
    s.extend_from_slice(&((4 + body) as u16).to_be_bytes());
    s.extend(std::iter::repeat_n(0u8, body));
    let crc = rmasscan_core::checksum::sctp_crc32c(&s);
    s[8..12].copy_from_slice(&crc.to_be_bytes());
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&((20 + s.len()) as u16).to_be_bytes());
    i[8] = 64;
    i[9] = 132;
    i[12..16].copy_from_slice(&ip[16..20]); // от цели к нам
    i[16..20].copy_from_slice(&ip[12..16]);
    let c = rfc1071(&[&i]);
    i[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 20 + s.len());
    f.extend_from_slice(&probe[6..12]);
    f.extend_from_slice(&probe[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&s);
    Some(f)
}

/// Строит ICMP Destination Unreachable, Port Unreachable (type 3, code 3, Ethernet/IPv4, верные суммы) от
/// маршрутизатора `router` на наш зонд TCP, UDP или SCTP: цитата это IP-заголовок зонда и его первые 8 байт L4
/// (RFC 792), TTL внешнего пакета 250. `None`, если вход не Ethernet/IPv4 с 8 байтами L4.
pub fn port_unreachable_for(probe: &[u8], router: u32) -> Option<Vec<u8>> {
    if probe.len() < 14 + 20 + 8 || probe[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &probe[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let quote = ip.get(..ihl + 8)?;
    let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quote);
    let c = rfc1071(&[&icmp]);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut i = vec![0u8; 20];
    i[0] = 0x45;
    i[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    i[8] = 250;
    i[9] = 1;
    i[12..16].copy_from_slice(&router.to_be_bytes());
    i[16..20].copy_from_slice(&ip[12..16]); // к нам: адрес источника зонда
    let c = rfc1071(&[&i]);
    i[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 20 + icmp.len());
    f.extend_from_slice(&probe[6..12]);
    f.extend_from_slice(&probe[0..6]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&i);
    f.extend_from_slice(&icmp);
    Some(f)
}
