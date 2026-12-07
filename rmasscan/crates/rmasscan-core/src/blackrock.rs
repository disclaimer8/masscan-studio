//! BlackRock: перестановка Фейстеля, задающая порядок целей (AGPL-3.0).
//! Порт `src/crypto-blackrock.c` из masscan © Robert David Graham
//! (github.com/robertdavidgraham/masscan, HEAD 8e6b3b0).
//!
//! Любое расхождение с C меняет порядок всех целей, поэтому арифметика
//! `uint64_t` повторена дословно, а переполнения выражены через `wrapping_*`.

/// S-box, crypto-blackrock.c:68.
pub const SBOX: [u8; 256] = [
    0x91, 0x58, 0xb3, 0x31, 0x6c, 0x33, 0xda, 0x88, 0x57, 0xdd, 0x8c, 0xf2, 0x29, 0x5a, 0x08, 0x9f,
    0x49, 0x34, 0xce, 0x99, 0x9e, 0xbf, 0x0f, 0x81, 0xd4, 0x2f, 0x92, 0x3f, 0x95, 0xf5, 0x23, 0x00,
    0x0d, 0x3e, 0xa8, 0x90, 0x98, 0xdd, 0x20, 0x00, 0x03, 0x69, 0x0a, 0xca, 0xba, 0x12, 0x08, 0x41,
    0x6e, 0xb9, 0x86, 0xe4, 0x50, 0xf0, 0x84, 0xe2, 0xb3, 0xb3, 0xc8, 0xb5, 0xb2, 0x2d, 0x18, 0x70,
    0x0a, 0xd7, 0x92, 0x90, 0x9e, 0x1e, 0x0c, 0x1f, 0x08, 0xe8, 0x06, 0xfd, 0x85, 0x2f, 0xaa, 0x5d,
    0xcf, 0xf9, 0xe3, 0x55, 0xb9, 0xfe, 0xa6, 0x7f, 0x44, 0x3b, 0x4a, 0x4f, 0xc9, 0x2f, 0xd2, 0xd3,
    0x8e, 0xdc, 0xae, 0xba, 0x4f, 0x02, 0xb4, 0x76, 0xba, 0x64, 0x2d, 0x07, 0x9e, 0x08, 0xec, 0xbd,
    0x52, 0x29, 0x07, 0xbb, 0x9f, 0xb5, 0x58, 0x6f, 0x07, 0x55, 0xb0, 0x34, 0x74, 0x9f, 0x05, 0xb2,
    0xdf, 0xa9, 0xc6, 0x2a, 0xa3, 0x5d, 0xff, 0x10, 0x40, 0xb3, 0xb7, 0xb4, 0x63, 0x6e, 0xf4, 0x3e,
    0xee, 0xf6, 0x49, 0x52, 0xe3, 0x11, 0xb3, 0xf1, 0xfb, 0x60, 0x48, 0xa1, 0xa4, 0x19, 0x7a, 0x2e,
    0x90, 0x28, 0x90, 0x8d, 0x5e, 0x8c, 0x8c, 0xc4, 0xf2, 0x4a, 0xf6, 0xb2, 0x19, 0x83, 0xea, 0xed,
    0x6d, 0xba, 0xfe, 0xd8, 0xb6, 0xa3, 0x5a, 0xb4, 0x48, 0xfa, 0xbe, 0x5c, 0x69, 0xac, 0x3c, 0x8f,
    0x63, 0xaf, 0xa4, 0x42, 0x25, 0x50, 0xab, 0x65, 0x80, 0x65, 0xb9, 0xfb, 0xc7, 0xf2, 0x2d, 0x5c,
    0xe3, 0x4c, 0xa4, 0xa6, 0x8e, 0x07, 0x9c, 0xeb, 0x41, 0x93, 0x65, 0x44, 0x4a, 0x86, 0xc1, 0xf6,
    0x2c, 0x97, 0xfd, 0xf4, 0x6c, 0xdc, 0xe1, 0xe0, 0x28, 0xd9, 0x89, 0x7b, 0x09, 0xe2, 0xa0, 0x38,
    0x74, 0x4a, 0xa6, 0x5e, 0xd2, 0xe2, 0x4d, 0xf3, 0xf4, 0xc6, 0xbc, 0xa2, 0x51, 0x58, 0xe8, 0xae,
];

/// Число дорожек [`BlackRock::shuffle_batch_with`] в `transmit` и `-sL` (`scan.rs`).
pub(crate) const SHUFFLE_LANES: usize = 8;

/// Ошибки конструктора.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BlackRockError {
    /// `range == 0`: в C `a = b = 0` (crypto-blackrock.c:117-120) и цикл
    /// `while (a*b <= range) b++` (:151-152) не завершается.
    #[error("blackrock range must be non-zero")]
    EmptyRange,
    /// `seed >> (64 - r)` в C определён только для `r < 64`.
    #[error("blackrock rounds must be < 64")]
    TooManyRounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackRock {
    a: u64,
    b: u64,
    rounds: u32,
    seed: u64,
    range: u64,
    /// Кэш масок раундов: `masks[j] = round_mask(seed, j)` для `j` в `1..=rounds`, остальное 0.
    /// Считается один раз в конструкторе: в горячем цикле `round_mask` на каждый раунд не перевычисляется.
    masks: [u64; 64],
}

impl BlackRock {
    /// `blackrock_init`, crypto-blackrock.c:108. Вызывающий обязан не
    /// допускать пустой range; здесь он отклоняется ошибкой.
    pub fn try_new(range: u64, seed: u64, rounds: u32) -> Result<BlackRock, BlackRockError> {
        if range == 0 {
            return Err(BlackRockError::EmptyRange);
        }
        if rounds >= 64 {
            return Err(BlackRockError::TooManyRounds);
        }
        // C: `sqrt(range * 1.0)`; u64 -> f64 округляется так же, как в C
        // (round-to-nearest-even), sqrt корректно округлён в IEEE-754.
        let root = (range as f64).sqrt();
        // Таблица малых range, :116-148.
        let (a, mut b) = match range {
            1 => (1, 1),
            2 => (1, 2),
            3 => (2, 2),
            4..=6 => (2, 3),
            7 | 8 => (3, 3),
            // `(uint64_t)(root - 2)`; для range >= 9 root >= 3, значит >= 1.
            _ => ((root - 2.0) as u64, (root + 3.0) as u64),
        };
        // :151
        while a.wrapping_mul(b) <= range {
            b = b.wrapping_add(1);
        }
        let mut masks = [0u64; 64];
        for (j, mask) in masks.iter_mut().enumerate().skip(1).take(rounds as usize) {
            *mask = round_mask(seed, j as u64);
        }
        Ok(BlackRock {
            a,
            b,
            rounds,
            seed,
            range,
            masks,
        })
    }

    /// То же, что [`BlackRock::try_new`], но паникует на `range == 0` или
    /// `rounds >= 64`.
    pub fn new(range: u64, seed: u64, rounds: u32) -> BlackRock {
        match Self::try_new(range, seed, rounds) {
            Ok(br) => br,
            Err(e) => panic!("BlackRock::new: {e}"),
        }
    }

    /// `blackrock_shuffle`, :268 (cycle-walking).
    pub fn shuffle(&self, m: u64) -> u64 {
        let mut c = encrypt_with(&self.masks, self.rounds, self.a, self.b, m);
        while c >= self.range {
            c = encrypt_with(&self.masks, self.rounds, self.a, self.b, c);
        }
        c
    }

    /// Делители `a` и `b` для [`BlackRock::shuffle_batch_with`]; строятся один раз на поток.
    pub(crate) fn divisors(&self) -> Divisors {
        Divisors {
            a: InvariantDiv::new(self.a),
            b: InvariantDiv::new(self.b),
        }
    }

    /// `K` независимых [`BlackRock::shuffle`] сразу; результат равен `m.map(|x| self.shuffle(x))`. `d` это
    /// [`BlackRock::divisors`] этой же перестановки.
    ///
    /// Первый `ENCRYPT` идёт по всем дорожкам раунд за раундом (`encrypt_lanes`): цепочка раундов одной дорожки
    /// ждёт каждое деление, а `K` цепочек рядом прячут эту задержку друг за другом; деления на `a` и `b` там идут
    /// умножением ([`InvariantDiv`]). Cycle-walk (:268-276) нужен редко и у каждой дорожки свой, поэтому он
    /// скалярный и на `%`.
    pub(crate) fn shuffle_batch_with<const K: usize>(&self, d: &Divisors, m: [u64; K]) -> [u64; K] {
        debug_assert_eq!(
            (d.a.d, d.b.d),
            (self.a, self.b),
            "divisors of another BlackRock"
        );
        let mut c = encrypt_lanes(self.rounds, &self.masks, d, m);
        for x in &mut c {
            while *x >= self.range {
                *x = encrypt_with(&self.masks, self.rounds, self.a, self.b, *x);
            }
        }
        c
    }

    /// Размер области перестановки `a*b` (всегда больше `range`).
    pub fn domain(&self) -> u64 {
        self.a.wrapping_mul(self.b)
    }

    /// Как [`BlackRock::shuffle`], но возвращает `None` там, где C зациклился
    /// бы навсегда (cycle-walk :268-276 не доходит до значения `< range`).
    ///
    /// Точное условие. После первого `ENCRYPT` значение лежит в области
    /// `[0, a*b)` (для `rounds >= 2` даже при `m >= a*b`), а на области `ENCRYPT`
    /// есть перестановка Фейстеля. Значений `>= range` в области ровно
    /// `h = a*b - range`; если подряд больше `h` шагов остаются `>= range`,
    /// значение повторилось, т.е. цикл целиком лежит выше `range` и выхода
    /// нет. При `rounds < 2` и `m >= a*b` значение никогда не возвращается в
    /// область (`rounds == 0` — тождество, `rounds == 1` даёт `>= a*b`); те же
    /// `h + 2` шагов это ловят. Индексы `m < range` всегда завершаются.
    pub fn shuffle_bounded(&self, m: u64) -> Option<u64> {
        let h = self.domain().saturating_sub(self.range);
        let mut c = encrypt_with(&self.masks, self.rounds, self.a, self.b, m);
        let mut steps = 0u64;
        while c >= self.range {
            if steps > h.saturating_add(1) {
                return None;
            }
            c = encrypt_with(&self.masks, self.rounds, self.a, self.b, c);
            steps += 1;
        }
        Some(c)
    }

    /// `blackrock_unshuffle`, :282.
    pub fn unshuffle(&self, m: u64) -> u64 {
        let mut c = unencrypt_with(&self.masks, self.rounds, self.a, self.b, m);
        while c >= self.range {
            c = unencrypt_with(&self.masks, self.rounds, self.a, self.b, c);
        }
        c
    }

    /// Как [`BlackRock::unshuffle`], но возвращает `None` там, где C зациклился
    /// бы навсегда (cycle-walk :282-290 не доходит до значения `< range`).
    /// Условие то же, что у [`BlackRock::shuffle_bounded`]: на области `[0, a*b)`
    /// `unencrypt` — перестановка, значений `>= range` ровно `h = a*b - range`,
    /// и больше `h + 1` шагов подряд вне области означают цикл целиком выше `range`.
    pub fn unshuffle_bounded(&self, m: u64) -> Option<u64> {
        let h = self.domain().saturating_sub(self.range);
        let mut c = unencrypt(self.rounds, self.a, self.b, m, self.seed);
        let mut steps = 0u64;
        while c >= self.range {
            if steps > h.saturating_add(1) {
                return None;
            }
            c = unencrypt(self.rounds, self.a, self.b, c, self.seed);
            steps += 1;
        }
        Some(c)
    }
}

/// Делители `a` и `b` одной [`BlackRock`] для [`BlackRock::shuffle_batch_with`].
pub(crate) struct Divisors {
    a: InvariantDiv,
    b: InvariantDiv,
}

/// Деление на неизменный делитель `d >= 1` умножением (метод `libdivide_u64_gen` / `libdivide_u64_do`): `div(n)` и
/// `rem(n)` равны `n / d` и `n % d` при любом `n`. `l = floor(log2 d)`:
/// - `d` степень двойки ([`DIV_SHIFT`]): `q = n >> l`;
/// - иначе `m = floor(2^(64+l) / d)`, `rem = 2^(64+l) mod d` (в u128). При `d - rem < 2^l` ([`DIV_MUL`])
///   `magic = m + 1` и `q = mulhi(magic, n) >> l`; иначе ([`DIV_ADD`]) множитель 65-битный, `2^64 + magic` с
///   `magic = 2m + 1` по модулю 2^64 (+1, если `2*rem >= d`), и `t = mulhi(magic, n)`, `q = (((n - t) >> 1) + t) >> l`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct InvariantDiv {
    pub(crate) d: u64,
    magic: u64,
    shift: u32,
    kind: u8,
}

/// [`InvariantDiv`]: `d` степень двойки, только сдвиг.
const DIV_SHIFT: u8 = 0;
/// [`InvariantDiv`]: 64-битный множитель.
const DIV_MUL: u8 = 1;
/// [`InvariantDiv`]: 65-битный множитель, шаг сложения.
const DIV_ADD: u8 = 2;

/// Старшие 64 бита произведения `a * b`.
fn mulhi(a: u64, b: u64) -> u64 {
    ((u128::from(a) * u128::from(b)) >> 64) as u64
}

impl InvariantDiv {
    /// Паникует при `d == 0`.
    pub(crate) fn new(d: u64) -> Self {
        assert!(d != 0, "InvariantDiv: zero divisor");
        let l = d.ilog2();
        if d.is_power_of_two() {
            return InvariantDiv {
                d,
                magic: 0,
                shift: l,
                kind: DIV_SHIFT,
            };
        }
        // d > 2^l, поэтому m < 2^64 - 1 и `m + 1` не переполняется.
        let p = 1u128 << (64 + l);
        let m = (p / u128::from(d)) as u64;
        let rem = (p % u128::from(d)) as u64;
        if d - rem < 1u64 << l {
            InvariantDiv {
                d,
                magic: m + 1,
                shift: l,
                kind: DIV_MUL,
            }
        } else {
            // libdivide: +1, если 2*rem >= d или 2*rem переполнилось; здесь 2*rem считается в u128. В этой ветке
            // rem <= d - 2^l < d/2, так что прибавка равна 0; она оставлена, чтобы метод совпадал с libdivide.
            let carry = u64::from(2 * u128::from(rem) >= u128::from(d));
            InvariantDiv {
                d,
                magic: m.wrapping_mul(2).wrapping_add(carry).wrapping_add(1),
                shift: l,
                kind: DIV_ADD,
            }
        }
    }

    /// `n / d`.
    #[inline]
    pub(crate) fn div(&self, n: u64) -> u64 {
        match self.kind {
            DIV_SHIFT => n >> self.shift,
            DIV_MUL => mulhi(self.magic, n) >> self.shift,
            _ => {
                // t <= n, потому что magic < 2^64.
                let t = mulhi(self.magic, n);
                (((n - t) >> 1) + t) >> self.shift
            }
        }
    }

    /// `n % d`.
    #[inline]
    pub(crate) fn rem(&self, n: u64) -> u64 {
        n - self.div(n) * self.d
    }
}

/// Маска раунда `r` (1..=63) для `READ`, crypto-blackrock.c:164-178. В C `R ^= rot(seed, r)`, затем байт `n` индекса
/// S-box равен `((R >> 8n) ^ seed ^ r) & 0xFF`; значит индекс байта `n` есть байт `n` числа `R ^ mask`, где `mask`
/// складывает вращение и повторенный во всех байтах младший байт `seed ^ r`.
fn round_mask(seed: u64, r: u64) -> u64 {
    // r in 1..64, так что оба сдвига < 64.
    let rot = seed.wrapping_shl(r as u32) ^ seed.wrapping_shr((64 - r) as u32);
    rot ^ ((seed ^ r) & 0xFF).wrapping_mul(0x0101_0101_0101_0101)
}

/// Смешивание S-box из `READ` (:171-178) по байтам `x = R ^ round_mask(seed, r)`.
fn sbox_mix(x: u64) -> u64 {
    let s = |n: u32| -> u64 { SBOX[((x >> (n * 8)) & 0xFF) as usize] as u64 };
    // В C `sbox[..]<<24UL` имеет тип int (сдвиг берёт тип левого операнда);
    // gcc даёт знаковое значение, которое затем расширяется и маскируется
    // `& 0x0ffffFFFF`, т.е. результат равен вычислению в u32/u64 с маской.
    let r0 = s(0) | (s(1) << 8);
    let r1 = ((s(2) << 16) | (s(3) << 24)) & 0xffff_ffff;
    let r2 = s(4) | (s(5) << 8);
    let r3 = ((s(6) << 16) | (s(7) << 24)) & 0xffff_ffff;
    // :178. `r2<<23UL ^ r3<<33UL`: старшие биты отбрасываются, как в C.
    r0 ^ r1 ^ r2.wrapping_shl(23) ^ r3.wrapping_shl(33)
}

/// `ENCRYPT` с предвычисленными масками раундов, crypto-blackrock.c:192.
/// `masks[j]` обязан быть равен `round_mask(seed, j)` для `j` в `1..=r`.
fn encrypt_with(masks: &[u64; 64], r: u32, a: u64, b: u64, m: u64) -> u64 {
    let mut l = m % a;
    let mut rr = m / a;
    for j in 1..=r {
        let t = l.wrapping_add(sbox_mix(rr ^ masks[j as usize]));
        let tmp = if j & 1 != 0 { t % a } else { t % b };
        l = rr;
        rr = tmp;
    }
    if r & 1 != 0 {
        a.wrapping_mul(l).wrapping_add(rr)
    } else {
        a.wrapping_mul(rr).wrapping_add(l)
    }
}

/// `ENCRYPT` с масками, вычисленными на месте (для тестов и холодного пути).
#[cfg(test)]
fn encrypt(r: u32, a: u64, b: u64, m: u64, seed: u64) -> u64 {
    let mut masks = [0u64; 64];
    for (j, mask) in masks.iter_mut().enumerate().skip(1).take(r as usize) {
        *mask = round_mask(seed, j as u64);
    }
    encrypt_with(&masks, r, a, b, m)
}

/// `encrypt` для `K` индексов сразу: те же раунды, но каждый раунд проходит все дорожки, а маска раунда
/// берётся из кэша; `/ a`, `% a` и `% b` идут через делители `d` (`a == d.a.d`, `b == d.b.d`). Дорожки
/// друг от друга не зависят, результат каждой равен `encrypt_with` её индекса.
fn encrypt_lanes<const K: usize>(r: u32, masks: &[u64; 64], d: &Divisors, m: [u64; K]) -> [u64; K] {
    let a = d.a.d;
    let mut l = [0u64; K];
    let mut rr = [0u64; K];
    for ((lk, rk), x) in l.iter_mut().zip(rr.iter_mut()).zip(m) {
        let q = d.a.div(x);
        *lk = x - q * a;
        *rk = q;
    }
    for j in 1..=r {
        let mask = masks[j as usize];
        let modulus = if j & 1 != 0 { &d.a } else { &d.b };
        for (lk, rk) in l.iter_mut().zip(rr.iter_mut()) {
            let t = lk.wrapping_add(sbox_mix(*rk ^ mask));
            *lk = *rk;
            *rk = modulus.rem(t);
        }
    }
    let mut out = [0u64; K];
    for ((o, lk), rk) in out.iter_mut().zip(l).zip(rr) {
        *o = if r & 1 != 0 {
            a.wrapping_mul(lk).wrapping_add(rk)
        } else {
            a.wrapping_mul(rk).wrapping_add(lk)
        };
    }
    out
}

/// `UNENCRYPT` с предвычисленными масками, crypto-blackrock.c:220.
fn unencrypt_with(masks: &[u64; 64], r: u32, a: u64, b: u64, m: u64) -> u64 {
    let (mut l, mut rr);
    if r & 1 != 0 {
        rr = m % a;
        l = m / a;
    } else {
        l = m % a;
        rr = m / a;
    }
    for j in (1..=r).rev() {
        let modulus = if j & 1 != 0 { a } else { b };
        let mut tmp = sbox_mix(l ^ masks[j as usize]);
        if tmp > rr {
            tmp -= rr;
            tmp = modulus - (tmp % modulus);
            if tmp == modulus {
                tmp = 0;
            }
        } else {
            tmp = (rr - tmp) % modulus;
        }
        rr = l;
        l = tmp;
    }
    a.wrapping_mul(rr).wrapping_add(l)
}

/// `UNENCRYPT` с масками, вычисленными на месте (для тестов и холодного пути).
#[allow(dead_code)]
fn unencrypt(r: u32, a: u64, b: u64, m: u64, seed: u64) -> u64 {
    let mut masks = [0u64; 64];
    for (j, mask) in masks.iter_mut().enumerate().skip(1).take(r as usize) {
        *mask = round_mask(seed, j as u64);
    }
    unencrypt_with(&masks, r, a, b, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splitmix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Прежний `READ` (crypto-blackrock.c:164) дословно: эталон для `round_mask` + `sbox_mix`.
    fn read(r: u64, big_r: u64, seed: u64) -> u64 {
        // :171. r in 1..64, так что оба сдвига < 64.
        let big_r = big_r ^ (seed.wrapping_shl(r as u32) ^ seed.wrapping_shr((64 - r) as u32));
        let byte = |n: u32| -> usize { ((((big_r >> (n * 8)) ^ seed ^ r) & 0xFF) as u8) as usize };
        // В C `sbox[..]<<24UL` имеет тип int (сдвиг берёт тип левого операнда);
        // gcc даёт знаковое значение, которое затем расширяется и маскируется
        // `& 0x0ffffFFFF`, т.е. результат равен вычислению в u32/u64 с маской.
        let s = |n: u32| -> u32 { SBOX[byte(n)] as u32 };
        let r0 = (s(0) as u64) | ((s(1) as u64) << 8);
        let r1 = (((s(2) as u64) << 16) | ((s(3) as u64) << 24)) & 0xffff_ffff;
        let r2 = (s(4) as u64) | ((s(5) as u64) << 8);
        let r3 = (((s(6) as u64) << 16) | ((s(7) as u64) << 24)) & 0xffff_ffff;
        // :178. `r2<<23UL ^ r3<<33UL`: старшие биты отбрасываются, как в C.
        r0 ^ r1 ^ r2.wrapping_shl(23) ^ r3.wrapping_shl(33)
    }

    #[test]
    fn round_mask_matches_c_read() {
        let mut st = 0x1234_5678u64;
        let mut seeds = vec![0u64, 1, u64::MAX, 0x0123_4567_89ab_cdef];
        seeds.extend((0..1000).map(|_| splitmix(&mut st)));
        for &seed in &seeds {
            for r in 1..=63u64 {
                let big_r = splitmix(&mut st);
                assert_eq!(
                    read(r, big_r, seed),
                    sbox_mix(big_r ^ round_mask(seed, r)),
                    "seed {seed:#x} r {r}"
                );
            }
        }
    }

    /// `shuffle_batch_with` (the permutation's own `divisors()`) equals `shuffle` lane by lane: windows of
    /// `SHUFFLE_LANES` consecutive indices (wrapping at the end) at the start, middle and end of the range, plus
    /// batches of 1 and 3 lanes.
    #[test]
    fn shuffle_batch_equals_scalar() {
        let ranges = [
            1u64,
            2,
            3,
            9,
            40,
            290_112,
            1_000_003,
            1 << 22,
            (1 << 63) - 1,
        ];
        let seeds = [1u64, 2, 0xFFFF_FFFF, u64::MAX];
        let rounds = [0u32, 1, 2, 3, 4, 14, 63];
        let mut walked = 0usize;
        for &range in &ranges {
            for &seed in &seeds {
                for &r in &rounds {
                    let br = BlackRock::new(range, seed, r);
                    let d = br.divisors();
                    let lanes = SHUFFLE_LANES as u64;
                    for s in [0, range / 2, range.saturating_sub(lanes), range - 1] {
                        let m: [u64; SHUFFLE_LANES] =
                            std::array::from_fn(|k| (s + k as u64) % range);
                        let want = m.map(|x| br.shuffle(x));
                        let ctx = format!("range {range} seed {seed:#x} rounds {r} s {s}");
                        assert_eq!(br.shuffle_batch_with(&d, m), want, "{ctx}");
                        assert_eq!(br.shuffle_batch_with(&d, [m[0]]), [want[0]], "{ctx}");
                        assert_eq!(
                            br.shuffle_batch_with(&d, [m[0], m[1], m[2]]),
                            want[..3],
                            "{ctx}"
                        );
                        // Lanes whose first ENCRYPT lands at or above range take the scalar cycle-walk.
                        walked += m
                            .iter()
                            .filter(|&&x| encrypt(r, br.a, br.b, x, seed) >= range)
                            .count();
                    }
                }
            }
        }
        assert!(walked > 0);
    }

    /// `InvariantDiv` equals `/` and `%`: divisors 1, 2, 3, 7, every `a` and `b` of `BlackRock` for range 1..=1000 and
    /// 2^22, 2^28, 290112, 1000003, 2^63-1, 20 000 random in 1..2^32, 2000 random in 1..u64::MAX, plus every power of
    /// two with its neighbours and the divisors next to 2^63 and 2^64; numerators 0, 1, d-1, d, d+1, 2d-1 (wrapping),
    /// three random multiples k*d, u64::MAX-1, u64::MAX and 27 random.
    #[test]
    fn invariant_div_is_exact() {
        let mut st = 0xd1d1_5eed_u64;
        let mut ds: Vec<u64> = vec![1, 2, 3, 7];
        for range in (1..=1000u64).chain([1 << 22, 1 << 28, 290_112, 1_000_003, (1 << 63) - 1]) {
            let br = BlackRock::new(range, 1, 14);
            ds.extend([br.a, br.b]);
        }
        ds.extend((0..20_000).map(|_| 1 + splitmix(&mut st) % ((1 << 32) - 1)));
        ds.extend((0..2000).map(|_| 1 + splitmix(&mut st) % (u64::MAX - 1)));
        for k in 0..64 {
            let p = 1u64 << k;
            ds.extend([p, (p - 1).max(1), p + 1]);
        }
        ds.extend([
            (1 << 63) - 1,
            1 << 63,
            (1 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
        ]);
        let mut kinds = [0usize; 3];
        for &d in &ds {
            let v = InvariantDiv::new(d);
            kinds[usize::from(v.kind)] += 1;
            let mut ns = vec![
                0,
                1,
                d - 1,
                d,
                d.wrapping_add(1),
                d.wrapping_mul(2).wrapping_sub(1),
                u64::MAX - 1,
                u64::MAX,
            ];
            for _ in 0..3 {
                ns.push(splitmix(&mut st) % (u64::MAX / d).saturating_add(1) * d);
            }
            ns.extend((0..27).map(|_| splitmix(&mut st)));
            for n in ns {
                assert_eq!(v.div(n), n / d, "d {d} n {n}");
                assert_eq!(v.rem(n), n % d, "d {d} n {n}");
            }
        }
        assert!(kinds.iter().all(|&k| k > 0), "{kinds:?}");
    }

    #[test]
    fn shuffle_bounded_is_exact_for_small_ranges() {
        let mut stuck = 0;
        for range in 1..60u64 {
            for rounds in 0..5u32 {
                for seed in [1u64, 7] {
                    let br = BlackRock::new(range, seed, rounds);
                    for m in 0..400u64 {
                        match br.shuffle_bounded(m) {
                            Some(c) => assert_eq!(c, br.shuffle(m)),
                            None => {
                                stuck += 1;
                                // Really stuck: far more steps than the domain never escape.
                                let mut c = m;
                                for _ in 0..1_000 {
                                    c = encrypt(rounds, br.a, br.b, c, seed);
                                    assert!(c >= range, "range {range} rounds {rounds} m {m}");
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(stuck > 0);
    }

    #[test]
    fn shuffle_unshuffle_round_trip() {
        let br = BlackRock::new(1000, 0, 4);
        for i in 0..10u64 {
            assert_eq!(br.unshuffle(br.shuffle(i)), i);
        }
    }

    #[test]
    fn shuffle_is_a_permutation() {
        // blackrock_verify, crypto-blackrock.c:298
        for seed in [1u64, 2, 42] {
            for &range in &[6056u64, 6074, 6094] {
                let br = BlackRock::new(range, seed, 4);
                let mut seen = vec![0u8; range as usize];
                for i in 0..range {
                    seen[br.shuffle(i) as usize] += 1;
                }
                assert!(seen.iter().all(|&c| c == 1));
            }
        }
    }

    #[test]
    fn tiny_ranges_are_permutations_and_round_trip() {
        // таблица :116-148 покрывает 1..=8; дальше идёт формула
        for range in 1..=40u64 {
            for rounds in [1u32, 3, 4, 14] {
                let br = BlackRock::new(range, 7, rounds);
                let mut seen = vec![0u8; range as usize];
                for i in 0..range {
                    let x = br.shuffle(i);
                    assert!(x < range);
                    seen[x as usize] += 1;
                    assert_eq!(br.unshuffle(x), i, "range {range} rounds {rounds}");
                }
                assert!(
                    seen.iter().all(|&c| c == 1),
                    "range {range} rounds {rounds}"
                );
            }
        }
    }

    #[test]
    fn c_selftest_ranges_are_permutations() {
        // blackrock_selftest, crypto-blackrock.c:401-408: range = 3015*3, then
        // `range += 10 + i; range *= 2` five times, 4 rounds, blackrock_verify
        // (:298). C seeds with time(0); a fixed seed keeps the test deterministic.
        let mut range = 3015u64 * 3;
        let mut seen_ranges = Vec::new();
        for i in 0..5u64 {
            range += 10 + i;
            range *= 2;
            seen_ranges.push(range);
            let br = BlackRock::new(range, 1, 4);
            let mut seen = vec![0u8; range as usize];
            for j in 0..range {
                let x = br.shuffle(j);
                assert!(x < range);
                seen[x as usize] += 1;
                assert_eq!(br.unshuffle(x), j);
            }
            assert!(seen.iter().all(|&c| c == 1), "range {range}");
        }
        assert_eq!(seen_ranges, [18110, 36242, 72508, 145042, 290112]);
    }

    #[test]
    fn range_one_maps_zero_to_zero() {
        assert_eq!(BlackRock::new(1, 1, 4).shuffle(0), 0);
    }

    #[test]
    fn zero_range_is_rejected() {
        assert_eq!(BlackRock::try_new(0, 1, 4), Err(BlackRockError::EmptyRange));
    }

    #[test]
    #[should_panic(expected = "non-zero")]
    fn new_panics_on_zero_range() {
        let _ = BlackRock::new(0, 1, 4);
    }

    #[test]
    fn rounds_64_or_more_is_rejected() {
        assert_eq!(
            BlackRock::try_new(10, 1, 64),
            Err(BlackRockError::TooManyRounds)
        );
    }

    #[test]
    fn no_overflow_panic_on_large_range_and_rounds14() {
        let br = BlackRock::new(1_000_003, 0xdead_beef_cafe, 14);
        let x = br.shuffle(123_456);
        assert!(x < 1_000_003);
        assert_eq!(br.unshuffle(x), 123_456);
    }

    #[test]
    fn huge_range_and_seed_do_not_panic() {
        let br = BlackRock::new(1u64 << 48, u64::MAX, 63);
        let x = br.shuffle(u64::MAX >> 17);
        assert!(x < (1u64 << 48));
    }
}
