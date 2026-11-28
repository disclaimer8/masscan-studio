//! BlackRock2: вторая перестановка Фейстеля из masscan (AGPL-3.0).
//! Порт `src/crypto-blackrock2.c` © Robert David Graham
//! (github.com/robertdavidgraham/masscan, HEAD 8e6b3b0).
//!
//! S-box таблицы дословно из C; арифметика `uint64_t` повторена через
//! `wrapping_*`. В отличие от v1, здесь `a`/`b` — степени двойки, а раунд
//! смешивает через `seed.rotate_right(r)` (`(seed>>r)|(seed<<(64-r))`).

/// S-box SB1, crypto-blackrock2.c.
const SB1: [u32; 64] = [
    0x01010400, 0x00000000, 0x00010000, 0x01010404, 0x01010004, 0x00010404, 0x00000004, 0x00010000,
    0x00000400, 0x01010400, 0x01010404, 0x00000400, 0x01000404, 0x01010004, 0x01000000, 0x00000004,
    0x00000404, 0x01000400, 0x01000400, 0x00010400, 0x00010400, 0x01010000, 0x01010000, 0x01000404,
    0x00010004, 0x01000004, 0x01000004, 0x00010004, 0x00000000, 0x00000404, 0x00010404, 0x01000000,
    0x00010000, 0x01010404, 0x00000004, 0x01010000, 0x01010400, 0x01000000, 0x01000000, 0x00000400,
    0x01010004, 0x00010000, 0x00010400, 0x01000004, 0x00000400, 0x00000004, 0x01000404, 0x00010404,
    0x01010404, 0x00010004, 0x01010000, 0x01000404, 0x01000004, 0x00000404, 0x00010404, 0x01010400,
    0x00000404, 0x01000400, 0x01000400, 0x00000000, 0x00010004, 0x00010400, 0x00000000, 0x01010004,
];
/// S-box SB2, crypto-blackrock2.c.
const SB2: [u32; 64] = [
    0x80108020, 0x80008000, 0x00008000, 0x00108020, 0x00100000, 0x00000020, 0x80100020, 0x80008020,
    0x80000020, 0x80108020, 0x80108000, 0x80000000, 0x80008000, 0x00100000, 0x00000020, 0x80100020,
    0x00108000, 0x00100020, 0x80008020, 0x00000000, 0x80000000, 0x00008000, 0x00108020, 0x80100000,
    0x00100020, 0x80000020, 0x00000000, 0x00108000, 0x00008020, 0x80108000, 0x80100000, 0x00008020,
    0x00000000, 0x00108020, 0x80100020, 0x00100000, 0x80008020, 0x80100000, 0x80108000, 0x00008000,
    0x80100000, 0x80008000, 0x00000020, 0x80108020, 0x00108020, 0x00000020, 0x00008000, 0x80000000,
    0x00008020, 0x80108000, 0x00100000, 0x80000020, 0x00100020, 0x80008020, 0x80000020, 0x00100020,
    0x00108000, 0x00000000, 0x80008000, 0x00008020, 0x80000000, 0x80100020, 0x80108020, 0x00108000,
];
/// S-box SB3, crypto-blackrock2.c.
const SB3: [u32; 64] = [
    0x00000208, 0x08020200, 0x00000000, 0x08020008, 0x08000200, 0x00000000, 0x00020208, 0x08000200,
    0x00020008, 0x08000008, 0x08000008, 0x00020000, 0x08020208, 0x00020008, 0x08020000, 0x00000208,
    0x08000000, 0x00000008, 0x08020200, 0x00000200, 0x00020200, 0x08020000, 0x08020008, 0x00020208,
    0x08000208, 0x00020200, 0x00020000, 0x08000208, 0x00000008, 0x08020208, 0x00000200, 0x08000000,
    0x08020200, 0x08000000, 0x00020008, 0x00000208, 0x00020000, 0x08020200, 0x08000200, 0x00000000,
    0x00000200, 0x00020008, 0x08020208, 0x08000200, 0x08000008, 0x00000200, 0x00000000, 0x08020008,
    0x08000208, 0x00020000, 0x08000000, 0x08020208, 0x00000008, 0x00020208, 0x00020200, 0x08000008,
    0x08020000, 0x08000208, 0x00000208, 0x08020000, 0x00020208, 0x00000008, 0x08020008, 0x00020200,
];
/// S-box SB4, crypto-blackrock2.c.
const SB4: [u32; 64] = [
    0x00802001, 0x00002081, 0x00002081, 0x00000080, 0x00802080, 0x00800081, 0x00800001, 0x00002001,
    0x00000000, 0x00802000, 0x00802000, 0x00802081, 0x00000081, 0x00000000, 0x00800080, 0x00800001,
    0x00000001, 0x00002000, 0x00800000, 0x00802001, 0x00000080, 0x00800000, 0x00002001, 0x00002080,
    0x00800081, 0x00000001, 0x00002080, 0x00800080, 0x00002000, 0x00802080, 0x00802081, 0x00000081,
    0x00800080, 0x00800001, 0x00802000, 0x00802081, 0x00000081, 0x00000000, 0x00000000, 0x00802000,
    0x00002080, 0x00800080, 0x00800081, 0x00000001, 0x00802001, 0x00002081, 0x00002081, 0x00000080,
    0x00802081, 0x00000081, 0x00000001, 0x00002000, 0x00800001, 0x00002001, 0x00802080, 0x00800081,
    0x00002001, 0x00002080, 0x00800000, 0x00802001, 0x00000080, 0x00800000, 0x00002000, 0x00802080,
];
/// S-box SB5, crypto-blackrock2.c.
const SB5: [u32; 64] = [
    0x00000100, 0x02080100, 0x02080000, 0x42000100, 0x00080000, 0x00000100, 0x40000000, 0x02080000,
    0x40080100, 0x00080000, 0x02000100, 0x40080100, 0x42000100, 0x42080000, 0x00080100, 0x40000000,
    0x02000000, 0x40080000, 0x40080000, 0x00000000, 0x40000100, 0x42080100, 0x42080100, 0x02000100,
    0x42080000, 0x40000100, 0x00000000, 0x42000000, 0x02080100, 0x02000000, 0x42000000, 0x00080100,
    0x00080000, 0x42000100, 0x00000100, 0x02000000, 0x40000000, 0x02080000, 0x42000100, 0x40080100,
    0x02000100, 0x40000000, 0x42080000, 0x02080100, 0x40080100, 0x00000100, 0x02000000, 0x42080000,
    0x42080100, 0x00080100, 0x42000000, 0x42080100, 0x02080000, 0x00000000, 0x40080000, 0x42000000,
    0x00080100, 0x02000100, 0x40000100, 0x00080000, 0x00000000, 0x40080000, 0x02080100, 0x40000100,
];
/// S-box SB6, crypto-blackrock2.c.
const SB6: [u32; 64] = [
    0x20000010, 0x20400000, 0x00004000, 0x20404010, 0x20400000, 0x00000010, 0x20404010, 0x00400000,
    0x20004000, 0x00404010, 0x00400000, 0x20000010, 0x00400010, 0x20004000, 0x20000000, 0x00004010,
    0x00000000, 0x00400010, 0x20004010, 0x00004000, 0x00404000, 0x20004010, 0x00000010, 0x20400010,
    0x20400010, 0x00000000, 0x00404010, 0x20404000, 0x00004010, 0x00404000, 0x20404000, 0x20000000,
    0x20004000, 0x00000010, 0x20400010, 0x00404000, 0x20404010, 0x00400000, 0x00004010, 0x20000010,
    0x00400000, 0x20004000, 0x20000000, 0x00004010, 0x20000010, 0x20404010, 0x00404000, 0x20400000,
    0x00404010, 0x20404000, 0x00000000, 0x20400010, 0x00000010, 0x00004000, 0x20400000, 0x00404010,
    0x00004000, 0x00400010, 0x20004010, 0x00000000, 0x20404000, 0x20000000, 0x00400010, 0x20004010,
];
/// S-box SB7, crypto-blackrock2.c.
const SB7: [u32; 64] = [
    0x00200000, 0x04200002, 0x04000802, 0x00000000, 0x00000800, 0x04000802, 0x00200802, 0x04200800,
    0x04200802, 0x00200000, 0x00000000, 0x04000002, 0x00000002, 0x04000000, 0x04200002, 0x00000802,
    0x04000800, 0x00200802, 0x00200002, 0x04000800, 0x04000002, 0x04200000, 0x04200800, 0x00200002,
    0x04200000, 0x00000800, 0x00000802, 0x04200802, 0x00200800, 0x00000002, 0x04000000, 0x00200800,
    0x04000000, 0x00200800, 0x00200000, 0x04000802, 0x04000802, 0x04200002, 0x04200002, 0x00000002,
    0x00200002, 0x04000000, 0x04000800, 0x00200000, 0x04200800, 0x00000802, 0x00200802, 0x04200800,
    0x00000802, 0x04000002, 0x04200802, 0x04200000, 0x00200800, 0x00000000, 0x00000002, 0x04200802,
    0x00000000, 0x00200802, 0x04200000, 0x00000800, 0x04000002, 0x04000800, 0x00000800, 0x00200002,
];
/// S-box SB8, crypto-blackrock2.c.
const SB8: [u32; 64] = [
    0x10001040, 0x00001000, 0x00040000, 0x10041040, 0x10000000, 0x10001040, 0x00000040, 0x10000000,
    0x00040040, 0x10040000, 0x10041040, 0x00041000, 0x10041000, 0x00041040, 0x00001000, 0x00000040,
    0x10040000, 0x10000040, 0x10001000, 0x00001040, 0x00041000, 0x00040040, 0x10040040, 0x10041000,
    0x00001040, 0x00000000, 0x00000000, 0x10040040, 0x10000040, 0x10001000, 0x00041040, 0x00040000,
    0x00041040, 0x00040000, 0x10041000, 0x00001000, 0x00000040, 0x10040040, 0x00001000, 0x00041040,
    0x10001000, 0x00000040, 0x10000040, 0x10040000, 0x10040040, 0x10000000, 0x00040000, 0x10001040,
    0x00000000, 0x10041040, 0x00040040, 0x10000040, 0x10040000, 0x10001000, 0x10001040, 0x00000000,
    0x10041040, 0x00041000, 0x00041000, 0x00001040, 0x00001040, 0x00040040, 0x10000000, 0x10041000,
];

/// Ошибки конструктора.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BlackRock2Error {
    /// `range == 0`: в C `next_power_of_two(0)` и цикл в `blackrock2_init`
    /// ведут себя неопределённо.
    #[error("blackrock2 range must be non-zero")]
    EmptyRange,
    /// `seed >> (64 - r)` в C определён только для `r < 64`.
    #[error("blackrock2 rounds must be < 64")]
    TooManyRounds,
}

/// Перестановка `blackrock2_*` (crypto-blackrock2.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackRock2 {
    range: u64,
    a: u64,
    b: u64,
    a_bits: u64,
    a_mask: u64,
    b_mask: u64,
    rounds: u32,
    seed: u64,
}

/// `next_power_of_two`, crypto-blackrock2.c:230. C: `1ULL << power_of_two` при
/// `power_of_two >= 64` — UB; на x86 сдвиг идёт по модулю 64, что повторяет
/// `wrapping_shl`.
fn next_power_of_two(num: u64) -> u64 {
    let mut power_of_two: u64 = 1;
    let num = num.wrapping_add(1);
    while (1u64).wrapping_shl(power_of_two as u32) < num {
        power_of_two += 1;
    }
    (1u64).wrapping_shl(power_of_two as u32)
}

/// `bit_count`, crypto-blackrock2.c:243.
fn bit_count(num: u64) -> u64 {
    let mut bits: u64 = 0;
    while (num >> bits) > 1 {
        bits += 1;
    }
    bits
}

/// `ROUND`, crypto-blackrock2.c:300. `T = R ^ ((seed>>r) | (seed<<(64-r)))`
/// это `R ^ seed.rotate_right(r)` (r в 1..=63; при r = 64 C даёт UB, x86 —
/// `seed`, и `rotate_right(64)` в Rust то же).
#[inline]
fn round(r: u64, r_val: u64, seed: u64) -> u64 {
    let t = r_val ^ seed.rotate_right(r as u32);
    if r & 1 == 1 {
        u64::from(SB8[(t & 0x3F) as usize])
            ^ u64::from(SB6[((t >> 8) & 0x3F) as usize])
            ^ u64::from(SB4[((t >> 16) & 0x3F) as usize])
            ^ u64::from(SB2[((t >> 24) & 0x3F) as usize])
    } else {
        u64::from(SB7[(t & 0x3F) as usize])
            ^ u64::from(SB5[((t >> 8) & 0x3F) as usize])
            ^ u64::from(SB3[((t >> 16) & 0x3F) as usize])
            ^ u64::from(SB1[((t >> 24) & 0x3F) as usize])
    }
}

impl BlackRock2 {
    /// `blackrock2_init`, crypto-blackrock2.c:255. Вызывающий обязан не
    /// допускать пустой range и `rounds >= 64`; здесь они отклоняются ошибкой.
    pub fn try_new(range: u64, seed: u64, rounds: u32) -> Result<BlackRock2, BlackRock2Error> {
        if range == 0 {
            return Err(BlackRock2Error::EmptyRange);
        }
        if rounds >= 64 {
            return Err(BlackRock2Error::TooManyRounds);
        }
        let a = next_power_of_two((range as f64).sqrt() as u64);
        let b = next_power_of_two(range / a);
        Ok(BlackRock2 {
            range,
            a_bits: bit_count(a),
            a_mask: a.wrapping_sub(1),
            b_mask: b.wrapping_sub(1),
            a,
            b,
            rounds,
            seed,
        })
    }

    /// Размер области перестановки `a*b` (в C `uint64_t` может обернуться; здесь u128).
    pub fn domain(&self) -> u128 {
        self.a as u128 * self.b as u128
    }

    /// `ENCRYPT`, crypto-blackrock2.c:338.
    fn encrypt(&self, m: u64) -> u64 {
        let a_bits = self.a_bits as u32;
        let mut l = m & self.a_mask;
        let mut r = m >> a_bits;
        let mut j: u32 = 1;
        while j <= self.rounds {
            let tmp = l.wrapping_add(round(j as u64, r, self.seed)) & self.a_mask;
            l = r;
            r = tmp;
            j += 1;
            let tmp = l.wrapping_add(round(j as u64, r, self.seed)) & self.b_mask;
            l = r;
            r = tmp;
            j += 1;
        }
        if (j - 1) & 1 == 1 {
            l.wrapping_shl(a_bits).wrapping_add(r)
        } else {
            r.wrapping_shl(a_bits).wrapping_add(l)
        }
    }

    /// `DECRYPT`, crypto-blackrock2.c:364.
    fn decrypt(&self, m: u64) -> u64 {
        let (a, b) = (self.a, self.b);
        let (mut l, mut r) = if self.rounds & 1 == 1 {
            (m / a, m % a)
        } else {
            (m % a, m / a)
        };
        let mut j = self.rounds;
        while j >= 1 {
            let tmp = round(j as u64, l, self.seed);
            let new_l = if j & 1 == 1 {
                if tmp > r {
                    let mut t = a - ((tmp - r) % a);
                    if t == a {
                        t = 0;
                    }
                    t
                } else {
                    (r - tmp) % a
                }
            } else if tmp > r {
                let mut t = b - ((tmp - r) % b);
                if t == b {
                    t = 0;
                }
                t
            } else {
                (r - tmp) % b
            };
            r = l;
            l = new_l;
            j -= 1;
        }
        a.wrapping_mul(r).wrapping_add(l)
    }

    /// `blackrock2_shuffle`, :423 (cycle-walking).
    pub fn shuffle(&self, m: u64) -> u64 {
        let mut c = self.encrypt(m);
        while c >= self.range {
            c = self.encrypt(c);
        }
        c
    }

    /// Как [`BlackRock2::shuffle`], но возвращает `None` там, где C зациклился
    /// бы навсегда (цикл перестановки целиком лежит выше `range`).
    pub fn shuffle_bounded(&self, m: u64) -> Option<u64> {
        let h = self.domain().saturating_sub(self.range as u128);
        let mut c = self.encrypt(m);
        let mut steps: u128 = 0;
        while c >= self.range {
            if steps > h + 1 {
                return None;
            }
            c = self.encrypt(c);
            steps += 1;
        }
        Some(c)
    }

    /// `blackrock2_unshuffle`, :437 (cycle-walking).
    pub fn unshuffle(&self, m: u64) -> u64 {
        let mut c = self.decrypt(m);
        while c >= self.range {
            c = self.decrypt(c);
        }
        c
    }

    /// Как [`BlackRock2::unshuffle`], но возвращает `None` там, где C зациклился
    /// бы навсегда.
    pub fn unshuffle_bounded(&self, m: u64) -> Option<u64> {
        let h = self.domain().saturating_sub(self.range as u128);
        let mut c = self.decrypt(m);
        let mut steps: u128 = 0;
        while c >= self.range {
            if steps > h + 1 {
                return None;
            }
            c = self.decrypt(c);
            steps += 1;
        }
        Some(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_unshuffle_roundtrip() {
        let br = BlackRock2::try_new(1000, 0x1234_5678_9abc_def0, 6).unwrap();
        for i in 0..1000u64 {
            let s = br.shuffle(i);
            assert!(s < 1000);
            assert_eq!(br.unshuffle(s), i);
        }
    }

    #[test]
    fn bounded_matches_unbounded_when_it_terminates() {
        let br = BlackRock2::try_new(255, 42, 7).unwrap();
        for i in 0..255u64 {
            assert_eq!(br.shuffle_bounded(i), Some(br.shuffle(i)));
            assert_eq!(br.unshuffle_bounded(i), Some(br.unshuffle(i)));
        }
    }

    /// Векторы от C-оракула (crypto-blackrock2.c на HEAD 8e6b3b0, харнесс из
    /// `blackrock2_init/shuffle/unshuffle`): точечные значения и скользящая
    /// контрольная сумма первых min(range,50000) перестановок. До исправления
    /// таблиц SB5-SB8 (ошибки транскрипции) этот тест падал бы на большинстве
    /// конфигураций при живых roundtrip-тестах выше.
    #[test]
    fn matches_c_oracle_vectors() {
        for (range, seed, rounds, spots, acc) in [
            (
                1000u64,
                0u64,
                6u32,
                &[
                    (0u64, 915u64),
                    (1, 916),
                    (2, 789),
                    (3, 918),
                    (333, 128),
                    (500, 295),
                    (999, 826),
                ][..],
                431590185459355288u64,
            ),
            (
                1000,
                42,
                14,
                &[
                    (0, 983),
                    (1, 984),
                    (2, 25),
                    (3, 858),
                    (333, 260),
                    (500, 491),
                    (999, 995),
                ][..],
                14768408891105257628,
            ),
            (
                65536,
                1,
                6,
                &[
                    (0, 13587),
                    (1, 15636),
                    (2, 13589),
                    (3, 13590),
                    (21845, 36904),
                    (32768, 46355),
                    (65535, 2846),
                ][..],
                18101779850978688256,
            ),
            (
                10,
                3735928559,
                14,
                &[(0, 1), (1, 0), (2, 9), (3, 2), (5, 4), (9, 8)][..],
                14723654346671298403,
            ),
        ] {
            let br = BlackRock2::try_new(range, seed, rounds).unwrap();
            for &(i, want) in spots {
                assert_eq!(
                    br.shuffle(i),
                    want,
                    "range={range} seed={seed} rounds={rounds} i={i}"
                );
                assert_eq!(br.unshuffle(want), i);
            }
            let mut got = 0u64;
            for i in 0..range.min(50000) {
                got = got.wrapping_mul(1099511628211)
                    ^ br.shuffle(i).wrapping_add(0x9e3779b97f4a7c15);
            }
            assert_eq!(got, acc, "range={range} seed={seed} rounds={rounds}");
        }
    }

    #[test]
    fn rejects_bad_params() {
        assert_eq!(
            BlackRock2::try_new(0, 1, 6),
            Err(BlackRock2Error::EmptyRange)
        );
        assert_eq!(
            BlackRock2::try_new(10, 1, 64),
            Err(BlackRock2Error::TooManyRounds)
        );
    }
}
