//! FxHash (алгоритм `rustc-hash`, как в компиляторе): быстрый хешер для внутренних хеш-таблиц
//! движка (дедуп ответов, таблица TCP-соединений). Результат зависит только от входных байтов,
//! но не обязан совпадать с SipHash — таблицы внутренние, порядок итерации у них не специфицирован.

use std::hash::{BuildHasherDefault, Hasher};

/// Множитель FxHash (константа rustc-hash).
const K: u64 = 0x517c_c1b7_2722_0a95;

/// FxHasher: состояние — один `u64`, обновляется на каждом 8-байтном слове.
#[derive(Clone)]
pub struct FxHasher {
    hash: u64,
}

impl Default for FxHasher {
    fn default() -> Self {
        FxHasher { hash: 0 }
    }
}

impl FxHasher {
    #[inline(always)]
    fn add_to_hash(&mut self, w: u64) {
        self.hash = (self.hash.rotate_left(5) ^ w).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add_to_hash(u64::from_le_bytes(c.try_into().unwrap()));
        }
        bytes = chunks.remainder();
        if !bytes.is_empty() {
            let mut buf = [0u8; 8];
            buf[..bytes.len()].copy_from_slice(bytes);
            self.add_to_hash(u64::from_le_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

/// `BuildHasher` для `HashMap`/`HashSet` с [`FxHasher`]: `HashMap<K, V, BuildHasherDefault<FxHasher>>`.
pub type FxBuild = BuildHasherDefault<FxHasher>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn deterministic_and_distributes() {
        let h = |b: &[u8]| {
            let mut x = FxHasher::default();
            x.write(b);
            x.finish()
        };
        assert_eq!(h(b"abc"), h(b"abc"));
        assert_ne!(h(b"abc"), h(b"abd"));
        // 100k ключей: коллизий быть не должно, распределение по младшим битам равномерное.
        let mut set = HashSet::new();
        for i in 0..100_000u64 {
            set.insert(h(&i.to_le_bytes()) & 0xFFFF);
        }
        assert!(set.len() > 60_000, "poor low-bit distribution: {}", set.len());
    }
}
