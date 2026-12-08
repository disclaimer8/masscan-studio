//! Замеры `blackrock_benchmark` и `blackrock2_benchmark` C
//! (`src/crypto-blackrock.c:331-367`, `src/crypto-blackrock2.c:480-524`): 5 млн
//! перестановок индексов `0..ITERATIONS` на фиксированных range и seed 1. Возвращается
//! скорость в миллионах итераций в секунду; `None` — недостижимая в C ветка `if (result)`
//! при нулевой сумме результатов.

use std::time::Instant;

use crate::blackrock::{BlackRock, BlackRockError};
use crate::blackrock2::{BlackRock2, BlackRock2Error};

const ITERATIONS: u64 = 5_000_000;

fn rate_million(result: u64, elapsed_secs: f64) -> Option<f64> {
    if result == 0 {
        return None;
    }
    Some(ITERATIONS as f64 / elapsed_secs / 1_000_000.0)
}

/// `blackrock_benchmark(rounds)`: range `0x012356789123`, seed 1.
pub fn benchmark_blackrock(rounds: u32) -> Result<Option<f64>, BlackRockError> {
    let br = BlackRock::try_new(0x0123_5678_9123, 1, rounds)?;
    let start = Instant::now();
    let mut result = 0u64;
    for i in 0..ITERATIONS {
        result = result.wrapping_add(br.shuffle(i));
    }
    Ok(rate_million(result, start.elapsed().as_secs_f64()))
}

/// `blackrock2_benchmark(rounds)`: range `0x010356789123`, seed 1.
pub fn benchmark_blackrock2(rounds: u32) -> Result<Option<f64>, BlackRock2Error> {
    let br = BlackRock2::try_new(0x0103_5678_9123, 1, rounds)?;
    let start = Instant::now();
    let mut result = 0u64;
    for i in 0..ITERATIONS {
        result = result.wrapping_add(br.shuffle(i));
    }
    Ok(rate_million(result, start.elapsed().as_secs_f64()))
}
