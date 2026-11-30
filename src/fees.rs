//! Fee estimates can't be proven, only compared. Normal sends use the median
//! across sources; time-critical ones (6 blocks or sooner, which is what
//! force-closes and justice transactions ask for) use the highest.
//!
//! With three or more sources, the top figure counts only up to twice the
//! next one, so one explorer can't set the answer alone. One explorer saying
//! 1,999 sat/vB while the rest say 1 would otherwise make LND pay up to its
//! whole sweep budget (it starts sweeps at `estimatesmartfee`, and its justice
//! transaction uses `estimatesmartfee 2` as is). Two sources that agree are
//! believed, and a spike seen first by one source raises the answer to twice
//! the next until another source catches up.
//!
//! With only two sources there's no way to tell which one is wrong, so we pay
//! the higher one, as before: an underpaid justice transaction can lose the
//! channel, while an overpaid one is limited by the ceiling.

use crate::source::FeeMap;

/// The relay floor: 1 sat/vB.
pub const FLOOR_SAT_VB: f64 = 1.0;
/// Targets at or below this count as time-critical.
pub const URGENT_TARGET: u16 = 6;
/// Sources further apart than this (highest / lowest) raise an alarm, and with
/// three or more sources the top one counts only up to this many times the next.
pub const DISAGREEMENT_RATIO: f64 = 2.0;

/// One source's estimate for `target`: the entry for the largest target that
/// is not slower than asked for, or its fastest entry if all are slower.
pub fn pick(map: &FeeMap, target: u16) -> Option<f64> {
    map.range(..=target)
        .next_back()
        .or_else(|| map.iter().next())
        .map(|(_, v)| *v)
}

/// With at least this many estimates, the top one is capped against the next.
pub const MIN_SOURCES_TO_CAP: usize = 3;

/// Combine sources' estimates for `target` into one sat/vB figure.
pub fn aggregate(values: &[f64], target: u16, ceiling: f64) -> Option<f64> {
    let mut v: Vec<f64> = values
        .iter()
        .copied()
        .filter(|x| x.is_finite() && *x > 0.0)
        .collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let top = v.len() - 1;
    let k = if target <= URGENT_TARGET {
        top
    } else {
        // The upper middle for an even count: when unsure, pay a little more.
        v.len() / 2
    };
    let chosen = if k == top && v.len() >= MIN_SOURCES_TO_CAP {
        v[k].min(v[k - 1] * DISAGREEMENT_RATIO)
    } else {
        v[k]
    };
    Some(chosen.clamp(FLOOR_SAT_VB, ceiling.max(FLOOR_SAT_VB)))
}

/// True when the sources' estimates are too far apart to trust quietly.
pub fn disagree(values: &[f64]) -> bool {
    let v: Vec<f64> = values
        .iter()
        .copied()
        .filter(|x| x.is_finite() && *x > 0.0)
        .collect();
    let (Some(min), Some(max)) = (
        v.iter().copied().reduce(f64::min),
        v.iter().copied().reduce(f64::max),
    ) else {
        return false;
    };
    max / min > DISAGREEMENT_RATIO
}

/// sat/vB to bitcoind's BTC per kvB, rounded to whole satoshis per kvB.
pub fn sat_vb_to_btc_kvb(sat_vb: f64) -> f64 {
    (sat_vb * 1000.0).round() / 1e8
}
