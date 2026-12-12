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
//! channel, while an overpaid one is limited by the ceiling. For any number
//! of sources, [`decision`] also shows a band-capped figure (`proposed`) on
//! /status. It is never served.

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
    aggregate_sorted(&sorted_quotes(values), target, ceiling)
}

fn sorted_quotes(values: &[f64]) -> Vec<f64> {
    let mut quotes: Vec<_> = values
        .iter()
        .copied()
        .filter(|x| x.is_finite() && *x > 0.0)
        .collect();
    quotes.sort_by(f64::total_cmp);
    quotes
}

fn aggregate_sorted(quotes: &[f64], target: u16, ceiling: f64) -> Option<f64> {
    let high = *quotes.last()?;
    let chosen = if target > URGENT_TARGET {
        // Upper median for an even number of quotes.
        quotes[quotes.len() / 2]
    } else if quotes.len() >= MIN_SOURCES_TO_CAP {
        high.min(DISAGREEMENT_RATIO * quotes[quotes.len() - 2])
    } else {
        high
    };
    Some(chosen.clamp(FLOOR_SAT_VB, ceiling.max(FLOOR_SAT_VB)))
}

#[derive(Debug, serde::Serialize)]
pub struct Decision {
    pub quotes: usize,
    /// Valid quotes at or above the configured ceiling, for the alarm only.
    #[serde(skip)]
    pub at_ceiling: usize,
    pub low: Option<f64>,
    pub high: Option<f64>,
    pub served: Option<f64>,
    pub proposed: Option<f64>,
}

impl Decision {
    pub fn disagreement(&self) -> bool {
        self.low.zip(self.high).is_some_and(too_far_apart)
    }
}

/// Compared after the relay floor, as served: 0.25 and 1 sat/vB both serve 1,
/// so they don't disagree.
fn too_far_apart((low, high): (f64, f64)) -> bool {
    high.max(FLOOR_SAT_VB) / low.max(FLOOR_SAT_VB) > DISAGREEMENT_RATIO
}

/// Compute the wallet estimate and the status-only proposal from the same quotes.
pub fn decision(values: &[f64], target: u16, ceiling: f64, p75: Option<f64>) -> Decision {
    let v = sorted_quotes(values);
    let served = aggregate_sorted(&v, target, ceiling);
    let low = v.first().copied();
    let proposed = served.zip(low).map(|(served, low)| {
        let multiplier = if target <= URGENT_TARGET { 2. } else { 1. };
        let cap = (multiplier * p75.unwrap_or_default()).max(50.);
        // The band must never pull the estimate below the lowest quote.
        served
            .min(cap.max(low))
            .clamp(FLOOR_SAT_VB, ceiling.max(FLOOR_SAT_VB))
    });
    Decision {
        quotes: v.len(),
        at_ceiling: v.iter().filter(|&&q| q >= ceiling).count(),
        low,
        high: v.last().copied(),
        served,
        proposed,
    }
}

/// True when the sources' estimates are too far apart to trust quietly.
pub fn disagree(values: &[f64]) -> bool {
    let quotes = sorted_quotes(values);
    quotes
        .first()
        .copied()
        .zip(quotes.last().copied())
        .is_some_and(too_far_apart)
}

/// The inputs retained from an already verified body. Height and time come
/// from the best chain at observation time, including after a reorg.
#[derive(Clone, Copy)]
pub struct BlockSummary {
    pub coinbase_sum: u64,
    pub weight: u64,
    pub nonempty: bool,
}

impl BlockSummary {
    pub fn from_block(block: &bitcoin::Block) -> Option<Self> {
        let coinbase_sum = block
            .txdata
            .first()?
            .output
            .iter()
            .try_fold(0u64, |sum, out| sum.checked_add(out.value.to_sat()))?;
        (coinbase_sum <= bitcoin::Amount::MAX_MONEY.to_sat()).then(|| Self {
            coinbase_sum,
            weight: block.weight().to_wu(),
            nonempty: block.txdata.len() > 1,
        })
    }

    fn claimed_rate(self, network: bitcoin::Network, height: u32) -> (u64, u64) {
        // from_block keeps these in range, but the fields are public: never
        // overflow or divide by zero on a summary built by hand.
        if self.weight == 0 {
            return (0, 1);
        }
        (
            self.coinbase_sum
                .saturating_sub(subsidy(network, height))
                .saturating_mul(4),
            self.weight,
        )
    }

    pub fn observation(self, network: bitcoin::Network, height: u32) -> f64 {
        let (n, d) = self.claimed_rate(network, height);
        n as f64 / d as f64
    }
}

pub fn subsidy(network: bitcoin::Network, height: u32) -> u64 {
    let interval = match network {
        bitcoin::Network::Regtest => 150,
        // Mainnet, testnets and signet all halve every 210,000 blocks (Core's
        // chainparams). Never panic here: a status read must not crash.
        _ => 210_000,
    };
    5_000_000_000u64.checked_shr(height / interval).unwrap_or(0)
}

#[derive(Default)]
pub struct FeeBand {
    pub p25: Option<f64>,
    pub p75: Option<f64>,
    pub reason: Option<&'static str>,
    pub positive: usize,
    pub zero: usize,
    pub empty: usize,
    pub missing: usize,
    pub unsummarized: usize,
}

pub const BAND_HEIGHTS: u32 = 12;

/// Rows give the height, header time and verified body data in the selected
/// window. The outer option records whether a body was verified. The inner
/// option contains its summary if one could be computed.
pub fn band(
    network: bitcoin::Network,
    now: u64,
    tip_time: u64,
    rows: impl Iterator<Item = (u32, u64, Option<Option<BlockSummary>>)>,
) -> FeeBand {
    let mut band = FeeBand::default();
    let mut rates = Vec::new();
    for (height, time, body) in rows {
        if time > now || now - time > 3 * 3600 {
            continue;
        }
        match body {
            None => band.missing += 1,
            Some(None) => band.unsummarized += 1,
            Some(Some(body)) if !body.nonempty => band.empty += 1,
            Some(Some(body)) => {
                let rate = body.claimed_rate(network, height);
                if rate.0 == 0 {
                    band.zero += 1;
                } else {
                    rates.push(rate);
                }
            }
        }
    }
    band.positive = rates.len();
    band.reason = if tip_time > now {
        Some("tip timestamp is in the future")
    } else if now - tip_time >= 90 * 60 {
        Some("tip is at least 90 minutes old")
    } else if rates.len() < 6 {
        Some("fewer than six positive observations")
    } else {
        // Compare exact fractions. Convert to sat/vB only after selecting the ranks.
        rates.sort_unstable_by(|&(a, b), &(c, d)| {
            (u128::from(a) * u128::from(d)).cmp(&(u128::from(b) * u128::from(c)))
        });
        let percentile = |quarter: usize| {
            let (n, d) = rates[(quarter * rates.len()).div_ceil(4) - 1];
            Some(n as f64 / d as f64)
        };
        band.p25 = percentile(1);
        band.p75 = percentile(3);
        None
    };
    band
}

/// sat/vB to bitcoind's BTC per kvB, rounded to whole satoshis per kvB.
pub fn sat_vb_to_btc_kvb(sat_vb: f64) -> f64 {
    (sat_vb * 1000.0).round() / 1e8
}
