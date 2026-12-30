use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BimodalityResult {
    pub is_scale_invariant_bimodal: bool,
    pub ashman_d: f64,
    pub ratio_med: f64,
    pub sawtooth_cycles: usize,
    pub low_med_s: f64,
    pub high_med_s: f64,
    pub low_count: usize,
    pub high_count: usize,
}

impl Default for BimodalityResult {
    fn default() -> Self {
        Self {
            is_scale_invariant_bimodal: false,
            ashman_d: 0.0,
            ratio_med: 1.0,
            sawtooth_cycles: 0,
            low_med_s: 0.0,
            high_med_s: 0.0,
            low_count: 0,
            high_count: 0,
        }
    }
}

fn median(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

fn sample_var(vals: &[f64], mean: f64) -> f64 {
    if vals.len() < 2 {
        return 0.02;
    }
    let sum_sq: f64 = vals.iter().map(|v| (v - mean) * (v - mean)).sum();
    (sum_sq / (vals.len() - 1) as f64).max(0.02)
}

/// Scale-invariant log-space bimodality (1D Otsu split + Ashman's D + sawtooth cycles).
/// Detects autonomous AI agent burst/think-pause alternation whether pauses are 2.5s or 45s.
pub fn compute_log_bimodality(inter_arrivals: &[f64]) -> BimodalityResult {
    if inter_arrivals.len() < 8 {
        return BimodalityResult::default();
    }

    let logs: Vec<f64> = inter_arrivals
        .iter()
        .map(|&d| d.max(0.001).log10())
        .collect();
    let mut sorted_logs = logs.clone();
    sorted_logs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let n = sorted_logs.len();
    let mut best_bc_var = -1.0_f64;
    let mut best_thresh = sorted_logs[n / 2];

    for k in 3..=(n - 2) {
        let low = &sorted_logs[..k];
        let high = &sorted_logs[k..];
        let w0 = low.len() as f64 / n as f64;
        let w1 = high.len() as f64 / n as f64;
        let m0: f64 = low.iter().sum::<f64>() / low.len() as f64;
        let m1: f64 = high.iter().sum::<f64>() / high.len() as f64;
        let bc_var = w0 * w1 * (m0 - m1) * (m0 - m1);
        if bc_var > best_bc_var {
            best_bc_var = bc_var;
            best_thresh = (sorted_logs[k - 1] + sorted_logs[k]) / 2.0;
        }
    }

    let mut low_logs = Vec::new();
    let mut high_logs = Vec::new();
    let mut low_raw = Vec::new();
    let mut high_raw = Vec::new();
    let mut labels = Vec::with_capacity(n);

    for (&dt, &lv) in inter_arrivals.iter().zip(logs.iter()) {
        if lv <= best_thresh {
            low_logs.push(lv);
            low_raw.push(dt);
            labels.push(0u8);
        } else {
            high_logs.push(lv);
            high_raw.push(dt);
            labels.push(1u8);
        }
    }

    if low_logs.len() < 3 || high_logs.len() < 2 {
        return BimodalityResult::default();
    }

    let m0: f64 = low_logs.iter().sum::<f64>() / low_logs.len() as f64;
    let m1: f64 = high_logs.iter().sum::<f64>() / high_logs.len() as f64;
    let v0 = sample_var(&low_logs, m0);
    let v1 = sample_var(&high_logs, m1);

    let ashman_d = (2.0_f64).sqrt() * (m1 - m0).abs() / ((v0 + v1) / 2.0).sqrt();
    let low_med = median(&low_raw);
    let high_med = median(&high_raw);
    let ratio_med = high_med / low_med.max(0.001);

    let transitions = labels.windows(2).filter(|w| w[0] != w[1]).count();
    let sawtooth_cycles = transitions / 2;

    let is_bimodal = ashman_d >= 2.2
        && ratio_med >= 15.0
        && high_med >= 1.5
        && low_med <= 0.35
        && sawtooth_cycles >= 2;

    BimodalityResult {
        is_scale_invariant_bimodal: is_bimodal,
        ashman_d: (ashman_d * 1000.0).round() / 1000.0,
        ratio_med: (ratio_med * 100.0).round() / 100.0,
        sawtooth_cycles,
        low_med_s: (low_med * 10000.0).round() / 10000.0,
        high_med_s: (high_med * 1000.0).round() / 1000.0,
        low_count: low_raw.len(),
        high_count: high_raw.len(),
    }
}
