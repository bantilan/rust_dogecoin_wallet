//! Local benchmark harness: real `Instant` timings for keygen/sign/verify
//! per available backend, plus commitment + carrier codec throughput.
//!
//! Nothing here touches the network. Iteration counts are small for slow PQ
//! keygen (Falcon) and larger for cheap ops, so `cargo test` stays under a
//! minute while still measuring real work. Export with [`to_json`]/[`to_csv`].

use std::time::Instant;

use serde::Serialize;

use crate::crypto::{Algorithm, SignatureScheme, ALL_ALGORITHMS};

/// One measured operation.
#[derive(Debug, Clone, Serialize)]
pub struct BenchSample {
    pub algorithm: String,
    pub op: String,
    pub iters: u32,
    pub total_ms: f64,
    pub avg_us: f64,
    /// False when the backend is unavailable (no timings measured).
    pub available: bool,
    pub note: String,
}

impl BenchSample {
    fn timed(algorithm: &str, op: &str, iters: u32, total_ms: f64) -> Self {
        Self {
            algorithm: algorithm.to_string(),
            op: op.to_string(),
            iters,
            total_ms,
            avg_us: if iters == 0 {
                0.0
            } else {
                total_ms * 1000.0 / iters as f64
            },
            available: true,
            note: String::new(),
        }
    }

    fn unavailable(algorithm: &str, op: &str, note: &str) -> Self {
        Self {
            algorithm: algorithm.to_string(),
            op: op.to_string(),
            iters: 0,
            total_ms: 0.0,
            avg_us: 0.0,
            available: false,
            note: note.to_string(),
        }
    }
}

fn time_iters(iters: u32, mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    start.elapsed().as_secs_f64() * 1000.0
}

/// Benchmark every scheme in [`ALL_ALGORITHMS`] (+ commitment/carrier codecs).
/// Slow PQ keygen uses few iterations; cheap ops use more.
pub fn run_benchmark() -> Vec<BenchSample> {
    let mut out = Vec::new();
    for algorithm in ALL_ALGORITHMS {
        let scheme = crate::crypto::scheme(algorithm);
        out.extend(bench_scheme(scheme.as_ref()));
    }
    out.push(bench_commitment());
    out.push(bench_carrier());
    out
}

fn bench_scheme(scheme: &dyn SignatureScheme) -> Vec<BenchSample> {
    let name = scheme.algorithm().name().to_string();
    if !scheme.is_available() {
        return vec![BenchSample::unavailable(
            &name,
            "keygen/sign/verify",
            "backend unavailable in this build (needs native lib)",
        )];
    }
    let is_pq = scheme.algorithm().is_pq();
    let (keygen_iters, sign_iters) = match scheme.algorithm() {
        Algorithm::Ecdsa => (200, 500),
        Algorithm::Falcon512 => (2, 5),
        Algorithm::Dilithium2 => (5, 10),
        Algorithm::RaccoonG44 => (1, 1),
    };
    let mut samples = Vec::new();

    let mut last_kp = None;
    let total_ms = time_iters(keygen_iters, || {
        last_kp = Some(scheme.keygen().expect("bench keygen"));
    });
    samples.push(BenchSample::timed(&name, "keygen", keygen_iters, total_ms));
    let kp = last_kp.unwrap();

    // Sign: ECDSA needs a 32-byte digest; PQ schemes accept any length, and
    // production passes the 32-byte sighash32, so bench exactly that.
    let msg = if is_pq {
        vec![0xABu8; 32]
    } else {
        vec![0xCDu8; 32]
    };
    let sk = kp.sk.as_bytes().to_vec();
    let mut last_sig = Vec::new();
    let total_ms = time_iters(sign_iters, || {
        last_sig = scheme.sign(&sk, &msg).expect("bench sign");
    });
    samples.push(BenchSample::timed(&name, "sign", sign_iters, total_ms));

    let pk = kp.pk.clone();
    let total_ms = time_iters(sign_iters, || {
        assert!(scheme.verify(&pk, &msg, &last_sig).expect("bench verify"));
    });
    samples.push(BenchSample::timed(&name, "verify", sign_iters, total_ms));
    samples
}

fn bench_commitment() -> BenchSample {
    let pk = vec![0x11u8; 1312];
    let sig = vec![0x22u8; 2420];
    let total_ms = time_iters(2000, || {
        let _ = crate::crypto::commitment::commitment32(&pk, &sig);
    });
    BenchSample::timed("commitment", "sha256(pk||sig)+build", 2000, total_ms)
}

fn bench_carrier() -> BenchSample {
    // Raccoon-scale FULL exercises the 24-part path without the native backend.
    let pk = vec![0x11u8; 16144];
    let sig = vec![0x22u8; 20768];
    let parts = crate::carrier::chunk_full(Algorithm::RaccoonG44, &pk, &sig).unwrap();
    let scripts: Vec<Vec<u8>> = parts
        .iter()
        .map(crate::carrier::build_part_scriptsig)
        .collect();
    let total_ms = time_iters(5, || {
        let parsed: Vec<_> = scripts
            .iter()
            .map(|s| crate::carrier::parse_part_scriptsig(s).unwrap())
            .collect();
        let _ = crate::carrier::reassemble(&parsed).unwrap();
    });
    BenchSample::timed("carrier", "parse+reassemble-24-parts", 5, total_ms)
}

/// Serialize samples as pretty JSON.
pub fn to_json(samples: &[BenchSample]) -> String {
    serde_json::to_string_pretty(samples).unwrap_or_else(|_| "[]".to_string())
}

/// Serialize samples as CSV (`algorithm,op,iters,total_ms,avg_us,available,note`).
pub fn to_csv(samples: &[BenchSample]) -> String {
    let mut s = String::from("algorithm,op,iters,total_ms,avg_us,available,note\n");
    for b in samples {
        s.push_str(&format!(
            "{},{},{},{:.3},{:.1},{},{}\n",
            b.algorithm, b.op, b.iters, b.total_ms, b.avg_us, b.available, b.note
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_runs_and_exports() {
        let samples = run_benchmark();
        // ecdsa(3) + falcon(3) + dilithium(3) + raccoon(1) + commitment + carrier.
        assert_eq!(samples.len(), 3 + 3 + 3 + 1 + 1 + 1);
        for s in &samples {
            if s.available {
                assert!(
                    s.iters > 0 && s.total_ms > 0.0,
                    "no work measured for {}",
                    s.op
                );
            }
        }
        let json = to_json(&samples);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), samples.len());
        let csv = to_csv(&samples);
        assert!(csv.starts_with("algorithm,op,iters,total_ms,avg_us,available,note\n"));
        assert_eq!(csv.lines().count(), samples.len() + 1);
        // Raccoon row exists but is honestly unavailable in stub builds.
        let raccoon: Vec<_> = samples
            .iter()
            .filter(|s| s.algorithm == "raccoong44")
            .collect();
        assert_eq!(raccoon.len(), 1);
        assert_eq!(
            raccoon[0].available,
            crate::crypto::scheme(Algorithm::RaccoonG44).is_available()
        );
    }
}
