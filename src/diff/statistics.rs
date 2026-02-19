//! Statistical comparison for multi-run differential profiling.
//!
//! Welch's t-test for comparing two sets of profiling runs with
//! unequal variances. No external crate needed — ~30 lines of math.

/// Result of a multi-run statistical comparison for one region.
#[derive(Clone, Debug, serde::Serialize)]
pub struct StatisticalDiff {
    pub region: String,
    pub baseline_mean_cycles: f64,
    pub baseline_std: f64,
    pub current_mean_cycles: f64,
    pub current_std: f64,
    pub pct_change: f64,
    /// Welch's t-statistic
    pub t_statistic: f64,
    /// Two-tailed p-value (approximate)
    pub p_value: f64,
    /// Whether the change is statistically significant (p < 0.05)
    pub significant: bool,
}

/// Compare multiple baseline runs against multiple current runs.
///
/// Each path should point to a JSON export file. Returns per-region
/// statistical diffs with p-values.
#[cfg(feature = "profiling")]
pub fn compare_runs(
    baseline_paths: &[&std::path::Path],
    current_paths: &[&std::path::Path],
) -> Result<Vec<StatisticalDiff>, String> {
    use hashbrown::HashMap;
    use crate::export::json::ExportDocument;

    // Collect per-region cycle counts from all runs
    let mut baseline_cycles: HashMap<String, Vec<f64>> = HashMap::new();
    let mut current_cycles: HashMap<String, Vec<f64>> = HashMap::new();

    for path in baseline_paths {
        let doc = ExportDocument::read_json(path)?;
        if let Some(tree) = &doc.regions {
            collect_region_cycles(tree, &mut baseline_cycles);
        }
    }

    for path in current_paths {
        let doc = ExportDocument::read_json(path)?;
        if let Some(tree) = &doc.regions {
            collect_region_cycles(tree, &mut current_cycles);
        }
    }

    // Compute statistical diffs for regions present in both
    let mut results = Vec::new();
    for (region, base_vals) in &baseline_cycles {
        if let Some(curr_vals) = current_cycles.get(region) {
            if base_vals.len() >= 2 && curr_vals.len() >= 2 {
                let result = welch_test(region, base_vals, curr_vals);
                results.push(result);
            }
        }
    }

    results.sort_by(|a, b| a.p_value.partial_cmp(&b.p_value).unwrap_or(std::cmp::Ordering::Equal));
    Ok(results)
}

#[cfg(feature = "profiling")]
fn collect_region_cycles(node: &crate::regions::RegionNode, map: &mut hashbrown::HashMap<String, Vec<f64>>) {
    for child in &node.children {
        map.entry(child.name.clone())
            .or_default()
            .push(child.counters.cycles as f64);
        collect_region_cycles(child, map);
    }
}

/// Welch's t-test for two independent samples with unequal variances.
#[cfg(feature = "profiling")]
fn welch_test(region: &str, a: &[f64], b: &[f64]) -> StatisticalDiff {
    let n_a = a.len() as f64;
    let n_b = b.len() as f64;

    let mean_a = a.iter().sum::<f64>() / n_a;
    let mean_b = b.iter().sum::<f64>() / n_b;

    let var_a = a.iter().map(|x| (x - mean_a).powi(2)).sum::<f64>() / (n_a - 1.0);
    let var_b = b.iter().map(|x| (x - mean_b).powi(2)).sum::<f64>() / (n_b - 1.0);

    let se = (var_a / n_a + var_b / n_b).sqrt();
    let t = if se > 0.0 { (mean_b - mean_a) / se } else { 0.0 };

    // Welch-Satterthwaite degrees of freedom
    let s2a_n = var_a / n_a;
    let s2b_n = var_b / n_b;
    let numerator = (s2a_n + s2b_n).powi(2);
    let denominator = s2a_n.powi(2) / (n_a - 1.0) + s2b_n.powi(2) / (n_b - 1.0);
    let df = if denominator > 0.0 { numerator / denominator } else { 1.0 };

    // Approximate two-tailed p-value using the t-distribution
    let p = approx_t_pvalue(t.abs(), df);

    let pct_change = if mean_a > 0.0 {
        (mean_b - mean_a) / mean_a * 100.0
    } else {
        0.0
    };

    StatisticalDiff {
        region: region.to_string(),
        baseline_mean_cycles: mean_a,
        baseline_std: var_a.sqrt(),
        current_mean_cycles: mean_b,
        current_std: var_b.sqrt(),
        pct_change,
        t_statistic: t,
        p_value: p,
        significant: p < 0.05,
    }
}

/// Approximate two-tailed p-value for Student's t-distribution.
///
/// Uses the regularized incomplete beta function approximation.
/// Accurate to ~2 decimal places for df > 2.
#[cfg(feature = "profiling")]
fn approx_t_pvalue(t: f64, df: f64) -> f64 {
    // Use the relationship: p = I_{df/(df+t²)}(df/2, 1/2)
    let x = df / (df + t * t);

    // Approximation via continued fraction for the regularized incomplete beta
    // For simplicity, use a normal approximation for large df
    if df > 30.0 {
        // For large df, t-distribution ≈ normal distribution
        // Use complementary error function approximation
        let z = t;
        let p = erfc_approx(z / std::f64::consts::SQRT_2);
        return p; // already two-tailed-ish since erfc gives 2*Phi(-|z|)
    }

    // For small df, use a simple numeric approximation
    // Based on the Hill (1970) algorithm
    let a = df / 2.0;
    let b = 0.5;
    incomplete_beta_regularized(x, a, b)
}

/// Approximate regularized incomplete beta function I_x(a, b).
#[cfg(feature = "profiling")]
fn incomplete_beta_regularized(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 { return 0.0; }
    if x >= 1.0 { return 1.0; }

    // Simple series expansion (converges for x < (a+1)/(a+b+2))
    let mut sum = 0.0;
    let mut term = 1.0;
    let n_terms = 100;

    for n in 0..n_terms {
        if n > 0 {
            term *= (x * (n as f64 + a - 1.0) * (n as f64 - b)) /
                    ((n as f64) * (n as f64 + a));
            if term.abs() < 1e-12 { break; }
        }
        sum += term / (a + n as f64);
    }

    let log_beta = ln_gamma(a) + ln_gamma(b) - ln_gamma(a + b);
    let result = x.powf(a) * (1.0 - x).powf(b) * sum / log_beta.exp();
    result.clamp(0.0, 1.0)
}

/// Approximate complementary error function.
#[cfg(feature = "profiling")]
fn erfc_approx(x: f64) -> f64 {
    // Horner form of the rational approximation (Abramowitz & Stegun 7.1.26)
    let t = 1.0 / (1.0 + 0.3275911 * x.abs());
    let poly = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let result = poly * (-x * x).exp();
    if x >= 0.0 { result } else { 2.0 - result }
}

/// Stirling's approximation for ln(Gamma(x)).
#[cfg(feature = "profiling")]
fn ln_gamma(x: f64) -> f64 {
    if x <= 0.0 { return 0.0; }
    // Lanczos approximation (g=7, n=9 coefficients)
    let g = 7.0;
    let c = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];

    let x = x - 1.0;
    let mut sum = c[0];
    for (i, &coeff) in c.iter().enumerate().skip(1) {
        sum += coeff / (x + i as f64);
    }

    let t = x + g + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + sum.ln()
}
