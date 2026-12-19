//! The verifier's WHIR query table and ladder against the search that they come from.
//!
//! The search steers in floating point, so it runs only here: the verifier and the prover read the table.

mod search;

use search::WhirLevelConfig;
use verifier::{MAX_LOG_INV_RATE, MAX_STACKED_LOG, MIN_LOG_INV_RATE, MIN_STACKED_LOG};

/// Every admitted `(rate, stack size)`, rate first.
fn shapes() -> impl Iterator<Item = (usize, usize)> {
    (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE)
        .flat_map(|rate| (MIN_STACKED_LOG..=MAX_STACKED_LOG).map(move |log_n| (rate, log_n)))
}

#[test]
fn whir_query_table_matches_the_search() {
    for (rate, log_n) in shapes() {
        let levels = search::levels(log_n, rate);
        let column = |f: fn(&WhirLevelConfig) -> usize| levels.iter().map(f).collect::<Vec<_>>();
        assert_eq!(
            verifier::whir_queries(log_n, rate),
            Some(&column(|lv| lv.queries)[..]),
            "rate {rate}, log_n {log_n}: crates/verifier's WHIR_QUERIES is stale"
        );
        let table = verifier::derive_config(log_n, rate).unwrap();
        assert_eq!(
            (table.folds, table.log_inv_rates),
            (column(|lv| lv.k), column(|lv| lv.log_inv_rate)),
            "rate {rate}, log_n {log_n}: crates/verifier's ladder differs from the search's"
        );
    }
}
