//! leanPCS's query counts, fold grinds and ladder against the search that they come from.
//!
//! The search steers in floating point, so it runs only here: the verifier and the prover read the tables. leanVM's own
//! test also compares them with its Lean verifier: `tools/spec/compare.sh parameters` runs that on this crate.

mod search;

use lean_pcs::{MAX_VARIABLES, MIN_VARIABLES, config};

#[test]
fn whir_query_table_matches_the_search() {
    for log_n in MIN_VARIABLES..=MAX_VARIABLES {
        let levels = search::levels(log_n);
        let config = config(log_n).unwrap_or_else(|| panic!("log_n {log_n}: no configuration"));
        let column = |f: fn(&search::WhirLevelConfig) -> usize| levels.iter().map(f).collect::<Vec<_>>();
        assert_eq!(
            (config.queries, config.fold_grinding_bits),
            (
                &column(|lv| lv.queries)[..],
                levels.iter().map(|lv| lv.fold_grinding_bits).collect()
            ),
            "log_n {log_n}: crates/lean_pcs's WHIR_QUERIES or WHIR_FOLD_GRINDING is stale"
        );
        assert_eq!(
            (config.folds, config.log_inv_rates),
            (column(|lv| lv.fold), column(|lv| lv.log_inv_rate)),
            "log_n {log_n}: the ladder differs from the search's"
        );
    }
}
