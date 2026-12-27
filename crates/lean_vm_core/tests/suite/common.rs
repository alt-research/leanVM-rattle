//! The programs in `tests/suite/compiled`, as leanVM's back end in Lean compiled them.

/// Each program in `isa`'s line format.
pub const PROGRAMS: [(&str, &str); 61] = [
    ("conditionals", include_str!("compiled/conditionals.txt")),
    ("const_params", include_str!("compiled/const_params.txt")),
    ("copy_arm_temporary", include_str!("compiled/copy_arm_temporary.txt")),
    (
        "copy_assert_one_path",
        include_str!("compiled/copy_assert_one_path.txt"),
    ),
    ("copy_failing_assert", include_str!("compiled/copy_failing_assert.txt")),
    ("copy_join", include_str!("compiled/copy_join.txt")),
    ("copy_one_path", include_str!("compiled/copy_one_path.txt")),
    ("duplex_step", include_str!("compiled/duplex_step.txt")),
    ("duplex_step_heap", include_str!("compiled/duplex_step_heap.txt")),
    ("empty", include_str!("compiled/empty.txt")),
    ("failed_assert", include_str!("compiled/failed_assert.txt")),
    ("fibonacci", include_str!("compiled/fibonacci.txt")),
    ("fibonacci_bench", include_str!("compiled/fibonacci_bench.txt")),
    ("field_div", include_str!("compiled/field_div.txt")),
    (
        "fused_match_arguments_first",
        include_str!("compiled/fused_match_arguments_first.txt"),
    ),
    (
        "fused_match_selector_first",
        include_str!("compiled/fused_match_selector_first.txt"),
    ),
    ("g_power_array_index", include_str!("compiled/g_power_array_index.txt")),
    ("hash_heap_chain", include_str!("compiled/hash_heap_chain.txt")),
    ("hash_slices", include_str!("compiled/hash_slices.txt")),
    (
        "heap_buf_after_a_call",
        include_str!("compiled/heap_buf_after_a_call.txt"),
    ),
    (
        "heap_buf_after_call_in_branch",
        include_str!("compiled/heap_buf_after_call_in_branch.txt"),
    ),
    (
        "heap_buf_after_chain",
        include_str!("compiled/heap_buf_after_chain.txt"),
    ),
    (
        "heap_buf_after_empty_arm",
        include_str!("compiled/heap_buf_after_empty_arm.txt"),
    ),
    (
        "heap_buf_after_empty_block",
        include_str!("compiled/heap_buf_after_empty_block.txt"),
    ),
    (
        "heap_buf_around_a_call_0",
        include_str!("compiled/heap_buf_around_a_call_0.txt"),
    ),
    (
        "heap_buf_around_a_call_1",
        include_str!("compiled/heap_buf_around_a_call_1.txt"),
    ),
    (
        "heap_buf_around_a_call_2",
        include_str!("compiled/heap_buf_around_a_call_2.txt"),
    ),
    (
        "heap_buf_around_a_call_3",
        include_str!("compiled/heap_buf_around_a_call_3.txt"),
    ),
    (
        "heap_buf_around_a_call_4",
        include_str!("compiled/heap_buf_around_a_call_4.txt"),
    ),
    (
        "heap_buf_runtime_size",
        include_str!("compiled/heap_buf_runtime_size.txt"),
    ),
    (
        "heap_bufs_keep_their_order_0",
        include_str!("compiled/heap_bufs_keep_their_order_0.txt"),
    ),
    (
        "heap_bufs_keep_their_order_1",
        include_str!("compiled/heap_bufs_keep_their_order_1.txt"),
    ),
    ("heapbuf_dyn", include_str!("compiled/heapbuf_dyn.txt")),
    ("hint", include_str!("compiled/hint.txt")),
    (
        "hinted_gpow_past_the_run",
        include_str!("compiled/hinted_gpow_past_the_run.txt"),
    ),
    ("keccak_cells_run", include_str!("compiled/keccak_cells_run.txt")),
    (
        "keccak_full_final_block",
        include_str!("compiled/keccak_full_final_block.txt"),
    ),
    ("keccak_self_hash", include_str!("compiled/keccak_self_hash.txt")),
    ("keccak_state_heap", include_str!("compiled/keccak_state_heap.txt")),
    ("keccak_steps0", include_str!("compiled/keccak_steps0.txt")),
    ("keccak_steps1", include_str!("compiled/keccak_steps1.txt")),
    ("keccak_steps3", include_str!("compiled/keccak_steps3.txt")),
    ("keccak_steps512", include_str!("compiled/keccak_steps512.txt")),
    ("keccak_steps513", include_str!("compiled/keccak_steps513.txt")),
    ("keccak_two_blocks", include_str!("compiled/keccak_two_blocks.txt")),
    ("log2_ceil", include_str!("compiled/log2_ceil.txt")),
    ("log2_ceil_floor", include_str!("compiled/log2_ceil_floor.txt")),
    ("match", include_str!("compiled/match.txt")),
    ("match_arms", include_str!("compiled/match_arms.txt")),
    ("match_builtin", include_str!("compiled/match_builtin.txt")),
    (
        "match_selector_first",
        include_str!("compiled/match_selector_first.txt"),
    ),
    ("print", include_str!("compiled/print.txt")),
    (
        "range_check_complement_65536",
        include_str!("compiled/range_check_complement_65536.txt"),
    ),
    (
        "range_check_complement_runtime",
        include_str!("compiled/range_check_complement_runtime.txt"),
    ),
    (
        "range_check_past_the_prover",
        include_str!("compiled/range_check_past_the_prover.txt"),
    ),
    (
        "range_check_unwritten",
        include_str!("compiled/range_check_unwritten.txt"),
    ),
    ("runtime_loop", include_str!("compiled/runtime_loop.txt")),
    ("unwritten_heap_read", include_str!("compiled/unwritten_heap_read.txt")),
    ("wots_walk", include_str!("compiled/wots_walk.txt")),
    ("zero_power", include_str!("compiled/zero_power.txt")),
    ("zero_power_base", include_str!("compiled/zero_power_base.txt")),
];

/// The public input and the witness of those that have a file for them.
pub const INPUTS: [(&str, &str); 14] = [
    ("conditionals", include_str!("compiled/conditionals.inputs")),
    ("const_params", include_str!("compiled/const_params.inputs")),
    ("fibonacci", include_str!("compiled/fibonacci.inputs")),
    ("fibonacci_bench", include_str!("compiled/fibonacci_bench.inputs")),
    ("hash_heap_chain", include_str!("compiled/hash_heap_chain.inputs")),
    ("hash_slices", include_str!("compiled/hash_slices.inputs")),
    ("heapbuf_dyn", include_str!("compiled/heapbuf_dyn.inputs")),
    ("hint", include_str!("compiled/hint.inputs")),
    ("match", include_str!("compiled/match.inputs")),
    ("match_arms", include_str!("compiled/match_arms.inputs")),
    ("match_builtin", include_str!("compiled/match_builtin.inputs")),
    ("runtime_loop", include_str!("compiled/runtime_loop.inputs")),
    ("wots_walk", include_str!("compiled/wots_walk.inputs")),
    ("zero_power", include_str!("compiled/zero_power.inputs")),
];

fn named(files: &[(&'static str, &'static str)], name: &str) -> &'static str {
    let (_, text) = files
        .iter()
        .find(|(known, _)| *known == name)
        .expect("a file of tests/suite/compiled");
    text
}

/// A program as the Lean back end compiled it.
pub fn compiled(name: &str) -> isa::Program {
    isa::Program::__from_text(named(&PROGRAMS, name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The text of a program's inputs.
pub fn inputs(name: &str) -> &'static str {
    named(&INPUTS, name)
}
