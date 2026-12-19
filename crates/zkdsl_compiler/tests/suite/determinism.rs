//! One source compiles to one program, always, and the same program it compiled
//! to yesterday.
//!
//! The bytecode digest leads the Fiat--Shamir transcript, so two builds of one
//! source that disagree are two incompatible proof systems, and the symptom is a
//! proof that stops verifying rather than a crash.
//!
//! Two different properties, and only the first is about determinism:
//!
//! * *Within a process*, compiling twice is a real perturbation rather than a
//!   repeat, since `RandomState` bumps its seed once per map, so the second
//!   compilation hashes with different keys than the first.
//! * *Across commits*, `PROGRAMS` is a SNAPSHOT of the compiler's output. It does
//!   not prove determinism (nothing iterating a hash container reaches the
//!   bytecode today, and deliberately reversing the branch-output order at a join
//!   moves no digest). It earns its place a different way: a codegen change that
//!   was not intended shows up here and nowhere else, and every entry that moved
//!   this far was a change someone then had to justify.
//!
//! So a moved digest is a question, not a chore: update `PROGRAMS` in the same
//! commit and say in the message which change moved it.

use crate::common::compile;
use isa::Program;
use zkdsl_compiler::parse;

/// The programs of `tests/programs/`, each with the digest of the bytecode it compiles to.
#[rustfmt::skip]
pub const PROGRAMS: &[(&str, &str, &str)] = &[
    ("conditionals", include_str!("programs/conditionals.py"), "29e445347e9b626f70d8a6697098fd4b4c185df75382cebb7477d281c911f935"),
    ("const_params", include_str!("programs/const_params.py"), "422f785a67eef6347fafaefb01e20449b731fd7033795a4ff485e5891cf2914f"),
    ("fibonacci", include_str!("programs/fibonacci.py"), "d10f65f1881539f1db2ca6c4724d18cfd3c68d67eb656049cd2051ee6b15a0fe"),
    ("hash_heap_chain", include_str!("programs/hash_heap_chain.py"), "eeff54b682eefad877dbff4457dbce3a152baca6e80668de9e9a4d00ba4525b2"),
    ("hash_slices", include_str!("programs/hash_slices.py"), "ea901be1adc9ddb5d918733a3a499dda06af9d885cac4a995ed54ade4729b3fe"),
    ("heapbuf_dyn", include_str!("programs/heapbuf_dyn.py"), "2b2077e61104e3a0bd669617dc0bb5101aceefb6287126091917421ddc4741c4"),
    ("hint", include_str!("programs/hint.py"), "d2ca9d1ee27f10d2906f1a80c45874ab9607f32c556176dd986b8765f324a284"),
    ("identities", include_str!("programs/identities.py"), "25f406bb603e5c11e10d00e4c2823644e19d13908629563168922c2c635c4b05"),
    ("inline", include_str!("programs/inline.py"), "45e97139ff9796ee34db4fb4724568870acbf230c7934b7c258ee539a4f93db3"),
    ("loop_scopes", include_str!("programs/loop_scopes.py"), "56362921d21a83ec688d05428c1f3bf853926e6d3dd680781ffd20be2df6480e"),
    ("match", include_str!("programs/match.py"), "4026b196b867f7a084f7312f1dde1779cfcf1e92406491e82ec4dc9496f010a9"),
    ("match_arms", include_str!("programs/match_arms.py"), "1b75ea7001db3f0f9d94fba27f565e5bef46676d82cca731da4637704957f1b1"),
    ("match_builtin", include_str!("programs/match_builtin.py"), "52621b7e166266e5135a75bcdce3b2739ec76ab38385e0ddf611b825252e4b5d"),
    ("nested", include_str!("programs/nested.py"), "454e950ceed32797e93ef15d548dc91a7e3058b5346ed5a78ea8da9562464801"),
    ("range_wide", include_str!("programs/range_wide.py"), "45c33bc00cd6fae8b26bbbfbdf75db4b75df2ecfbac67a47ba723e90b9b77f0a"),
    ("runtime_loop", include_str!("programs/runtime_loop.py"), "efcbaea035850310b47c887071e475c366ad6dce3c016d0b62a8fb04f840b715"),
    ("scoping", include_str!("programs/scoping.py"), "aa4497940fbd08fac861fe706dce4c47ed3f96fbabb9fa5a959be8c7438720f0"),
    ("unroll", include_str!("programs/unroll.py"), "2bbd6372777b4b4ffb7b24e85e8c62cf829f3e20d970e2f69279e377bdef419c"),
    ("wots_walk", include_str!("programs/wots_walk.py"), "686dc86e13969186db1d7f65e6b9bac27dc685841b6ff55062abd0aacd331f31"),
    ("zero_power", include_str!("programs/zero_power.py"), "b9ae57ac63b78e65269cb1472e3f741fdc29eacf465e6ee2ee6ee8a0077a802c"),
];

fn digest(p: &Program) -> String {
    primitives::hash::hash(format!("{:?}", p.prog).as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Every program in `tests/programs/`, compiled twice.
#[test]
fn bytecode_is_reproducible() {
    let mut moved = String::new();
    for &(name, src, want) in PROGRAMS {
        let one = compile(&parse(src).unwrap_or_else(|e| panic!("{name}: parse: {e}")));
        let two = compile(&parse(src).unwrap_or_else(|e| panic!("{name}: parse: {e}")));
        let got = digest(&one);
        assert_eq!(
            got,
            digest(&two),
            "{name}: two compilations of one source produced different bytecode, \
             so the compiler is reading a hash seed"
        );
        if got != want {
            moved += &format!("    {name}: {got}\n");
        }
    }
    assert!(moved.is_empty(), "the bytecode changed. The digests are now:\n{moved}");
}
