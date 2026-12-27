//! Hand-assembled programs: a `DEREF` past the cells its run used, and `KECCAK` rows built from the row model, every
//! valid flag word's among them. Each is proved and verified, or refused with the fault that its row has.

use crate::keccak_model::{Flags, Rng, cell_lanes, message_limb, slot_cells, writes};
use isa::{CompiledProgram, DerefMode, KeccakFlags, Op, Program};
use verifier::E;

/// `program`'s proof at rate `2^-log_inv_rate` on `public_input`, or why there is none.
fn prove(program: &Program, public_input: [E; 2], log_inv_rate: usize) -> Result<Vec<u8>, String> {
    lean_vm_core::cpu::prove(program, &[], public_input.map(Into::into), log_inv_rate)
        .map(|(proof, _)| proof)
        .map_err(|e| e.to_string())
}

/// The prover proves `program` at `rate`, and the verifier accepts.
fn assert_proves(program: &Program, rate: usize, what: &str) {
    let public_input = [E::new(3, 0, 0), E::new(5, 0, 0)];
    let statement = lean_vm_core::cpu::public_input_bytes(&public_input.map(Into::into));
    let proof = prove(program, public_input, rate).unwrap_or_else(|e| panic!("{what}, rate {rate}: {e}"));
    verifier::verify_execution(program.bytecode(), &statement, &proof).unwrap();
}

/// A program of `prog`, padded to a power of two with `SET`s of cell `main_frame - 2`, at least
/// one: the last slot is where the run halts, so every instruction of `prog` runs.
fn program(mut prog: Vec<Op>, main_frame: u32) -> Result<Program, verifier::VerifierError> {
    let pad = Op::Set {
        o: main_frame - 2,
        k: E::new(1, 0, 0),
    };
    prog.push(pad);
    while !prog.len().is_power_of_two() {
        prog.push(pad);
    }
    Program::new(CompiledProgram {
        prog,
        hints: Default::default(),
        main_frame,
        fn_ranges: Vec::new(),
        src_lines: Vec::new(),
        src_files: Vec::new(),
    })
}

/// A `DEREF` whose `o2` exceeds every cell the run used: its pointer `g^-o2` is no address, so it reads the cell at the
/// product, `g^0`. It proves, and the proof verifies.
#[test]
fn deref_offset_past_the_used_cells_proves() {
    let o2 = 100_000;
    let set = Op::Set {
        o: 2,
        k: E::new(isa::g_pow(o2), 0, 0).inv(),
    };
    let deref = Op::Deref {
        o1: 2,
        o2,
        o3: 3,
        mode: DerefMode::Cell,
    };
    let program = program(vec![set, deref, set], 4).unwrap();
    assert_proves(&program, 1, "DEREF");
}

// ---- KECCAK rows against the row model ----
//
// Rows built from the row model (`keccak_model`), independently of the executor: their expected output cells are set
// before the row runs, so an executor computing anything else faults on a written cell.

/// One `KECCAK` row and the cells around it, as the row model gives them.
struct Case {
    flags: KeccakFlags,
    /// The message cells.
    cells: [(u64, u64); 9],
    /// The capacity cells.
    cap: [(u64, u64); 4],
    /// The value slots' four cells.
    slots: [(u64, u64); 4],
    /// The cells from `out` after the row, `None` for one it does not write.
    out: [Option<(u64, u64)>; 13],
}

/// A random row of `fl` from the row model. A placed write's cells hold random bytes around the value.
fn case(rng: &mut Rng, fl: KeccakFlags) -> Case {
    let model = Flags::of(fl.word().expect("a valid flag word"));
    let a: [u64; 25] = std::array::from_fn(|_| rng.next());
    let fill = rng.next();
    let cells = std::array::from_fn(|c| {
        let limb = |lane| message_limb(model, &a, lane, fill);
        let (lo, hi) = cell_lanes(fl.in_odd, c);
        (limb(lo), limb(hi))
    });
    let cap = std::array::from_fn(|k| (a[17 + 2 * k], a[18 + 2 * k]));
    let slots = slot_cells(model, &a).map(|[lo, hi]| (lo, hi));
    let mut h = a;
    primitives::hash::keccak_f(&mut h);
    let prior = std::array::from_fn(|_| rng.next());
    let mut out = [None; 13];
    for (k, [lo, hi]) in writes(model, &h, prior) {
        out[k as usize] = Some((lo, hi));
    }
    Case {
        flags: fl,
        cells,
        cap,
        slots,
        out,
    }
}

/// Every `KECCAK` flag combination a bytecode word encodes.
fn valid_flags() -> Vec<KeccakFlags> {
    let words = (0..1u64 << verifier::layout::KECCAK_FLAGS).filter(|&w| verifier::keccak_flags_are_valid(w));
    words
        .map(|word| {
            let f = Flags::of(word);
            let flags = KeccakFlags {
                in_odd: f.odd,
                out_odd: f.out_odd,
                val: f.val,
                state: f.state,
                two: f.two,
                place: f.place.map(|o| o as u8),
            };
            assert_eq!(flags.word(), Some(word), "{f:?}");
            flags
        })
        .collect()
}

/// A program running `cases`, case `i`'s cells from `64 + 32 i`: its nine message cells, four capacity cells, the
/// value slots' four cells and thirteen output cells.
fn model_program(cases: &[Case]) -> Program {
    let mut prog = Vec::new();
    let base = |i: usize| 64 + 32 * i as u32;
    let set = |o: u32, (lo, hi): (u64, u64)| Op::Set {
        o,
        k: E::new(lo, hi, 0),
    };
    for (i, c) in cases.iter().enumerate() {
        let b = base(i);
        let read = c.cells.iter().chain(&c.cap).chain(&c.slots).map(|&v| Some(v));
        let cells = read.chain(c.out.iter().copied()).enumerate();
        prog.extend(cells.filter_map(|(k, v)| Some(set(b + k as u32, v?))));
    }
    for (i, c) in cases.iter().enumerate() {
        let b = base(i);
        prog.push(Op::Keccak {
            m: std::array::from_fn(|k| b + k as u32),
            tail: b + 4,
            b8: b + 8,
            cap: b + 9,
            out: b + 17,
            x: [b + 13, b + 15],
            flags: c.flags,
        });
    }
    program(prog, base(cases.len()) + 64).unwrap()
}

/// A row of every valid flag word, after random cells, computes what the row model says: it proves, and the
/// proof verifies.
#[test]
fn keccak_rows_of_every_flag_word_follow_the_model() {
    let flags = valid_flags();
    assert_eq!(flags.len(), 33, "the valid flag words");
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let cases: Vec<Case> = flags.iter().map(|&f| case(&mut rng, f)).collect();
    assert_proves(&model_program(&cases), 1, "every flag word");
}

/// An even row placing its value at byte 8 of the cells from `b8`, the message cell it reads: the cell's low limb is
/// lane 16, kept, and its high limb, the read limb with no lane, is the value's bytes 0 to 8, which the row also
/// writes. The row that reads and writes one cell proves, and the proof verifies.
#[test]
fn keccak_row_reading_and_writing_one_cell_proves() {
    let mut rng = Rng(0x5eed_0b8b_8b8b_0001);
    // The state: the message's rate lanes 0..17 in the even layout, then the capacity's.
    let a: [u64; 25] = std::array::from_fn(|_| rng.next());
    let mut h = a;
    primitives::hash::keccak_f(&mut h);
    let kept = rng.next();
    // Cells 2..10 the message, 10 also the first cell written, 11 the second, 12..16 the capacity, 16..20 the
    // slots.
    let mut cells: Vec<(u32, (u64, u64))> = (0..8)
        .map(|c| (2 + c, (a[2 * c as usize], a[2 * c as usize + 1])))
        .collect();
    cells.push((10, (a[16], h[0])));
    cells.push((11, (h[1], h[2] & 0xffff_ffff | kept << 32)));
    cells.extend((0..4).map(|k| (12 + k, (a[17 + 2 * k as usize], a[18 + 2 * k as usize]))));
    cells.extend((16..20).map(|c| (c, (0, 0))));
    let mut prog: Vec<Op> = (cells.iter())
        .map(|&(o, (lo, hi))| Op::Set {
            o,
            k: E::new(lo, hi, 0),
        })
        .collect();
    prog.push(Op::Keccak {
        m: [2, 3, 4, 5],
        tail: 6,
        b8: 10,
        cap: 12,
        out: 10,
        x: [16, 18],
        flags: KeccakFlags {
            place: Some(8),
            ..KeccakFlags::default()
        },
    });
    assert_proves(&program(prog, 64).unwrap(), 1, "out = b8, place = 8");
}

/// A `KECCAK` row with two faults, a set top limb in a read cell and a capacity cell past the address space, is refused
/// for the address: every address is checked before any read.
#[test]
fn keccak_faults_are_reported_in_one_order() {
    let ops = vec![
        Op::Set {
            o: 2,
            k: E::new(1, 1, 1),
        },
        Op::Keccak {
            m: [2, 2, 2, 2],
            tail: 2,
            b8: 2,
            cap: (1 << 28) - 1,
            out: 40,
            x: [2, 2],
            flags: KeccakFlags {
                state: true,
                ..KeccakFlags::default()
            },
        },
        Op::Set { o: 3, k: E::ZERO },
        Op::Xor { a: 0, b: 0, c: 0 },
    ];
    let refused = prove(&program(ops, 64).unwrap(), [E::new(3, 7, 0), E::new(5, 0, 0)], 1);
    assert!(refused.unwrap_err().contains("more memory than a stack can hold"));
}

/// A row whose cells hold bits their reads pin otherwise is refused: under `val` a message cell
/// with a value byte set (lane 5's byte 42, lane 9, lane 10's bytes 80 and 81) or a slot with a byte from 20 on set,
/// without `val` a slot set. A flag word no verifier accepts, `val` on an odd row, is no program.
#[test]
fn keccak_rows_breaking_a_read_are_refused() {
    /// A message cell's limb, or a slot cell's.
    enum At {
        Cell(usize, bool),
        Slot(usize, bool),
    }
    let flags = valid_flags();
    let val = *flags.iter().find(|f| f.val).unwrap();
    let none = *flags.iter().find(|f| !f.val).unwrap();
    let forgeries = [
        (val, At::Cell(2, true), 16),
        (val, At::Cell(4, true), 31),
        (val, At::Cell(5, false), 0),
        (val, At::Cell(5, false), 15),
        (val, At::Slot(1, false), 32),
        (val, At::Slot(3, true), 63),
        (none, At::Slot(0, false), 0),
        (none, At::Slot(3, true), 63),
    ];
    let mut rng = Rng(0x0f0f_1234_5678_9abc);
    for (f, at, bit) in forgeries {
        let mut row = case(&mut rng, f);
        let limb = |(lo, hi): &mut (u64, u64), high: bool| if high { *hi ^= 1 << bit } else { *lo ^= 1 << bit };
        match at {
            At::Cell(c, high) => limb(&mut row.cells[c], high),
            At::Slot(k, high) => limb(&mut row.slots[k], high),
        }
        let public_input = [E::new(3, 0, 0), E::new(5, 0, 0)];
        let refused = prove(&model_program(&[row]), public_input, 1);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("holds bits its form pins otherwise")),
            "{f:?}: {:?}",
            refused.map(drop)
        );
    }
    let val_odd = KeccakFlags {
        in_odd: true,
        val: true,
        state: true,
        ..Default::default()
    };
    assert_eq!(val_odd.word(), None);
    let keccak = Op::Keccak {
        m: [3, 4, 5, 6],
        tail: 7,
        b8: 11,
        cap: 12,
        out: 20,
        x: [16, 18],
        flags: val_odd,
    };
    assert!(program(vec![keccak], 32).is_err());
}

/// Tables of `KECCAK` rows below, at and past the reduction's least block, and past twice it, each at one of
/// the rates, prove.
#[test]
fn keccak_tables_at_height_boundaries_prove() {
    let flags = valid_flags();
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let heights = [1, 511, 512, 513, 1025];
    for (i, rows) in heights.into_iter().enumerate() {
        let cases: Vec<Case> = (0..rows)
            .map(|_| {
                let f = flags[(rng.next() % flags.len() as u64) as usize];
                case(&mut rng, f)
            })
            .collect();
        assert_proves(&model_program(&cases), 1 + i % 4, &format!("{rows} rows"));
    }
}
