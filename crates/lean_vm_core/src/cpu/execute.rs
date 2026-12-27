//! The write-once execution interpreter: run the compiled program to produce
//! the final memory image and the per-opcode [`Trace`]. Its Lean transcription is
//! `formal/Spec/Prover/Execute.lean`: a change here lands there too.

use std::collections::BTreeMap;

use super::hints::{BitsDest, GPow, MAX_CELLS, MAX_INDEX, RHint, bounded_dlog};
use super::*;
use isa::pretty_integer;
use primitives::field::{F64, F192};

/// The lanes a `KECCAK` row reads.
type Lanes = [u64; primitives::hash::STATE_LANES];

pub struct Execution {
    pub mem: Memory,     // data memory after the run, write-once (size cells, power of two)
    pub cycles: usize,   // number of instructions the run executed (trace length)
    pub mem_used: usize, // cells actually touched, before the power-of-two pad of `mem`
    /// Cells an instruction read before anything wrote them, so the value it read was
    /// ZERO here and prover-chosen in a proof: memory is a committed array and the bus
    /// only forces accesses to one address to *agree*, never that the address was
    /// written. The guest language's guide (`LeanVM/Dsl/README.md`) says don't; this is what says whether the
    /// emitted code did. A non-empty list means a live value came from outside the
    /// constraint system, so an `assert` on it is vacuous and a published value is
    /// free: the source read a cell nothing stores, or the lowering dropped or
    /// misplaced a store the source asked for.
    ///
    /// Legitimate unconstrained cells are absent by construction, not by
    /// exemption: a range-check touch only links its two cells, reading neither,
    /// and an arithmetic back-solve writes its operand before reading it.
    ///
    /// A placed `KECCAK` write is the exception this list does not show: it keeps its
    /// cells' bytes outside the 20-byte value (`fill_b`, `part_b`, `part_a`,
    /// `fill_a`) without an instruction read, so in a cell nothing wrote before they
    /// are zero here and prover-chosen in a proof. The program must pin them: never
    /// read such a cell, read it only as a `val` slot of a value placed at byte 0,
    /// whose bytes 20 to 32 the row pins to zero, or write the cell whole with a
    /// value it computes. A whole write of a hinted value pins them only as far as
    /// the program constrains the hint.
    pub unconstrained_reads: Vec<u32>,
    pub(crate) trace: Trace, // rows + final access-count columns, emitted in the same walk
}

impl Execution {
    /// Rows per table: the instructions of each opcode the run executed.
    pub fn rows(&self) -> [usize; crate::tables::N_TABLES] {
        self.trace.row_counts()
    }
}

/// A cell's write state. A cell not `Written` holds ZERO; a `DEREF` between two
/// unwritten cells links them, and a write to either reaches the other at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Unwritten,
    Linked,
    Written,
}

/// One cell: its word, its access count as an exponent (the column holds `g^count`),
/// and its write state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Cell {
    pub(crate) word: F192,
    pub(crate) count: u32,
    state: State,
}

impl Cell {
    const UNWRITTEN: Self = Self {
        word: F192::ZERO,
        count: 0,
        state: State::Unwritten,
    };
}

/// The log of the cells in a page of [`Pages`].
const PAGE_LOG: usize = 16;
const PAGE: usize = 1 << PAGE_LOG;

/// Cells in pages of [`PAGE`], a page kept only once the run reaches one of its cells, so a run that reaches one far
/// cell, such as a range check's touch of a value the prover chose, keeps the page around it and not every cell below.
/// leanVM gets the same from pages the system zeroes as they are touched.
#[derive(Default)]
struct Pages {
    /// Page `p` holds cells `p·PAGE..(p+1)·PAGE`, or nothing when the run reached none of them.
    pages: Vec<Vec<Cell>>,
    /// One past the highest cell reached or reserved.
    used: usize,
}

impl Pages {
    /// Cell `i`, if its page is kept.
    fn get(&self, i: usize) -> Option<&Cell> {
        self.pages.get(i >> PAGE_LOG).and_then(|p| p.get(i & (PAGE - 1)))
    }
    /// Cover cell `i`: the memory reaches it, though nothing need be kept for it yet.
    fn cover(&mut self, i: usize) {
        self.used = self.used.max(i + 1);
    }
    /// Cell `i`, covered and its page kept.
    fn at(&mut self, i: usize) -> &mut Cell {
        self.cover(i);
        let p = i >> PAGE_LOG;
        if p >= self.pages.len() {
            self.pages.resize(p + 1, Vec::new());
        }
        let page = &mut self.pages[p];
        if page.is_empty() {
            page.resize(PAGE, Cell::UNWRITTEN);
        }
        &mut page[i & (PAGE - 1)]
    }
}

/// The write-once data memory: `len` cells, a power of two. Cells past the last one the run reached are unwritten
/// and never accessed.
pub struct Memory {
    cells: Pages,
    len: usize,
}

impl Memory {
    /// Cells in the image, its power-of-two pad included.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The word in cell `i`.
    pub fn word(&self, i: usize) -> F192 {
        self.cell(i).word
    }

    /// Cell `i`, unwritten past the last one reached.
    pub(crate) fn cell(&self, i: usize) -> Cell {
        self.cells.get(i).copied().unwrap_or(Cell::UNWRITTEN)
    }

    /// The cells the image keeps in memory, reached or not.
    #[cfg(test)]
    pub(crate) fn cells_held(&self) -> usize {
        self.cells.pages.iter().map(Vec::len).sum()
    }

    /// Cell `i`, for a test to write a word the run did not.
    #[cfg(test)]
    pub(crate) fn cell_mut(&mut self, i: usize) -> &mut Cell {
        self.cells.at(i)
    }
}

/// Why a run has no execution the interpreter can find: the program, on this public
/// input and advice, asks for something the machine cannot do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecError {
    /// The instruction the run failed at, or whose hints it failed in.
    pub pc: u32,
    /// Its function and source line ([`isa::CompiledProgram::site_at`]).
    pub site: String,
    pub fault: Fault,
}

/// What the run asked for that the machine cannot do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A second value for a written cell: a failed `assert`, two writes that disagree,
    /// or a write to a cell an instruction already read, unwritten, as zero. `hint`
    /// names the hint that wrote it, if one did.
    Conflict {
        cell: u32,
        had: F192,
        new: F192,
        hint: Option<&'static str>,
    },
    /// A `DEREF` whose address, the pointer times `g^o2`, is no g-power below `MAX_CELLS`: a wild
    /// pointer, a failed range check, or an address past any memory a stack can hold.
    WildPointer { value: F192 },
    /// A word that has to be in `K` is not: a `JUMP` operand, or one a hint reads.
    NotInK { what: &'static str, value: F192 },
    /// A word that has to be an address or a count is not a g-power in its range.
    NotAGPower { what: &'static str, value: F64 },
    /// A `MUL` asked to solve `a·x = c` for `x` with `a = 0`.
    BackSolveThroughZero,
    /// The advice does not fit the program: a witness stream is missing, given
    /// twice or exhausted, or an entry has the wrong length.
    Witness(String),
    /// The program allocates or accesses a cell past any memory a stack can hold (`MAX_CELLS`).
    OutOfMemory,
    /// The halt `pc` reached in a frame other than `main`'s.
    HaltOutsideMain { fp: u32 },
    /// Too many instructions: runaway recursion, or a loop that never ends.
    StepLimit,
    /// A `KECCAK` cell holds bits its read form pins otherwise.
    KeccakInput { cell: u32 },
}

/// The longest run the interpreter executes: at most the longest a stack can commit, every step a row of at least
/// `MIN_COMMITTED_COLUMNS` committed columns, and short enough for every access count to fit the `u32` exponent.
const MAX_STEPS: usize = {
    let commit = (1 << verifier::MAX_STACKED_LOG) / crate::tables::MIN_COMMITTED_COLUMNS;
    let counts = (u32::MAX as usize - 1) / crate::keccak::ROW_CELLS;
    if commit < counts { commit } else { counts }
};

impl ExecError {
    #[cold]
    fn new(program: &Program, pc: u32, fault: Fault) -> Self {
        Self {
            pc,
            site: program.site_at(pc),
            fault,
        }
    }
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at pc {} (in {})", self.fault, self.pc, self.site)
    }
}

impl std::error::Error for ExecError {}

/// A word as its limbs, most significant first.
fn word(w: F192) -> String {
    format!("{:x}:{:x}:{:x}", w.c2, w.c1, w.c0)
}

/// A `KECCAK` cell's word from its two lanes: its top limb is zero.
fn cell_word([c0, c1]: isa::Limbs) -> F192 {
    F192::new(c0, c1, 0)
}

/// Bit `j` of a word read as a 192-bit integer, `c0` its low limb.
fn word_bit(w: F192, j: u32) -> u64 {
    w.to_limbs()[j as usize / 64] >> (j % 64) & 1
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict { cell, had, new, hint } => {
                write!(
                    f,
                    "write-once conflict at cell {cell}: had {}, new {}",
                    word(*had),
                    word(*new)
                )?;
                match hint {
                    Some(hint) => write!(f, " (hint {hint})"),
                    None => Ok(()),
                }
            }
            Self::WildPointer { value } => write!(
                f,
                "DEREF address is not a g-power below 2^{}: a wild pointer, a failed range check, or past any memory a stack can hold (pointer {})",
                MAX_CELLS.ilog2(),
                word(*value)
            ),
            Self::NotInK { what, value } => write!(f, "{what} is not a K-valued word ({})", word(*value)),
            Self::NotAGPower { what, value } => write!(f, "{what} is not a g-power in range (0x{:016x})", value.0),
            Self::BackSolveThroughZero => write!(f, "cannot back-solve MUL through a zero operand"),
            Self::Witness(problem) => write!(f, "{problem}"),
            Self::OutOfMemory => write!(
                f,
                "the program reaches past 2^{} cells, more memory than a stack can hold",
                MAX_CELLS.ilog2()
            ),
            Self::HaltOutsideMain { fp } => write!(f, "the halt pc reached in frame {fp}, not main's"),
            Self::StepLimit => write!(f, "step limit of {MAX_STEPS} exceeded (runaway recursion?)"),
            Self::KeccakInput { cell } => write!(f, "KECCAK: cell {cell} holds bits its form pins otherwise"),
        }
    }
}

/// A memory word that has to lie in K, or why it does not.
fn in_k(what: &'static str, v: F192) -> Result<F64, Fault> {
    v.as_base().ok_or(Fault::NotInK { what, value: v })
}

/// A named witness stream and the next entry `hint_witness` pops from it. Resolved
/// once per run, so a pop indexes it rather than hashing its name.
struct Stream<'a> {
    name: &'a str,
    entries: Option<&'a [Vec<F192>]>,
    next: usize,
}

impl<'a> Stream<'a> {
    /// The next entry, of `len` values.
    fn pop(&mut self, len: u32) -> Result<&'a [F192], Fault> {
        let name = self.name;
        let entries = self
            .entries
            .ok_or_else(|| Fault::Witness(format!("no witness stream `{name}`")))?;
        let entry = entries.get(self.next).ok_or_else(|| {
            Fault::Witness(format!(
                "witness stream `{name}` exhausted (needs entry {}, has {})",
                self.next + 1,
                entries.len()
            ))
        })?;
        if entry.len() != len as usize {
            return Err(Fault::Witness(format!(
                "witness `{name}` entry {} holds {} values, the destination {len}",
                self.next,
                entry.len()
            )));
        }
        self.next += 1;
        Ok(entry)
    }
}

/// The program's hints as per-pc tables. `program.hints` is keyed by pc, so probing it each
/// step costs a hash of the counter for what is almost always a miss; the program has one
/// bytecode slot per pc, so flatten the map into a dense table: 0 = no hints, otherwise the
/// 1-based index into `lists`, whose entries pair each of a pc's hints with the stream it pops, if any.
struct Plan<'a> {
    at: Vec<u32>,
    lists: Vec<Vec<(&'a RHint, Option<usize>)>>,
}

impl<'a> Plan<'a> {
    /// The plan, and the witness streams it indexes, resolved by name once so a pop indexes one.
    fn new(program: &'a Program, witness: &'a [(String, Vec<Vec<F192>>)]) -> (Self, Vec<Stream<'a>>) {
        let mut plan = Self {
            at: vec![0u32; program.prog.len()],
            lists: Vec::with_capacity(program.hints.len()),
        };
        let mut streams: Vec<Stream> = Vec::new();
        let mut stream_of: BTreeMap<&str, usize> = BTreeMap::new();
        for (&pc, hints) in &program.hints {
            let mut list = Vec::with_capacity(hints.len());
            for hint in hints {
                let stream = match hint {
                    RHint::WitnessStack { name, .. } | RHint::WitnessHeap { name, .. } => {
                        Some(*stream_of.entry(name.as_str()).or_insert_with(|| {
                            let given = witness.iter().find(|(given, _)| given == name);
                            streams.push(Stream {
                                name,
                                entries: given.map(|(_, entries)| entries.as_slice()),
                                next: 0,
                            });
                            streams.len() - 1
                        }))
                    }
                    _ => None,
                };
                list.push((hint, stream));
            }
            plan.lists.push(list);
            plan.at[pc as usize] = plan.lists.len() as u32;
        }
        (plan, streams)
    }

    /// The hints scheduled before the instruction at `pc`.
    fn hints(&self, pc: u32) -> &[(&'a RHint, Option<usize>)] {
        match self.at[pc as usize] {
            0 => &[],
            list => &self.lists[list as usize - 1],
        }
    }
}

/// The memory, grown as the run reaches its cells, and the g-power table.
struct Mem<'a> {
    /// The cells the run reached, and one past the highest it accessed or reserved.
    cells: Pages,
    /// The highest access count any cell reached.
    counts: u32,
    /// The cells a `DEREF` linked each cell to.
    links: BTreeMap<u32, Vec<u32>>,
    /// Cells an instruction read before anything wrote them.
    unwritten_reads: Vec<u32>,
    /// To name where a conflict happened.
    program: &'a Program,
    /// The pc of the currently executing instruction, and the name of the
    /// computed-advice hint if the write comes from one, so a write-once
    /// conflict can report where it happened.
    pc: u32,
    hint: Option<&'static str>,
    g: GPow,
}

impl Mem<'_> {
    /// Cover cell `idx`.
    fn ensure(&mut self, idx: usize) {
        self.cells.cover(idx);
    }
    /// Cell `c`, covered first.
    fn at(&mut self, c: u32) -> &mut Cell {
        self.cells.at(c as usize)
    }
    /// Whether `cell` is written, when a hint or an instruction decides on it.
    fn written(&self, cell: u32) -> bool {
        self.cells.get(cell as usize).is_some_and(|c| c.state == State::Written)
    }
    /// A hint's read, which writes nothing: what a hint computes is advice the
    /// instructions go on to check.
    fn get(&self, cell: u32) -> F192 {
        self.cells.get(cell as usize).map_or(F192::ZERO, |c| c.word)
    }
    // `put` on one cell; whether it was linked.
    fn store(&mut self, cell: u32, v: F192) -> Result<bool, ExecError> {
        let c = self.at(cell);
        let s = c.state;
        if s == State::Written && c.word != v {
            return Err(self.conflict(cell, v));
        }
        c.word = v;
        c.state = State::Written;
        Ok(s == State::Linked)
    }
    /// Write-once store, carried to every cell linked to this one.
    fn put(&mut self, cell: u32, v: F192) -> Result<(), ExecError> {
        if self.store(cell, v)? {
            let mut todo = vec![cell];
            while let Some(c) = todo.pop() {
                for p in self.links.remove(&c).unwrap_or_default() {
                    if self.store(p, v)? {
                        todo.push(p);
                    }
                }
            }
        }
        Ok(())
    }
    fn link(&mut self, a: u32, b: u32) {
        for (x, y) in [(a, b), (b, a)] {
            let c = self.at(x);
            if c.state == State::Unwritten {
                c.state = State::Linked;
            }
            self.links.entry(x).or_default().push(y);
        }
    }
    fn conflict(&self, cell: u32, v: F192) -> ExecError {
        let fault = Fault::Conflict {
            cell,
            had: self.get(cell),
            new: v,
            hint: self.hint,
        };
        ExecError::new(self.program, self.pc, fault)
    }
    /// An instruction's read: the word and the access count before it, which it advances.
    // An unwritten cell reads as ZERO, which is then written there: the row is filled from
    // the final image, which has to agree.
    fn read(&mut self, cell: u32) -> (F192, u32) {
        let c = self.at(cell);
        let (word, fresh) = (c.word, c.state != State::Written);
        c.state = State::Written;
        if fresh {
            self.unwritten_reads.push(cell);
        }
        (word, self.bump(cell))
    }
    /// Read the running access count and advance it.
    // The column's `×g`, on the exponent. A run makes fewer than `2^32` accesses in all, so
    // it cannot wrap.
    fn bump(&mut self, cell: u32) -> u32 {
        let c = self.at(cell);
        let count = c.count;
        c.count = count + 1;
        self.counts = self.counts.max(count + 1);
        count
    }
    /// An instruction's write: `put`, then the access count before it, which it advances.
    fn put_counted(&mut self, cell: u32, v: F192) -> Result<u32, ExecError> {
        self.put(cell, v)?;
        Ok(self.bump(cell))
    }
    /// `DEREF` in cell mode: the equality `m[a2] == m[a3]`.
    // Carry a written side to the other (`put` checks it when both are), or link two
    // unwritten sides until either is written. A range-check touch may leave both
    // unwritten for good: only the validity of `a2` matters there.
    fn deref_cell(&mut self, a2: u32, a3: u32) -> Result<(), ExecError> {
        if self.written(a2) {
            self.put(a3, self.get(a2))
        } else if self.written(a3) {
            self.put(a2, self.get(a3))
        } else {
            self.link(a2, a3);
            Ok(())
        }
    }
}

// The cell a heap run starts at: read the pointer back out of memory and
// invert it. Shared by every hint that writes through one.
fn heap_base(m: &mut Mem<'_>, cell: u32, what: &'static str) -> Result<u32, Fault> {
    let p = in_k(what, m.get(cell))?;
    m.g.log(p).ok_or(Fault::NotAGPower { what, value: p })
}

// The cell `base + offset`, if it lies in the address space.
fn cell_at(base: u32, offset: u32) -> Result<u32, Fault> {
    run_at(base, offset, 1)
}

// The first of the `len` cells from `base + offset`, if they lie in the address space.
fn run_at(base: u32, offset: u32, len: u32) -> Result<u32, Fault> {
    let start = u64::from(base) + u64::from(offset);
    if start + u64::from(len) <= u64::from(MAX_CELLS) {
        Ok(start as u32)
    } else {
        Err(Fault::OutOfMemory)
    }
}

// Where a computed-advice bit buffer of `len` cells starts: a frame run needs
// no lookup at all, which is the point of having one.
fn bits_base(m: &mut Mem<'_>, fp: u32, dest: BitsDest, len: u32, what: &'static str) -> Result<u32, Fault> {
    match dest {
        BitsDest::Stack(base) => run_at(fp, base, len),
        BitsDest::Heap(ptr) => run_at(heap_base(m, cell_at(fp, ptr)?, what)?, 0, len),
    }
}

/// Run the program in write-once *fill* mode to produce its [`Execution`]:
/// the final memory image and the step count, or why it has none. The public
/// input seeds the first two memory cells `m[0], m[1]` (§sec:e2e-pi), and `witness`
/// names the streams of the program's `hint_witness` calls, each with one entry per
/// call, in the order they are popped, and no two with one name.
pub fn execute(
    program: &Program,
    witness: &[(String, Vec<Vec<F192>>)],
    public_input: [F192; 2],
) -> Result<Execution, ExecError> {
    execute_with(program, witness, public_input, &mut Vec::new())
}

/// [`execute`], appending to `keccak_steps` the lanes each `KECCAK` row reads, in row order.
pub(crate) fn execute_with(
    program: &Program,
    witness: &[(String, Vec<Vec<F192>>)],
    public_input: [F192; 2],
    keccak_steps: &mut Vec<Lanes>,
) -> Result<Execution, ExecError> {
    if program.main_frame >= MAX_CELLS {
        return Err(ExecError::new(program, 0, Fault::OutOfMemory));
    }
    if let Some(i) = (1..witness.len()).find(|&i| witness[..i].iter().any(|(name, _)| *name == witness[i].0)) {
        let fault = Fault::Witness(format!("witness stream `{}` given twice", witness[i].0));
        return Err(ExecError::new(program, 0, fault));
    }

    // The write-once data memory, each cell's access count and write state with its word,
    // and g^j, covering the pcs and return targets and the main frame, then grown by each
    // reservation and each lookup past it, with its reverse index g^j ↦ j.
    let n0 = program.main_frame.max(2) as usize;
    let (plan, mut streams) = Plan::new(program, witness);
    let mut m = Mem {
        cells: Pages::default(),
        counts: 0,
        links: BTreeMap::new(),
        unwritten_reads: Vec::new(),
        program,
        pc: 0,
        hint: None,
        g: GPow::new((program.prog.len() + 2).max(program.main_frame as usize)),
    };
    m.ensure(n0 - 1);
    // Seed the public input into m[0], m[1] (addresses g^0, g^1, §sec:e2e-pi).
    m.put(0, public_input[0])?;
    m.put(1, public_input[1])?;

    let ending_pc = (program.prog.len() - 1) as u32; // last bytecode slot, g^{B-1}
    let (mut pc, mut fp, mut next_free, mut steps) = (0u32, 0u32, program.main_frame, 0usize);
    // Rows, and each pc's execution count, as an exponent of `g`.
    let mut trace = Trace {
        bytecode_count: vec![0; program.prog.len()],
        ..Trace::default()
    };
    loop {
        if pc >= ending_pc {
            // The machine halts in the final STATE `(g^{B-1}, g^0)`, the one the state bus
            // pulls as its boundary (doc/leanvm sec:state).
            if fp == 0 && pc == ending_pc {
                break;
            }
            if pc > ending_pc {
                // The last slot ran in another frame and fell through to `g^B`, no address.
                return Err(ExecError::new(program, ending_pc, Fault::HaltOutsideMain { fp }));
            }
        }
        if steps >= MAX_STEPS {
            return Err(ExecError::new(program, pc, Fault::StepLimit));
        }
        m.pc = pc;
        let fail = move |fault| ExecError::new(program, pc, fault);
        let at = move |base, offset| cell_at(base, offset).map_err(fail);
        let run = move |base, offset, len| run_at(base, offset, len).map_err(fail);

        // Apply the hints scheduled before this instruction.
        {
            for &(h, stream) in plan.hints(pc) {
                m.hint = Some(match h {
                    RHint::FrameAddress { .. } => "FrameAddress",
                    RHint::AllocFrames { .. } => "AllocFrames",
                    RHint::Alloc { .. } => "Alloc",
                    RHint::AllocDyn { .. } => "AllocDyn",
                    RHint::AllocArm { .. } => "AllocArm",
                    RHint::CellAddress { .. } => "CellAddress",
                    RHint::WitnessStack { .. } => "WitnessStack",
                    RHint::WitnessHeap { .. } => "WitnessHeap",
                    RHint::Log2Ceil { .. } => "Log2Ceil",
                    RHint::BitDecompose { .. } => "BitDecompose",
                    RHint::BitDecomposeExp { .. } => "BitDecomposeExp",
                    RHint::DigitDecomposeExp { .. } => "DigitDecomposeExp",
                    RHint::WindowsExp { .. } => "WindowsExp",
                    RHint::FieldLimbs { .. } => "FieldLimbs",
                    RHint::Inverse { .. } => "Inverse",
                    RHint::Print { .. } => "Print",
                });
                match h {
                    RHint::FrameAddress { offset } => {
                        m.g.note(at(fp, *offset)? as usize);
                    }
                    RHint::CellAddress { ptr, cell } => {
                        let cell = at(fp, *cell)? as usize;
                        m.g.grow_to(cell);
                        let address = m.g.pow(cell);
                        m.put(at(fp, *ptr)?, F192::from(address))?;
                    }
                    // A fresh region: write its base `g^{next_free}` into the
                    // pointer cell (once) and reserve `size` cells, the last below
                    // `MAX_CELLS`. `AllocDyn` and `AllocArm` read the size from a cell
                    // at runtime.
                    RHint::Alloc { .. }
                    | RHint::AllocDyn { .. }
                    | RHint::AllocFrames { .. }
                    | RHint::AllocArm { .. } => {
                        let dyn_size = |m: &mut Mem<'_>, size: u32| {
                            let sz = in_k("HeapBuf size", m.get(at(fp, size)?)).map_err(fail)?;
                            m.g.log(sz).ok_or_else(|| {
                                fail(Fault::NotAGPower {
                                    what: "HeapBuf size",
                                    value: sz,
                                })
                            })
                        };
                        let (ptr, size) = match *h {
                            RHint::Alloc { ptr, size } => (ptr, size),
                            RHint::AllocFrames {
                                ptr,
                                size,
                                end,
                                start_inverse,
                                tail,
                            } => {
                                let span =
                                    in_k("loop bound", m.get(at(fp, end)?)).map_err(fail)? * F64(start_inverse.0);
                                if span.is_zero() {
                                    return Err(fail(Fault::NotAGPower {
                                        what: "loop bound",
                                        value: span,
                                    }));
                                }
                                let n = m.g.log(span).ok_or_else(|| {
                                    fail(Fault::NotAGPower {
                                        what: "loop bound",
                                        value: span,
                                    })
                                })?;
                                let cells = size.checked_mul(n).and_then(|frames| frames.checked_add(tail));
                                (ptr, cells.ok_or_else(|| fail(Fault::OutOfMemory))?)
                            }
                            // A runtime size is carried in the exponent:
                            // the cell holds g^k, allocate k cells.
                            RHint::AllocDyn { ptr, size } => (ptr, dyn_size(&mut m, size)?),
                            RHint::AllocArm { ptr, sel, ref sizes } => {
                                let x = in_k("dispatch selector", m.get(at(fp, sel)?)).map_err(fail)?;
                                let bad = || {
                                    fail(Fault::NotAGPower {
                                        what: "dispatch selector",
                                        value: x,
                                    })
                                };
                                let k = m.g.log(x).ok_or_else(bad)?;
                                (ptr, *sizes.get(k as usize).ok_or_else(bad)?)
                            }
                            _ => unreachable!(),
                        };
                        let cell = at(fp, ptr)?;
                        let base = next_free;
                        next_free = run_at(base, size, 0).map_err(fail)?;
                        m.g.grow_to(next_free as usize);
                        // The base is about to become a pointer in memory.
                        m.g.note(base as usize);
                        if next_free > base {
                            m.ensure(next_free as usize - 1);
                        }
                        let p = m.g.pow(base as usize);
                        m.put(cell, F192::from(p))?;
                    }
                    RHint::Print { label, cell } => {
                        let c = at(fp, *cell)?;
                        if m.written(c) {
                            let v = m.get(c);
                            // Small integers and small g-powers overlap (8 = x^3
                            // = g^3): show every reading that applies. Only a
                            // K-valued word (extension limb 0) can be a g-power. Read
                            // without growing the address table.
                            let k = v.as_base().and_then(|lo| bounded_dlog(lo, MAX_INDEX.ilog2()));
                            let small = v.as_base().is_some_and(|lo| lo.0 < 1 << 32);
                            match (k, small) {
                                (Some(k), true) => {
                                    eprintln!("[print] {label} = {} (g^{})", pretty_integer(v.c0), pretty_integer(k))
                                }
                                (Some(k), false) => {
                                    eprintln!("[print] {label} = g^{}", pretty_integer(k))
                                }
                                (None, true) => {
                                    eprintln!("[print] {label} = {}", pretty_integer(v.c0))
                                }
                                (None, false) => {
                                    eprintln!("[print] {label} = {:#x}:{:#x}:{:#x}", v.c2, v.c1, v.c0)
                                }
                            }
                        } else {
                            eprintln!("[print] {label} = <unwritten>");
                        }
                    }
                    RHint::WitnessStack { base, len, .. } => {
                        let base = run(fp, *base, *len)?;
                        let values = streams[stream.expect("a witness hint's stream")]
                            .pop(*len)
                            .map_err(fail)?;
                        for (k, &value) in values.iter().enumerate() {
                            m.put(base + k as u32, value)?;
                        }
                    }
                    RHint::WitnessHeap { ptr, lo, len, .. } => {
                        let heap = heap_base(&mut m, at(fp, *ptr)?, "hint_witness heap pointer").map_err(fail)?;
                        let b = run(heap, *lo, *len)?;
                        let values = streams[stream.expect("a witness hint's stream")]
                            .pop(*len)
                            .map_err(fail)?;
                        for (k, &value) in values.iter().enumerate() {
                            m.put(b + k as u32, value)?;
                        }
                    }
                    RHint::Log2Ceil {
                        bits,
                        dst,
                        nbits,
                        floor,
                    } => {
                        let b = bits_base(&mut m, fp, *bits, *nbits, "log2_ceil pointer").map_err(fail)?;
                        let mut word: u128 = 0;
                        for j in 0..*nbits {
                            if !m.get(b + j).is_zero() {
                                word |= 1u128 << j;
                            }
                        }
                        let cl = if word <= 1 {
                            0
                        } else {
                            u128::BITS - (word - 1).leading_zeros()
                        };
                        let mu = cl.max(*floor);
                        m.put(at(fp, *dst)?, F192::from(primitives::field::g_pow(mu as usize)))?;
                    }
                    RHint::BitDecompose { value, bits, nbits } => {
                        assert!(*nbits <= 192, "a machine word has 192 bits");
                        let v = m.get(at(fp, *value)?);
                        let bb = bits_base(&mut m, fp, *bits, *nbits, "decompose pointer").map_err(fail)?;
                        for j in 0..*nbits {
                            m.put(bb + j, F192::from(F64(word_bit(v, j))))?;
                        }
                    }
                    RHint::BitDecomposeExp { value, bits, nbits } => {
                        const WHAT: &str = "hint_decompose_bits_exponent value";
                        let x = in_k(WHAT, m.get(at(fp, *value)?)).map_err(fail)?;
                        let n =
                            bounded_dlog(x, *nbits).ok_or_else(|| fail(Fault::NotAGPower { what: WHAT, value: x }))?;
                        let bb = bits_base(&mut m, fp, *bits, *nbits, "hint_decompose_bits_exponent pointer")
                            .map_err(fail)?;
                        for j in 0..*nbits {
                            let bit = ((n >> j) & 1) as u64;
                            m.put(bb + j, F192::from(F64(bit)))?;
                        }
                    }
                    RHint::WindowsExp {
                        value,
                        dest,
                        at: offset,
                        start,
                        width,
                        count,
                    } => {
                        // In `u64`, where the sum cannot wrap back below the word's bits.
                        let end = u64::from(*start) + u64::from(*width) * u64::from(*count);
                        assert!(end <= 192, "a machine word has 192 bits");
                        let v = m.get(at(fp, *value)?);
                        let bb = bits_base(&mut m, fp, *dest, offset.saturating_add(*count), "windows pointer")
                            .map_err(fail)?;
                        for i in 0..*count {
                            let mut n = 0usize;
                            for j in 0..*width {
                                n |= (word_bit(v, start + i * width + j) as usize) << j;
                            }
                            m.put(bb + offset + i, F192::from(primitives::field::g_pow(n)))?;
                        }
                    }
                    RHint::DigitDecomposeExp {
                        value,
                        dst,
                        nbits,
                        ndigits,
                        digit_bits,
                        start,
                        start_cell,
                    } => {
                        const WHAT: &str = "hint_decompose_digits_exponent value";
                        let x = in_k(WHAT, m.get(at(fp, *value)?)).map_err(fail)?;
                        let n =
                            bounded_dlog(x, *nbits).ok_or_else(|| fail(Fault::NotAGPower { what: WHAT, value: x }))?;
                        let s = match start_cell {
                            None => *start,
                            Some(c) => {
                                const WHAT: &str = "hint_decompose_digits_exponent start";
                                let y = in_k(WHAT, m.get(at(fp, *c)?)).map_err(fail)?;
                                bounded_dlog(y, 7).ok_or_else(|| fail(Fault::NotAGPower { what: WHAT, value: y }))?
                                    as u32
                            }
                        };
                        let bb = bits_base(&mut m, fp, *dst, *ndigits, "hint_decompose_digits_exponent pointer")
                            .map_err(fail)?;
                        let mask = (1u128 << digit_bits) - 1;
                        for j in 0..*ndigits {
                            let from = u64::from(s) + u64::from(*digit_bits) * u64::from(j);
                            let d = if from >= 128 { 0 } else { (n >> from) & mask };
                            m.put(bb + j, F192::from(primitives::field::g_pow(d as usize)))?;
                        }
                    }
                    RHint::FieldLimbs { value, base, len } => {
                        assert!((1..=3).contains(len), "an F192 value has three K limbs");
                        let v = m.get(at(fp, *value)?);
                        let limbs = v.to_limbs();
                        let base = run(fp, *base, *len)?;
                        for j in 0..*len {
                            m.put(base + j, F192::from(F64(limbs[j as usize])))?;
                        }
                    }
                    RHint::Inverse { value, dst } => {
                        let v = m.get(at(fp, *value)?);
                        m.put(at(fp, *dst)?, if v.is_zero() { F192::ZERO } else { v.inv() })?;
                    }
                }
                m.hint = None;
            }
        }
        // Cover the g-powers this step may index (g²·pc return target, g^fp).
        m.g.grow_to((pc as usize + 2).max(fp as usize));

        let bytecode_read = trace.bytecode_count[pc as usize];
        trace.bytecode_count[pc as usize] += 1;

        // Loaded once: the shared Xor/Mul arm needs the discriminant again,
        // and `Op` is wide enough that re-reading it costs a second load.
        let op = program.prog[pc as usize];
        match op {
            Op::Xor { a, b, c } | Op::Mul { a, b, c } => {
                let is_xor = matches!(op, Op::Xor { .. });
                let (aa, ab, ac) = (at(fp, a)?, at(fp, b)?, at(fp, c)?);
                // The row is the equality `m[c] = m[a] op m[b]` over write-once
                // memory. Normally the operands are known and the result is
                // computed forward; for a `MUL` whose result is already written
                // and exactly one of whose operands is not, the runner
                // back-solves that operand, which is what produces the
                // range-check complement `y = g^{k-1}·x^{-1}` from
                // `MUL x·y = g^{k-1}`, and the quotient of `a / b`, with no
                // dedicated hint.
                //
                // `XOR` deliberately does NOT deduce. Nothing asks it to (both
                // users are `MUL`), and an `XOR` into an already-written cell is
                // how `assert a == b` is spelled, so deducing there would define
                // the operand the assert exists to check instead of failing on it.
                if !is_xor && m.written(ac) {
                    let (ha, hb) = (m.written(aa), m.written(ab));
                    if ha ^ hb {
                        let vk = m.get(if ha { aa } else { ab });
                        if vk.is_zero() {
                            return Err(fail(Fault::BackSolveThroughZero));
                        }
                        let vc = m.get(ac);
                        m.put(if ha { ab } else { aa }, vc * vk.inv())?;
                    }
                }
                // Each access advances its cell's count, in flush order, so a cell two
                // operands alias still pairs each access with its own count.
                let (va, ra) = m.read(aa);
                let (vb, rb) = m.read(ab);
                let vc = if is_xor { va + vb } else { va * vb };
                let rc = m.put_counted(ac, vc)?;
                let row = Xrow {
                    pc,
                    fp,
                    ra,
                    rb,
                    rc,
                    bytecode_read,
                };
                if is_xor {
                    trace.xor.push(row);
                } else {
                    trace.mul.push(row);
                }
                pc += 1;
            }
            Op::Set { o, k } => {
                let r = m.put_counted(at(fp, o)?, super::from_scalar(k))?;
                trace.set.push(Srow {
                    pc,
                    fp,
                    r,
                    bytecode_read,
                });
                pc += 1;
            }
            Op::Deref { o1, o2, o3, mode } => {
                let a1 = at(fp, o1)?;
                let (p, r1) = m.read(a1);
                let p_addr = p.as_base().ok_or_else(|| fail(Fault::WildPointer { value: p }))?;
                // The DEREF table reads the cell at the product `p·g^o2`, so `p` need be no address:
                // the pointer's log when it has one in range (an allocation notes it), else
                // the product's.
                let a2 = match m.g.log(p_addr).map(|b| u64::from(b) + u64::from(o2)) {
                    Some(c) if c < u64::from(MAX_CELLS) => c as u32,
                    _ => {
                        m.g.log(p_addr * F64::G.pow(u128::from(o2)))
                            .ok_or_else(|| fail(Fault::WildPointer { value: p }))?
                    }
                };
                let a3 = at(fp, o3)?;
                match mode {
                    DerefMode::Cell => m.deref_cell(a2, a3)?,
                    DerefMode::Pc => {
                        // The return target and the frame base are stored as
                        // addresses, and JUMP reads them back.
                        m.g.note(pc as usize + 2);
                        let v = F192::from(m.g.pow(pc as usize + 2));
                        m.put(a2, v)?;
                    }
                    DerefMode::Fp => {
                        m.g.note(fp as usize);
                        let v = F192::from(m.g.pow(fp as usize));
                        m.put(a2, v)?;
                    }
                }
                let r2 = m.bump(a2);
                let r3 = m.bump(a3);
                trace.deref.push(Drow {
                    pc,
                    fp,
                    r1,
                    r2,
                    r3,
                    bytecode_read,
                });
                pc += 1;
            }
            Op::Jump { oc, od, of } => {
                let (ac, ad, af) = (at(fp, oc)?, at(fp, od)?, at(fp, of)?);
                // All three cells are K-valued on EVERY row, taken or not: the
                // table commits one lane each and their memory flushes carry
                // literal zeros above it (§sec:tab-jump), which the bus would
                // otherwise not balance. A guest branches on g-powers; the one
                // idiom that once branched on a word, `assert a != b`, takes an
                // inverse hint instead (§sec:prog-div-ne).
                let mut read = |what, cell| {
                    let (v, count) = m.read(cell);
                    Ok::<_, Fault>((in_k(what, v)?, count))
                };
                let (c, rc) = read("JUMP condition", ac).map_err(fail)?;
                let (d, rd) = read("JUMP target", ad).map_err(fail)?;
                let (f, rf) = read("JUMP fp", af).map_err(fail)?;
                // The is-nonzero witness `w = c⁻¹` is never used for control
                // flow, only recorded as a witness column, so it is not
                // computed here at all: `JumpTable::fill` batch-inverts every
                // row's condition at once (§the trace rows in `cpu::trace`).
                let taken = !c.is_zero();
                trace.jump.push(Jrow {
                    pc,
                    fp,
                    rc,
                    rd,
                    rf,
                    bytecode_read,
                });
                if taken {
                    pc = m.g.log_below(d, program.prog.len()).ok_or_else(|| {
                        fail(Fault::NotAGPower {
                            what: "JUMP target",
                            value: d,
                        })
                    })?;
                    fp = m.g.log(f).ok_or_else(|| {
                        fail(Fault::NotAGPower {
                            what: "JUMP fp",
                            value: f,
                        })
                    })?;
                } else {
                    pc += 1;
                }
            }
            Op::Keccak { .. } => {
                use crate::keccak::ROW_CELLS;
                use verifier::layout::KECCAK_READ_CELLS;
                let k = isa::KeccakOp::of(&op);
                let fl = k.flags;
                // The counts in flush order, so a cell two operands alias still pairs each access with its own count.
                // A cell not written keeps count 0.
                let mut r = [0; ROW_CELLS];
                // The message cells, then the capacity cells, then the value slots' cells.
                let mut reads = [[0; 2]; KECCAK_READ_CELLS];
                let mut cells = [0u32; KECCAK_READ_CELLS];
                for (c, cell) in cells.iter_mut().enumerate() {
                    let (offset, step) = k.cell_parts(c);
                    *cell = at(at(fp, offset)?, step)?;
                }
                for (c, read) in reads.iter_mut().enumerate() {
                    let (word, count) = m.read(cells[c]);
                    // A cell's read carries a zero top limb, so a word with one set has no row.
                    if word.c2 != 0 {
                        return Err(fail(Fault::KeccakInput { cell: cells[c] }));
                    }
                    (*read, r[c]) = ([word.c0, word.c1], count);
                }
                let (mut lanes, fill) =
                    isa::keccak_input(fl, &reads).map_err(|c| fail(Fault::KeccakInput { cell: cells[c] }))?;
                keccak_steps.push(lanes);
                primitives::hash::keccak_f(&mut lanes);
                // The written cells' counts follow the reads'.
                let writes = KECCAK_READ_CELLS;
                let base = at(fp, k.out())?;
                let placed = if let Some(o) = fl.place {
                    // A prior top limb that is set conflicts with the write's zero one.
                    let low = |w: F192| [w.c0, w.c1];
                    let cells = (0..fl.written() as u32)
                        .map(|c| at(base, c))
                        .collect::<Result<Vec<_>, _>>()?;
                    let prior: Vec<_> = cells.iter().map(|&c| low(m.get(c))).collect();
                    let (words, fills) = isa::place_value(&prior, &lanes, o.into());
                    for (j, (&cell, word)) in cells.iter().zip(words).enumerate() {
                        r[writes + j] = m.put_counted(cell, cell_word(word))?;
                    }
                    fills
                } else {
                    let state = isa::cells_of_state(fl.out_odd, &lanes);
                    for (j, word) in state.into_iter().take(fl.written()).enumerate() {
                        r[writes + j] = m.put_counted(at(base, j as u32)?, cell_word(word))?;
                    }
                    [0; 4]
                };
                trace.keccak.push(Krow {
                    pc,
                    fp,
                    r,
                    bytecode_read,
                    fill,
                    placed,
                });
                pc += 1;
            }
        }
        steps += 1;
    }

    trace.counts = trace.bytecode_count.iter().copied().max().unwrap_or(0).max(m.counts) as usize + 1;
    // The memory announced: the least power of two covering every cell the run touched
    // (the boundary tables read a dense image).
    let mem_used = m.cells.used;
    Ok(Execution {
        mem: Memory {
            len: mem_used.next_power_of_two(),
            cells: m.cells,
        },
        cycles: steps,
        mem_used,
        unconstrained_reads: m.unwritten_reads,
        trace,
    })
}
