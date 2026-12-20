//! The witness: every round's state before `chi`, sliced by bit position.
//!
//! A word holds one position of 64 instances, and a block is 512 instances: eight such words
//! per position, laid out position after position. Only every `depth`-th state is committed,
//! as lanes.

use primitives::field::F64;
use primitives::hash::positions::linear;
use primitives::hash::{RC, ROUNDS, STATE_LANES};
use verifier::keccak::{BITS, along};

/// Instances a block holds, and the words one position of a block takes.
pub const BLOCK: usize = 512;
pub(crate) const BLOCK_WORDS: usize = 8;
/// Words one block of one state takes.
pub(crate) const BLOCK_LEN: usize = BITS * BLOCK_WORDS;

/// The eight words of position `j` of a sliced block.
#[inline]
pub(crate) fn words(block: &[u64], j: usize) -> &[u64; BLOCK_WORDS] {
    block[j * BLOCK_WORDS..][..BLOCK_WORDS].try_into().expect("eight words")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// `log2` of the number of instances, at least 9.
    pub(crate) n_log: usize,
    /// Rounds between two committed states. Divides 24.
    pub(crate) depth: usize,
}

impl Shape {
    pub const fn new(n_instances: usize, depth: usize) -> Self {
        assert!(ROUNDS.is_multiple_of(depth), "depth must divide the round count");
        let n = if n_instances < BLOCK { BLOCK } else { n_instances };
        let n_log = n.next_power_of_two().ilog2() as usize;
        let shape = Self { n_log, depth };
        // Every size this crate derives is at most the `2^stack_log` words of the committed block
        // (`slots <= 2^slot_log`), so bounding that one bounds them all.
        assert!(
            shape.stack_log() < usize::BITS as usize,
            "too many instances for one batch"
        );
        shape
    }

    pub const fn n_log(&self) -> usize {
        self.n_log
    }
    pub const fn depth(&self) -> usize {
        self.depth
    }
    pub const fn n(&self) -> usize {
        1 << self.n_log
    }
    pub const fn n_blocks(&self) -> usize {
        self.n() / BLOCK
    }
    pub const fn segments(&self) -> usize {
        ROUNDS / self.depth
    }
    pub const fn seg_log(&self) -> usize {
        self.segments().next_power_of_two().ilog2() as usize
    }
    /// Variables of a pack index: the instance index without its low four bits.
    pub(crate) const fn pack_vars(&self) -> usize {
        self.n_log - 4
    }
    /// Variables the layer sumcheck binds: a pack, then a segment.
    pub(crate) const fn y_vars(&self) -> usize {
        self.pack_vars() + self.seg_log()
    }
    /// Committed lanes per instance: the state each segment starts from.
    pub const fn slots(&self) -> usize {
        STATE_LANES * self.segments()
    }
    pub const fn slot_log(&self) -> usize {
        self.slots().next_power_of_two().ilog2() as usize
    }
    /// `log2` of the committed stack, in words.
    pub const fn stack_log(&self) -> usize {
        self.n_log + self.slot_log()
    }
    /// The words a batch proved alone commits: its states, rounded up to a whole lane of the stack, as
    /// `verifier::verify_keccak_batch` reads them.
    pub fn committed_len(&self) -> usize {
        let states = (self.slots() * self.n()) as u64;
        verifier::layout::committed_lanes(states, self.stack_log())
            << (self.stack_log() - verifier::INITIAL_FOLDING_FACTOR)
    }
    /// The round whose output segment `segment` claims after `step` layers.
    pub fn round(&self, segment: usize, step: usize) -> usize {
        self.depth * (segment + 1) - step
    }
}

/// Transpose a 64 by 64 bit matrix: bit `c` of row `r` becomes bit `r` of row `c`.
pub(crate) fn transpose64(a: &mut [u64; 64]) {
    let mut j = 32;
    let mut mask = 0x0000_0000_ffff_ffffu64;
    while j != 0 {
        for k in 0..64 {
            if k & j == 0 {
                let t = ((a[k] >> j) ^ a[k + j]) & mask;
                a[k + j] ^= t;
                a[k] ^= t << j;
            }
        }
        j >>= 1;
        mask ^= mask << j;
    }
}

/// One position of a block.
type Word = [u64; BLOCK_WORDS];

fn xor(a: Word, b: Word) -> Word {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// Every state of one block, sliced: its input state, then the state each round applies `chi` to, [`BLOCK_LEN`] words
/// each.
type Rounds = Vec<u64>;

/// Run one block of instances, padded with all-zero inputs, for `rounds` rounds.
///
/// `store(words)` receives the input state, then the state each round applies `chi` to.
/// `commit(slot, at, lanes)` receives lane `slot % 25` of the state after `depth * (slot / 25)`
/// rounds, for instances `at..at + 64` of the block: every state a segment starts from, the output
/// not being committed.
fn run_block(
    depth: usize,
    rounds: usize,
    inputs: &[[u64; STATE_LANES]],
    mut store: impl FnMut(&[Word]),
    mut commit: impl FnMut(usize, usize, &[u64; 64]),
) {
    assert!(inputs.len() <= BLOCK);
    let mut state = vec![[0u64; BLOCK_WORDS]; BITS];
    let mut u = vec![[0u64; BLOCK_WORDS]; BITS];
    let mut rows = [0u64; 64];
    for lane in 0..STATE_LANES {
        for w in 0..BLOCK_WORDS {
            for (i, row) in rows.iter_mut().enumerate() {
                *row = inputs.get(64 * w + i).map_or(0, |x| x[lane]);
            }
            transpose64(&mut rows);
            for z in 0..64 {
                state[64 * lane + z][w] = rows[z];
            }
        }
    }
    let mut lanes = |m: usize, state: &[Word]| {
        let mut rows = [0u64; 64];
        for lane in 0..STATE_LANES {
            for w in 0..BLOCK_WORDS {
                for z in 0..64 {
                    rows[z] = state[64 * lane + z][w];
                }
                transpose64(&mut rows);
                commit(STATE_LANES * m + lane, 64 * w, &rows);
            }
        }
    };
    store(&state);
    lanes(0, &state);
    for round in 1..=rounds {
        linear(&state, &mut u, xor);
        store(&u);
        for (j, s) in state.iter_mut().enumerate() {
            let (a, b, c) = (&u[j], &u[along(j, 1)], &u[along(j, 2)]);
            *s = std::array::from_fn(|w| a[w] ^ (!b[w] & c[w]));
        }
        for z in (0..64).filter(|z| RC[round - 1] >> z & 1 == 1) {
            state[z] = state[z].map(|w| !w);
        }
        if round.is_multiple_of(depth) && round < ROUNDS {
            lanes(round / depth, &state);
        }
    }
}

/// Every state of a block, its committed lanes going to `commit` as [`run_block`]'s.
fn all_rounds(depth: usize, inputs: &[[u64; STATE_LANES]], commit: impl FnMut(usize, usize, &[u64; 64])) -> Rounds {
    let mut states = Vec::with_capacity((ROUNDS + 1) * BLOCK_LEN);
    let store = |words: &[Word]| states.extend_from_slice(words.as_flattened());
    run_block(depth, ROUNDS, inputs, store, commit);
    states
}

/// Block `g` of `inputs`, shorter at their end.
fn inputs_of(inputs: &[[u64; STATE_LANES]], g: usize) -> &[[u64; STATE_LANES]] {
    &inputs[(g * BLOCK).min(inputs.len())..((g + 1) * BLOCK).min(inputs.len())]
}

pub struct Witness {
    pub shape: Shape,
    /// The first blocks of the batch, in order. The others are all `padding`.
    blocks: Vec<Rounds>,
    padding: Option<Rounds>,
}

impl Witness {
    /// Run every instance, padding the batch with all-zero inputs, and write the committed
    /// lanes into `committed`: lane `l` of the state after `depth * m` rounds, for `m` below the
    /// segment count, is slot `25 * m + l`, one word per instance. Whatever `committed` has past
    /// the last slot is zeroed, so a caller whose spare slots carry other columns (§cpu) passes
    /// the states' prefix alone. The blocks after the last input are run once, as the padding block.
    pub fn generate(shape: Shape, inputs: &[[u64; STATE_LANES]], committed: &mut [F64]) -> Self {
        Self::write_committed(shape, inputs, committed);
        Self::of_inputs(shape, inputs.len().div_ceil(BLOCK), inputs)
    }

    /// The witness of `inputs`, padded with all-zero inputs, the blocks from `written` on being the padding block.
    fn of_inputs(shape: Shape, written: usize, inputs: &[[u64; STATE_LANES]]) -> Self {
        assert!(inputs.len() <= written * BLOCK && written <= shape.n_blocks());
        Self {
            shape,
            blocks: parallel::map_collect(written, 1, |g| {
                all_rounds(shape.depth, inputs_of(inputs, g), |_, _, _| {})
            }),
            padding: (written < shape.n_blocks()).then(|| all_rounds(shape.depth, &[], |_, _, _| {})),
        }
    }

    /// Write the committed lanes of `inputs`, padded with all-zero steps, into `committed`, laid out as `generate`
    /// writes it, keeping no round.
    pub fn write_committed(shape: Shape, inputs: &[[u64; STATE_LANES]], committed: &mut [F64]) {
        let (n, slots) = (shape.n(), shape.slots());
        assert!(inputs.len() <= n);
        assert!(committed.len() >= slots * n && committed.len() <= 1 << shape.stack_log());
        committed[slots * n..].fill(F64::ZERO);
        // The output is not committed, so the last segment does not run.
        let rounds = ROUNDS - shape.depth;
        let written = inputs.len().div_ceil(BLOCK);
        for g in 0..written {
            run_block(
                shape.depth,
                rounds,
                inputs_of(inputs, g),
                |_| {},
                |slot, at, lanes| {
                    let out = &mut committed[slot * n + g * BLOCK + at..][..64];
                    for (out, &lane) in out.iter_mut().zip(lanes) {
                        *out = F64(lane);
                    }
                },
            );
        }
        if written < shape.n_blocks() {
            // Every instance of the padding block is the same.
            run_block(
                shape.depth,
                rounds,
                &[],
                |_| {},
                |slot, at, lanes| {
                    if at == 0 {
                        committed[slot * n + written * BLOCK..(slot + 1) * n].fill(F64(lanes[0]));
                    }
                },
            );
        }
    }

    /// The witness of the first `instances` instances, rebuilt from their committed inputs.
    ///
    /// - `committed` is laid out as `generate` writes it.
    /// - The blocks past the last input are the padding block.
    pub fn from_committed(shape: Shape, instances: usize, committed: &[F64]) -> Self {
        let n = shape.n();
        assert!(instances <= n && committed.len() >= STATE_LANES * n);
        // Slot `l` holds lane `l` of every input, a word per instance. A step past the last
        // input reads the all-zero input the block pads with.
        let written = instances.div_ceil(BLOCK);
        let inputs: Vec<[u64; STATE_LANES]> = (0..written * BLOCK)
            .map(|i| std::array::from_fn(|lane| committed[lane * n + i].0))
            .collect();
        Self::of_inputs(shape, written, &inputs)
    }

    /// Blocks `written()..` of the batch are all the padding block, every instance of which is
    /// the all-zero input.
    pub fn written(&self) -> usize {
        self.blocks.len()
    }

    /// Block `g` of the state round `round` applies `chi` to, rounds counted from 1, or of the
    /// input state for `round` 0, sliced.
    pub fn layer(&self, round: usize, g: usize) -> &[u64] {
        assert!(g < self.shape.n_blocks());
        let states = match self.blocks.get(g) {
            Some(states) => states,
            None => self.padding.as_ref().expect("a padding block"),
        };
        &states[round * BLOCK_LEN..][..BLOCK_LEN]
    }
}

#[cfg(test)]
impl Witness {
    /// The witness of every block run, the padding ones included.
    pub(crate) fn dense(shape: Shape, inputs: &[[u64; STATE_LANES]]) -> Self {
        Self::of_inputs(shape, shape.n_blocks(), inputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::hash::positions::iota_bit;
    use primitives::rng::StdRng;

    #[test]
    fn transpose_matches_its_definition() {
        let mut rng = StdRng::seed_from_u64(8);
        let a: [u64; 64] = rng.random();
        let mut b = a;
        transpose64(&mut b);
        for r in 0..64 {
            for c in 0..64 {
                assert_eq!(b[c] >> r & 1, a[r] >> c & 1);
            }
        }
    }

    #[test]
    fn committed_states_follow_the_permutation() {
        let mut rng = StdRng::seed_from_u64(9);
        let inputs: Vec<[u64; STATE_LANES]> = (0..1100).map(|_| rng.random()).collect();
        let shape = Shape::new(inputs.len(), 8);
        let mut committed = vec![F64(1); 1 << shape.stack_log()];
        let witness = Witness::generate(shape, &inputs, &mut committed);
        let n = shape.n();
        for x in (0..n).step_by(37) {
            let state = inputs.get(x).copied().unwrap_or([0; STATE_LANES]);
            for lane in 0..STATE_LANES {
                assert_eq!(committed[lane * n + x].0, state[lane]);
            }
            // The state after 16 rounds, bit by bit.
            let mut bits: Vec<bool> = (0..BITS).map(|j| state[j / 64] >> (j % 64) & 1 == 1).collect();
            for round in 1..=16 {
                let mut u = vec![false; BITS];
                linear(&bits, &mut u, |a, b| a ^ b);
                for j in 0..BITS {
                    bits[j] = u[j] ^ (!u[along(j, 1)] & u[along(j, 2)]) ^ (j < 64 && iota_bit(round, j));
                }
            }
            for lane in 0..STATE_LANES {
                let word = (0..64).fold(0u64, |w, z| w | (bits[64 * lane + z] as u64) << z);
                assert_eq!(committed[(2 * STATE_LANES + lane) * n + x].0, word, "instance {x}");
            }
        }
        assert!(committed[shape.slots() * n..].iter().all(|w| w.0 == 0));
        // A witness rebuilt from the committed column holds the same rounds.
        let rebuilt = Witness::from_committed(shape, inputs.len(), &committed);
        assert_eq!(rebuilt.written(), 3);
        assert!(rebuilt.blocks == witness.blocks && rebuilt.padding == witness.padding);
    }

    /// A shape whose committed block would not fit a `usize` is refused.
    #[test]
    #[should_panic(expected = "too many instances")]
    fn an_unrepresentable_batch_is_refused() {
        Shape::new(1usize << 63, 12);
    }
}
