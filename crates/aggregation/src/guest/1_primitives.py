# The recursive aggregation guest: zkDSL, not runnable Python (see
# crates/zkdsl_compiler/zkDSL.md). One node of an aggregation tree verifies raw leanXMSS
# and leanSPHINCS signatures and sub-proofs OF THIS SAME BYTECODE, and publishes the
# statement digest binding its signature claims and at most one LeanDA root: that of a
# blob matrix it checks directly, or one of its children's, passed on.
# Reading order: `main` is the
# node, `verify_sub` the in-circuit copy of `verifier::verify_execution`, and
# `open_stacked` the WHIR opening it dispatches into.
#
# Every `*_PLACEHOLDER` below is filled by the host at compile time
# (the `aggregation` crate's `placeholder_map`), so one source serves every inner
# shape. Names follow doc/leanvm/preamble/macros.tex.
from snark_lib import *

# ---------------------------------------------------------------- proof stream
# The proof stream rides ONE padded witness hint (the guest walks only the prefix
# the shape dictates); binding always comes from the per-word absorbs.
STREAM_CAP = STREAM_CAP_PLACEHOLDER
MIN_LOG_MEM = MIN_LOG_MEM_PLACEHOLDER
MAX_LOG_MEM = MAX_LOG_MEM_PLACEHOLDER
INV_GEN = INV_GEN_PLACEHOLDER

# ------------------------------------------------------------- the field, GF(2^192)
# Tower F192 = F64[Y]/(Y^3+Y+1). Y_TOWER embeds Y and Y_SQ embeds Y^2 for reassembling
# a word lo + mid*Y + top*Y^2, and Y_INV = Y^2 + 1 splits a word into its limbs once the
# low one is hinted. A KECCAK cell is a word whose top limb is zero, which the memory
# bus enforces for every cell a KECCAK reads or writes. COORD_BASIS is the coordinate
# basis e_i of F192 (which spans the WHOLE field, unlike the g-power basis GEN**i, which
# spans only F64): a value reconstructs as Σ b_i·COORD_BASIS[i] from its coordinate bits.
FIELD_BITS = 192
# A query position's path bits are dispatched on QW at a time (`walk_path`), and the windows one
# squeezed word's positions take fill at most QUERY_WINDOWS_CAP cells (`decode_query_windows`).
QW = QW_PLACEHOLDER
QUERY_WINDOWS_CAP = QUERY_WINDOWS_CAP_PLACEHOLDER
BASE_FIELD_BITS = 64
Y_TOWER = Y_TOWER_PLACEHOLDER
Y_SQ = Y_SQ_PLACEHOLDER
Y_INV = Y_INV_PLACEHOLDER
COORD_BASIS = COORD_BASIS_PLACEHOLDER
# Phi, the F2-linear map that batches the 64 ring-switch slice claims, is
# drawn as two rows of RING_MAP_WIDTH challenges, f_p then g_b. RING_W[p] = x^(-2^(64 - 8p)),
# the inverse of the target's Horner point z_p.
RING_MAP_WIDTH = 8
RING_W = RING_W_PLACEHOLDER
RS_CHUNK = 8  # ring-switch rows (target) or coordinates (weight) per loop iteration
RS_CHUNK_BITS = 3
RES_BATCH = 8  # residual queries per loop iteration
RS_COUNT_BITS = 6  # a ring-switch coordinate count is below 2^RS_COUNT_BITS
# Exponent bit-widths, wider than the 2^30 caps need: a count's log is below
# COUNT_BITS; a structural size (sums of 2^kappa, packing offsets) fits SIZE_BITS
# bits; and a structural LOG announced as an integer word (log_mem, log_inv_rate),
# raised to a g-power by g_power_of_word, is below SIZE_BITS, so LOG_WORD_BITS bits
# make the reconstruction the bound (a larger log cannot reproduce itself from them).
COUNT_BITS = 33
SIZE_BITS = 34
LOG_WORD_BITS = 6

# ------------------------------------------------------------------- Fiat-Shamir
# An absorbed scalar's fourth lane is its domain tag (fs_pack), its first three its
# limbs, so a role is never smuggled through the data lanes. A sponge travels as one
# cell, a pointer to its state.
DS_OBSERVE = 1
DS_POW_NONCE = 4

# ----------------------------------------------------------- loop-carried chains
# A loop whose state is several fields keeps ONE heap run of N cells per iteration,
# so a step is one pointer multiply rather than one per field.
PAIR_SLOTS = 2  # a two-field chain
# A record's Fiat-Shamir sponge is its pointer (`fs_ptr`), at field *_FS, one cell.
# A sponge with a full rate waiting: its pointer, then those eight rate cells.
PEND_SLOTS = 1 + 8
# One sumcheck round of the bus GKR or the table batch.
ROUND_FS = 0
ROUND_CURSOR = ROUND_FS + 1
ROUND_CLAIM = ROUND_CURSOR + 1
ROUND_SLOTS = ROUND_CLAIM + 1
# One product layer of the bus GKR.
LAYER_FS = 0
LAYER_CURSOR = LAYER_FS + 1
LAYER_VALS = LAYER_CURSOR + 1  # the trees' claims, N_GKR_TREES of them
LAYER_POS = LAYER_VALS + 3
LAYER_SLOTS = LAYER_POS + 1

# ---------------------------------------------------- the bus: sides and blocks
# Bus sides, whose blocks the layout gives, and the GKR's trees, one a side: push and
# pull under the fingerprint (fp_w, beta), then count, whose tuples weigh the count
# alone, at beta = 0.
PUSH_SIDE = 0
PULL_SIDE = 1
COUNT_SIDE = 2
N_GKR_SIDES = 3
N_GKR_TREES = N_GKR_SIDES
MU_CAP = MU_CAP_PLACEHOLDER
# Bus blocks, flattened across the 3 sides (side s covers blocks
# [SIDE_BLOCK_START[s], SIDE_BLOCK_START[s+1])). The block STRUCTURE is
# protocol-fixed and baked: each block's coord range [BLOCK_COORD_OFF,
# +BLOCK_COORD_COUNT), per coord its COORD_TYPE kind (leaf.rs::Coord's, read on framework
# blocks only), COORD_CONST (a const's value, a product's or scaled column's K, else 0), and the kappa
# SOURCE map (BLOCK_KAPPA_SRC/ADJ: 0 = const adj, 1 = log_mem, 2+t = tau_t). The
# block SHAPES are all reconstructed at runtime from the certified logs: kappa
# directly, the selector bits by pinned advice-decompositions. BLOCK_TABLE names
# the table a block's flush belongs to, or NO_TABLE for the framework blocks
# (boundary, memory seed/finalize, bytecode seed/finalize); it is also what marks a
# block as owned, an owned block's fingerprint being settled by the table sumcheck
# off its table's column evaluations.
COORD_KIND_CONST = 0
COORD_KIND_COL = 1
COORD_KIND_SCALED = 2
COORD_KIND_INDEX = 3
COORD_KIND_PUBLIC = 4
COORD_KIND_PROD = 5
NO_TABLE = NO_TABLE_PLACEHOLDER
SIDE_BLOCK_START = SIDE_BLOCK_START_PLACEHOLDER
N_BLOCKS = N_BLOCKS_PLACEHOLDER
N_COORDS = N_COORDS_PLACEHOLDER
BLOCK_KAPPA_SRC = BLOCK_KAPPA_SRC_PLACEHOLDER
BLOCK_KAPPA_ADJ = BLOCK_KAPPA_ADJ_PLACEHOLDER
BLOCK_TABLE = BLOCK_TABLE_PLACEHOLDER
BLOCK_SIDE = BLOCK_SIDE_PLACEHOLDER
N_BLOCK_GROUPS = N_BLOCK_GROUPS_PLACEHOLDER
BLOCK_GROUP_START = BLOCK_GROUP_START_PLACEHOLDER  # a block group's first block, then N_BLOCKS
SIDE_GROUP_START = SIDE_GROUP_START_PLACEHOLDER    # a side's first block group, then N_BLOCK_GROUPS
BLOCK_COORD_OFF = BLOCK_COORD_OFF_PLACEHOLDER
BLOCK_COORD_COUNT = BLOCK_COORD_COUNT_PLACEHOLDER
COORD_TYPE = COORD_TYPE_PLACEHOLDER
COORD_CONST = COORD_CONST_PLACEHOLDER
# A table coord's value on its table's padding row (doc sec:e2e-pad), zero for a
# framework coord: a block's rows past its table's announced count flush nothing,
# their leaves being 1, so the decompose adds back what its form sums there.
COORD_PADDING = COORD_PADDING_PLACEHOLDER
# Claim dedup: push/pull share their GKR point, so a column read by two blocks with
# the same kappa (across OR within the sides) is streamed and opened ONCE.
# COORD_FRESH = 1 on the first occurrence (read the stream, fill pool slot
# COORD_CLAIM_SLOT), 0 on a duplicate (reuse that slot).
COORD_FRESH = COORD_FRESH_PLACEHOLDER
COORD_FRESH_POS = COORD_FRESH_POS_PLACEHOLDER  # a fresh coordinate's place among the words the decomposition absorbs
N_FRESH = N_FRESH_PLACEHOLDER
COORD_CLAIM_SLOT = COORD_CLAIM_SLOT_PLACEHOLDER
# A TABLE block's coordinates, flattened into TERMS: coord c is
# Σ_{j < COORD_TERM_COUNT[c]} term(COORD_TERM_OFF[c] + j), each term a TERM_TYPE
# kind over that table's LOCAL column indices TERM_COL_A/TERM_COL_B, scaled by
# TERM_CONST. Those coords raise no claim (the table sumcheck settles them), which
# is what lets one carry a value the row DERIVES from its columns: an XOR/MUL
# result, a DEREF store, a JUMP successor. A framework coord has no terms.
COORD_TERM_OFF = COORD_TERM_OFF_PLACEHOLDER
COORD_TERM_COUNT = COORD_TERM_COUNT_PLACEHOLDER
TERM_TYPE = TERM_TYPE_PLACEHOLDER
TERM_CONST = TERM_CONST_PLACEHOLDER
TERM_COL_A = TERM_COL_A_PLACEHOLDER
TERM_COL_B = TERM_COL_B_PLACEHOLDER
COORD_DIFF_OFF = COORD_DIFF_OFF_PLACEHOLDER  # a pull coordinate less its push twin's, as terms
COORD_DIFF_COUNT = COORD_DIFF_COUNT_PLACEHOLDER
N_BUS_CLAIMS = N_BUS_CLAIMS_PLACEHOLDER
INDEX_MLE_FACTORS = INDEX_MLE_FACTORS_PLACEHOLDER  # 1 + g^(2^i)
# Committed-coordinate claims (Col/GCol coords across all sides) and the deferred
# bytecode values (Public coords).
N_CLAIMS = N_CLAIMS_PLACEHOLDER
# A bus tuple's coordinates index the 2^N_TUPLE_BITS fingerprint slots, a weight
# each (doc sec:gp). The stacked bytecode has BYTECODE_COLS encoding columns, stacked along
# LOG2_BYTECODE_COLS selector bits into ONE multilinear; push and pull share their
# GKR point, so the columns are opened ONCE.
N_TUPLE_BITS = 4
N_TUPLE_SLOTS = 16
BYTECODE_COLS = BYTECODE_COLS_PLACEHOLDER
LOG2_BYTECODE_COLS = LOG2_BYTECODE_COLS_PLACEHOLDER

# ------------------------------------------------------------- the six tables
# The table sumcheck's batch carries EVERY column of a table, because its bus forms
# read the flushed ones and its constraint the rest; TABLE_COLS_CAP caps the
# evaluation frame. The prover sends all TABLE_WIDTHS[t] of them, from TABLE_COL_BASE[t]
# among every table's. ETA_OFFSET[t] starts table t's disjoint range of zc_xi
# powers; the bus forms take ETA_FORM_BASE + tree, the SAME N_GKR_TREES powers for
# every table, and that sharing is what makes the batch's target derivable from the
# trees' leaf claims. FLOORS[t] is the table's least log height (the Keccak reduction
# is sized for at least one block of 2^9 steps).
TABLE_JUMP = 4
TABLE_KECCAK = 5
N_TABLES = N_TABLES_PLACEHOLDER
FLOORS = FLOORS_PLACEHOLDER
TABLE_WIDTHS = TABLE_WIDTHS_PLACEHOLDER
TABLE_COL_BASE = TABLE_COL_BASE_PLACEHOLDER  # a table's first evaluation among all of them
N_COL_EVALS = N_COL_EVALS_PLACEHOLDER
TABLE_COLS_CAP = TABLE_COLS_CAP_PLACEHOLDER
ETA_OFFSET = ETA_OFFSET_PLACEHOLDER
ETA_FORM_BASE = ETA_FORM_BASE_PLACEHOLDER
N_ETA_POWS = N_ETA_POWS_PLACEHOLDER

# ------------------------------------------------- Keccak, by GKR over its rounds
# q_keccak holds a step's state every KECCAK_DEPTH rounds but its output, a lane per
# slot and a word per step; a pack is KECCAK_PACK consecutive steps, embedded in a polynomial of
# degree under KECCAK_EMBED_BITS whose products have KECCAK_PROD_BITS coefficients.
# The *_START / *_IDX pairs are index lists: row i is IDX[START[i] .. START[i + 1]].
KECCAK_DEPTH = KECCAK_DEPTH_PLACEHOLDER
KECCAK_SEGMENTS = KECCAK_SEGMENTS_PLACEHOLDER
KECCAK_SEG_LOG = KECCAK_SEG_LOG_PLACEHOLDER
KECCAK_PACK = KECCAK_PACK_PLACEHOLDER
KECCAK_PACK_LOG = 4
KECCAK_EMBED_BITS = KECCAK_EMBED_BITS_PLACEHOLDER
KECCAK_PROD_BITS = KECCAK_PROD_BITS_PLACEHOLDER
KECCAK_POINT_OFFSET = KECCAK_POINT_OFFSET_PLACEHOLDER
KECCAK_PROJ_A = KECCAK_PROJ_A_PLACEHOLDER
KECCAK_PROJ_B = KECCAK_PROJ_B_PLACEHOLDER
KECCAK_PROJ_OUT = KECCAK_PROJ_OUT_PLACEHOLDER
KECCAK_PROJ_CELLS = KECCAK_PROJ_CELLS_PLACEHOLDER
KECCAK_FAC_START = KECCAK_FAC_START_PLACEHOLDER
KECCAK_FAC_IDX = KECCAK_FAC_IDX_PLACEHOLDER
KECCAK_FAC_DEG = KECCAK_FAC_DEG_PLACEHOLDER
KECCAK_EMB_A = KECCAK_EMB_A_PLACEHOLDER
KECCAK_EMB_B = KECCAK_EMB_B_PLACEHOLDER
KECCAK_EMB_OUT = KECCAK_EMB_OUT_PLACEHOLDER
KECCAK_FAC_N = KECCAK_FAC_N_PLACEHOLDER
KECCAK_EMB_CELLS = KECCAK_EMB_CELLS_PLACEHOLDER
KECCAK_IOTA_START = KECCAK_IOTA_START_PLACEHOLDER
KECCAK_IOTA_IDX = KECCAK_IOTA_IDX_PLACEHOLDER
KECCAK_PI = KECCAK_PI_PLACEHOLDER
KECCAK_RHO = KECCAK_RHO_PLACEHOLDER
KECCAK_SHIFT_USED = KECCAK_SHIFT_USED_PLACEHOLDER
KECCAK_LANES = 25
KECCAK_Z_BITS = 6      # a bit position is z + 64 * lane
KECCAK_LANE_BITS = 5
# The output's words (verifier::keccak::output_words): its lanes, then value windows over lanes 0 to 2, each output
# window KECCAK_OWIN_* a word's run of a lane's bits [FROM, END), weighing x^z times SCALE on bit z. The input words
# (verifier::keccak::input_words): the KECCAK_N_FLAGS flags, bits of q_keccak's slot KECCAK_FLAG_SLOT, then byte runs
# of slots, the input windows KECCAK_IWIN_* grouped by their run and SCALE.
KECCAK_OUT_WORDS = KECCAK_OUT_WORDS_PLACEHOLDER
KECCAK_IN_WORDS = KECCAK_IN_WORDS_PLACEHOLDER
KECCAK_N_FLAGS = KECCAK_N_FLAGS_PLACEHOLDER
KECCAK_FLAG_SLOT = KECCAK_FLAG_SLOT_PLACEHOLDER
KECCAK_OWIN_WORD = KECCAK_OWIN_WORD_PLACEHOLDER
KECCAK_OWIN_LANE = KECCAK_OWIN_LANE_PLACEHOLDER
KECCAK_OWIN_FROM = KECCAK_OWIN_FROM_PLACEHOLDER
KECCAK_OWIN_END = KECCAK_OWIN_END_PLACEHOLDER
KECCAK_OWIN_SCALE = KECCAK_OWIN_SCALE_PLACEHOLDER
KECCAK_IWIN_START = KECCAK_IWIN_START_PLACEHOLDER
KECCAK_IWIN_FROM = KECCAK_IWIN_FROM_PLACEHOLDER
KECCAK_IWIN_END = KECCAK_IWIN_END_PLACEHOLDER
KECCAK_IWIN_SCALE = KECCAK_IWIN_SCALE_PLACEHOLDER
KECCAK_IWIN_WORD = KECCAK_IWIN_WORD_PLACEHOLDER
KECCAK_IWIN_SLOT = KECCAK_IWIN_SLOT_PLACEHOLDER
# The word challenge batching the table's claims (keccak_claims): its variables, and where the input words' weights
# start, the output words' at 0.
KECCAK_WORD_BITS = KECCAK_WORD_BITS_PLACEHOLDER
KECCAK_INPUT_BASE = KECCAK_INPUT_BASE_PLACEHOLDER
WORD_LOW_BITS = KECCAK_WORD_BITS - 2  # the word index's challenges in its eq table, the top two weighing quarters
WORD_QUARTER = 2 ** WORD_LOW_BITS
WORD_LOW_OFF = 2 ** WORD_LOW_BITS - 2
KECCAK_LOCAL_BITS = KECCAK_Z_BITS + KECCAK_LANE_BITS
LANE_OFF = 2 ** KECCAK_LANE_BITS - 2  # where a frame eqtree's last level starts
KECCAK_IOTA_BITS = 7   # iota flips slices 2^i - 1 of lane 0 only
QKECCAK_SLOT_LOG = QKECCAK_SLOT_LOG_PLACEHOLDER
SLOT_OFF = 2 ** QKECCAK_SLOT_LOG - 2  # where a frame eqtree's last level starts
KECCAK_SLOTS_USED = KECCAK_SLOTS_USED_PLACEHOLDER  # the slots the opening reads
# The opening's round over a pack coordinate: a sumcheck round's record (ROUND_*), then eq(P, step) and eq(rho, step)
# so far, P the last claim's pack point and rho the instance.
OPEN_EQ_PACK = ROUND_SLOTS
OPEN_EQ_INST = OPEN_EQ_PACK + 1
OPEN_SLOTS = OPEN_EQ_INST + 1
# A claim's record: its value, the sum of its instance weights, pointers to its
# point, its lane table, the local point whose slice coordinates' eq is its slice
# table, and its weight on each position iota can flip (slice 2^i - 1 of lane 0),
# then the instance weights.
KC_VALUE = 0
KC_KAPPA = 1
KC_POINT = 2
KC_LANES = 3
KC_LOCAL = 4
KC_FLIPS = 5
KC_MU = 6
KC_SIZE = KC_MU + KECCAK_PACK
# One round of a layer's sumcheck over packs and segments.
KR_FS = 0
KR_CURSOR = KR_FS + 1
KR_CLAIM = KR_CURSOR + 1
KR_SLOTS = KR_CLAIM + 1
# A layer's round records lie field by field, KR_CAP apart, one per KR_STEP rounds
# and one per round of the remainder: a layer has tau - 3 < 32 rounds, so at most
# 3 + 7 of them after the first.
KR_STEP_LOG = 3
KR_STEP = 2 ** KR_STEP_LOG
KR_CAP = 11

# ------------------------------------------------- the stacked WHIR opening
# The opening is dispatched by the certified committed log-size m through `match`,
# one arm per m, and by the announced rate inside it. The LIG_* tables carry one row
# per (rate, m), emitted from the same level_shapes the prover uses: scalars index as
# TBL[m_idx], per-level values as TBL[m_idx * LIG_MAX_LEVELS + lvl], where m_idx is
# the rate-major candidate index rate * LIG_N_LOG_SIZES + m - LIG_MIN_LOG_SIZE.
LIG_MIN_LOG_SIZE = LIG_MIN_LOG_SIZE_PLACEHOLDER
LIG_N_LOG_SIZES = LIG_N_LOG_SIZES_PLACEHOLDER
LIG_N_RATES = LIG_N_RATES_PLACEHOLDER
# Committed-column kappa sources (0 = const COL_KAPPA_ADJ, 1 = log_mem, 2+t = tau_t)
# and the PCS floor for the stacked size.
N_COMMITTED_COLS = N_COMMITTED_COLS_PLACEHOLDER
N_COLUMN_LOGS = N_COLUMN_LOGS_PLACEHOLDER
COL_KAPPA_SRC = COL_KAPPA_SRC_PLACEHOLDER
COL_KAPPA_ADJ = COL_KAPPA_ADJ_PLACEHOLDER
N_COL_GROUPS = N_COL_GROUPS_PLACEHOLDER
COL_GROUP_START = COL_GROUP_START_PLACEHOLDER  # a column group's first column, then N_COMMITTED_COLS
PCS_MIN_MU = PCS_MIN_MU_PLACEHOLDER
# Level 0's lanes, its leaves' words: the stack's 2^lane_folds rows. Its leaves lead with
# fewer zero lanes than ZERO_LANES_CAP, half of them: every execution stacks above the PCS
# floor, so its placed words fill more than half the stack.
LANES_0 = LANES_0_PLACEHOLDER
ZERO_LANES_CAP = ZERO_LANES_CAP_PLACEHOLDER
# Global maxima; StackBuf frame sizes are parse-time, so they must be baked.
LIG_MAX_LEVELS = LIG_MAX_LEVELS_PLACEHOLDER
# A rate's tables follow the previous rate's, every size and level of it.
LIG_RATE_STRIDE = LIG_N_LOG_SIZES * LIG_MAX_LEVELS
LIG_LOG_MSG_COLS_CAP = LIG_LOG_MSG_COLS_CAP_PLACEHOLDER
YR_LOG_CAP = YR_LOG_CAP_PLACEHOLDER
# The opening's one grind, before every level's queries (a non-final level's lambda
# rides that message). No other challenge grinds.
QUERY_GRIND_BITS = QUERY_GRIND_BITS_PLACEHOLDER
BUS_MIN_MU = BUS_MIN_MU_PLACEHOLDER  # the least push depth of an execution of this bytecode
BC_ROUND_WORDS = 2  # a batching round's (g1, g_inf)
MAX_STACK_LOG = LIG_MIN_LOG_SIZE + LIG_N_LOG_SIZES - 1
SEL_NIBBLES = (MAX_STACK_LOG + 3) // 4  # four selector bits share one table lookup
SEL_EQ_STRIDE = 32                      # a nibble's eq tables over its top 1..4 coords, strided
# Where a nibble's level-w table starts: levels 0..2 interleaved in one 16-cell row, each
# shifted into the others' gaps (their entries are multiples of 8, 4 and 2), level 3 a row.
SEL_EQ_OFF = [4, 2, 1, 16]
EQ_CHAIN_ARMS = SIZE_BITS + QKECCAK_SLOT_LOG + 1  # eq prefix chain lengths
SEL_TAB_NIBBLES = (SIZE_BITS + 3) // 4  # nibbles of a bus selector run
SEL_TAB_EQ_STRIDE = 32                  # a nibble's eq tables over its low 1..4 coords, padded
RANK_KEYS_AT = SIZE_BITS + 16 * SEL_TAB_NIBBLES  # where exponent_tables keeps the rank keys
RANK_STRIDE = N_BLOCKS + N_COMMITTED_COLS  # above any block or column index
RANK_KEY_BOUND = SIZE_BITS * RANK_STRIDE   # above any step between two rank keys
SIDE_TAB_AT = RANK_KEYS_AT + SIZE_BITS
WIN_TAB_AT = SIDE_TAB_AT + N_BLOCK_GROUPS  # a bit window's pattern by its g-power: [g^n] = n
WIN_TAB_BITS = 11
WIN_TAB_LEN = 2 ** WIN_TAB_BITS
# A byte hinted in the exponent, its value below BYTE_VALUES, reads its bits off the window table (`byte_value`), and
# so does the blob count (`da_verify`).
BYTE_VALUES = 256
# Past the patterns, `walk_link`'s two tables by a bit b of a path window and the window's g-power g^n:
# g^(n >> (b + 1)) and g^(2^QW), no window's shift, where bit b of n is 0; 0 and g^(n >> (b + 1)) where it is 1.
SPLIT_TAB = WIN_TAB_LEN
SPLIT_TAB_LEN = QW * 2 ** QW
LIG_N_LEVELS = LIG_N_LEVELS_PLACEHOLDER
LIG_YR_LEVEL = LIG_YR_LEVEL_PLACEHOLDER
LIG_YR_LOG_LEN = LIG_YR_LOG_LEN_PLACEHOLDER
LIG_YR_LEN = LIG_YR_LEN_PLACEHOLDER
LIG_TOTAL_FOLDS = LIG_TOTAL_FOLDS_PLACEHOLDER
LIG_CAP_DEPTH = LIG_CAP_DEPTH_PLACEHOLDER
LIG_POS_OFF = LIG_POS_OFF_PLACEHOLDER  # a level's first query position, at its rate
LIG_POS_TOTAL = LIG_POS_TOTAL_PLACEHOLDER  # every level's, a candidate's one entry
# A query's cells, LIG_POS_CAP apart, above any LIG_POS_TOTAL: its position, its windows' pointer
# (`decode_query_windows`), the mark of what opened it and its row's fold (`opening_queries`).
LIG_POS_CAP = LIG_POS_CAP_PLACEHOLDER
Q_WINS = LIG_POS_CAP
Q_MARK = 2 * LIG_POS_CAP
Q_FOLD = 3 * LIG_POS_CAP
VANISH_BY_COLS = VANISH_BY_COLS_PLACEHOLDER  # the subspace-vanishing values of n columns at n(n+1)/2
VANISH_INVS_BY_COLS = VANISH_INVS_BY_COLS_PLACEHOLDER  # and their inverses
LIG_QUERIES = LIG_QUERIES_PLACEHOLDER
LIG_FOLDS = LIG_FOLDS_PLACEHOLDER
LIG_LEAF_CELLS = LIG_LEAF_CELLS_PLACEHOLDER
LIG_ROW_CAP = LIG_ROW_CAP_PLACEHOLDER
LIG_TREE_DEPTH = LIG_TREE_DEPTH_PLACEHOLDER
LIG_SQUEEZES = LIG_SQUEEZES_PLACEHOLDER
LIG_LOG_MSG_COLS = LIG_LOG_MSG_COLS_PLACEHOLDER
LIG_RESIDUAL_FOLD_OFF = LIG_RESIDUAL_FOLD_OFF_PLACEHOLDER
LIG_RESIDUAL_PREFIX_LEN = LIG_RESIDUAL_PREFIX_LEN_PLACEHOLDER
LIG_FOLDS_OFF = LIG_FOLDS_OFF_PLACEHOLDER
LIG_MIN_SHIFT_INV = LIG_MIN_SHIFT_INV_PLACEHOLDER
# eval_b claim descriptors. CLAIM_POINT_BUF says which point buffer a pooled
# claim's x-part lives in, CLAIM_COMMITTED_COL maps it to the compact index of the
# committed column it must open (a virtual KECCAK value claim maps to QKECCAK),
# CLAIM_QKECCAK_SLOT_BITS holds the bits of the q_keccak slot a virtual claim reads
# (zero for a non-virtual one), and QKECCAK_COMMITTED_COL is the ring-switch target.
# A KECCAK virtual column's claim is POINT_BUF_KECCAK_OUT: never opened, they (the output words, then the input
# words), from KECCAK_OUT_POOL on, go to the Keccak reduction (`keccak_claims`).
POINT_BUF_ZETA = 0
POINT_BUF_RHO = 1
POINT_BUF_PI = 2
POINT_BUF_QKECCAK_RHO = 3
POINT_BUF_KECCAK_OUT = 4
KECCAK_OUT_POOL = KECCAK_OUT_POOL_PLACEHOLDER
CLAIM_POINT_BUF = CLAIM_POINT_BUF_PLACEHOLDER
CLAIM_COMMITTED_COL = CLAIM_COMMITTED_COL_PLACEHOLDER
CLAIM_KAPPA_SRC = CLAIM_KAPPA_SRC_PLACEHOLDER  # a claim's low dimension, as a kappa source
CLAIM_KAPPA_ADJ = CLAIM_KAPPA_ADJ_PLACEHOLDER
CLAIM_QKECCAK_SLOT_BITS = CLAIM_QKECCAK_SLOT_BITS_PLACEHOLDER
QKECCAK_COMMITTED_COL = QKECCAK_COMMITTED_COL_PLACEHOLDER
QKECCAK_VARS_CAP = COUNT_BITS + QKECCAK_SLOT_LOG  # the Keccak opening's point: the step, then the slot

# ------------------------------------------------------ statements and deferral
# A node defers one claim on the stacked bytecode. DEFER_SIZE is the region one
# sub-proof's verification exports (the claim's point, then its value);
# DEFER_STMT_* index the batched claim a node's OWN statement carries, laid out the
# same way. The Fiat-Shamir IV rides the public input rather than being baked,
# so one compiled guest verifies proofs of any inner program.
BYTECODE_LOG = BYTECODE_LOG_PLACEHOLDER  # log rows of the bytecode blocks
DEFER_SIZE = DEFER_SIZE_PLACEHOLDER
BYTECODE_VARS = BYTECODE_VARS_PLACEHOLDER  # = BYTECODE_LOG + LOG2_BYTECODE_COLS
FRESH_BC_VALUE = BYTECODE_VARS
DEFER_STMT_CELLS = BYTECODE_VARS + 1
DEFER_STMT_BC_VALUE = BYTECODE_VARS
# The aggregation transcript's label, whose fresh permutation seeds its sponge, and the zeros padding a child's words
# to whole rates (so every child starts with a full rate waiting).
AGG_LABEL_0 = AGG_LABEL_0_PLACEHOLDER
AGG_LABEL_1 = AGG_LABEL_1_PLACEHOLDER
AGG_CHILD_PAD = AGG_CHILD_PAD_PLACEHOLDER
AGG_CHILD_WORDS = 2 + DEFER_SIZE + DEFER_STMT_CELLS
# The statement digest's preimage: the STMT_HEADER header cells (the IV, then the
# leanXMSS and leanSPHINCS claim-list digests and the DA one), then the deferred
# words, 24 bytes each, two words to three cells (`pack_pair`), an odd last one to two.
# No domain tag: every field has a fixed width, and the IV leads, binding this bytecode
# and the proof system's version.
STMT_HEADER = STMT_HEADER_PLACEHOLDER
STMT_DEFER_OFF = STMT_HEADER
STMT_PAIRS = DEFER_STMT_CELLS // 2
STMT_CELLS = STMT_DEFER_OFF + 3 * STMT_PAIRS + 2 * (DEFER_STMT_CELLS % 2)

# ------------------------------------------------------------------ the hash
# Every hash is Keccak-256 (primitives::hash::hash): a block is 136 bytes, eight and a
# half cells, one KECCAK, a block after the first XORed into the KECCAK_STATE-cell state
# its predecessor wrote, its rate cells then its capacity cells, and the last output's
# first two cells are the digest. A hash of runtime length carries its state through a
# heap run between loop frames, KECCAK_STATE cells a step (`claim_list_chain`).
KECCAK_STATE = KECCAK_STATE_PLACEHOLDER
# Claims a declared claim list absorbs a loop frame: 85 cells, five block pairs. The
# list's bulk goes CLAIM_BIG claims a frame, BIG_GROUPS of those groups, so that the
# sponge state's trip through the heap is paid once per CLAIM_BIG claims; the rest
# CLAIM_GROUP a frame, then a `match` on the last group's count.
CLAIM_GROUP = CLAIM_GROUP_PLACEHOLDER
BIG_GROUPS = BIG_GROUPS_PLACEHOLDER
# A claim's cells in a list, 80 bytes, either scheme's: its key's root, its public parameter P, then the message, 16
# bytes a cell. A raw signature's check writes them (`claim_cells`).
CLAIM_CELLS = CLAIM_CELLS_PLACEHOLDER
CLAIM_BIG = CLAIM_GROUP * BIG_GROUPS
# A child list's walk record: the sponge state, then a coverage slot and a table entry.
MONO_REC = KECCAK_STATE + 2

# ---------------------------------------------------------- hashes over values
# Every hash of either scheme is Th(P, A, x) = Keccak-256(P | A | x), 20-byte values: P, FIPS 205's 22-byte compressed
# address A, then the values from byte 42, one KECCAK row each in the even layout (`keccak_row`). Cell 0 is P[0..16];
# cell 1 P[16..20], the layer, the tree (big endian), the type and the key pair's first two bytes; cell 2's low limb
# the key pair's last two bytes, the address words w2 and w3's first two bytes, its high limb w3's last two; cells 3
# to 7 zero but for a node's padding, PAD_NODE at cell 5's byte 2; cell 8 the closing byte, CLOSE; the capacity zero.
# A row of one or two values reads them from slots (`val`), two cells holding a value at their first 20 bytes: the
# value, then the padding slot [1, 0] (`th_value`) or the second value (`th_node`). A hash's value is placed at byte 0
# of a fresh slot. A many-valued input (a one-time key, the FORS key) is a stream of cells, block 0 reading its first
# two values from slots and the rest from GRID0 on, hinted (`stream_hash`). Its grid holds it from cell GRID_AT, inside
# the slots' values and so zero, which makes block 0's cells 4 to 7 one run.
PAD_NODE = 2 ** 16
CLOSE = 2 ** 63
GRID0 = GRID0_PLACEHOLDER
GRID_AT = GRID0 - 1
# The address words' places: w2's last byte at cell 2's bit 40, w3's last at bit 72.
W2_AT = 2 ** 40
W3_AT = 2 ** 72
X32 = GEN ** 32

# --------------------------------------------------------- WOTS+C (host-supplied)
# leanXMSS's one-time keys: V chains of CHAIN_LENGTH positions, whose digits are dispatched DIGIT_GROUP at a time, a
# byte of the digest. The digest's first 20 bytes are placed in a slot.
W = W_PLACEHOLDER
V = V_PLACEHOLDER
CHAIN_LENGTH = 2 ** W
CHAIN_STEPS = CHAIN_LENGTH - 1
DIGIT_GROUP = DIGIT_GROUP_PLACEHOLDER
DIGIT_GROUPS = CHAIN_LENGTH ** DIGIT_GROUP
# The digit sum of group k, at k.
DIGIT_SUMS = DIGIT_SUMS_PLACEHOLDER
# A raw signature's claim hint, either scheme's: P's five 32-bit words, the root's last four bytes, its first two
# limbs, the message's five limbs (`claim_cells`).
CLAIM_HINT = CLAIM_HINT_PLACEHOLDER
# FRAME's first four bytes at the digest input's cell 3, bit 96, and its bytes 4 to 20, the input's cell 4.
LX_FRAME0 = LX_FRAME0_PLACEHOLDER
LX_FRAME = LX_FRAME_PLACEHOLDER
SP_FRAME0 = SP_FRAME0_PLACEHOLDER
SP_FRAME = SP_FRAME_PLACEHOLDER
# leanXMSS's one-time public key's input: its last cell LX_LAST, WOTS_BLOCKS blocks.
LX_LAST = LX_LAST_PLACEHOLDER
WOTS_BLOCKS = WOTS_BLOCKS_PLACEHOLDER

# ----------------------------------------------------- leanXMSS (host-supplied)
# One tree of height LX_HEIGHT over keys of V chains, one per digit of the digest, which is a codeword when they sum to
# LX_TARGET_SUM. The path is dispatched LX_WINDOW index bits at a time (`lx_window`).
LX_TARGET_SUM = LX_TARGET_SUM_PLACEHOLDER
LX_HEIGHT = LX_HEIGHT_PLACEHOLDER
LX_WINDOW = LX_WINDOW_PLACEHOLDER
LX_WINDOWS = LX_HEIGHT // LX_WINDOW
LX_WINDOW_ARMS = 2 ** LX_WINDOW
LX_LEAF_TYPE = LX_LEAF_TYPE_PLACEHOLDER
LX_NODE_TYPE = LX_NODE_TYPE_PLACEHOLDER

# -------------------------------------------------- leanSPHINCS (host-supplied)
# The scheme's own letters, prefixed SP_: under each bottom leaf a FORS instance of SP_FORS_TREES trees of height
# SP_FORS_HEIGHT, and above them three layers of trees over WOTS+C keys of SP_V chains of SP_CHAIN_STEPS steps, of
# heights 5, 5 and 20 from the bottom.
SP_TARGET_SUM = SP_TARGET_SUM_PLACEHOLDER
SP_V = SP_V_PLACEHOLDER
SP_CHAIN_STEPS = SP_CHAIN_STEPS_PLACEHOLDER
SP_CHAIN_LENGTH = SP_CHAIN_STEPS + 1
SP_FORS_TREES = SP_FORS_TREES_PLACEHOLDER
SP_FORS_HEIGHT = SP_FORS_HEIGHT_PLACEHOLDER
# A FORS leaf index is dispatched SP_FORS_HALF bits at a time, the low half first.
SP_FORS_HALF = SP_FORS_HEIGHT // 2
SP_FORS_ARMS = 2 ** SP_FORS_HALF
SP_CELL_BITS = 128
SP_PK_TYPE = SP_PK_TYPE_PLACEHOLDER
SP_TREE_TYPE = SP_TREE_TYPE_PLACEHOLDER
SP_FORS_TYPE = SP_FORS_TYPE_PLACEHOLDER
SP_ROOTS_TYPE = SP_ROOTS_TYPE_PLACEHOLDER
SP_ENC_TYPE = SP_ENC_TYPE_PLACEHOLDER
# The one-time public key's input ends in stream cell SP_LAST, SP_WOTS_BLOCKS blocks; the FORS key's in SP_ROOTS_LAST,
# three blocks.
SP_LAST = SP_LAST_PLACEHOLDER
SP_WOTS_BLOCKS = SP_WOTS_BLOCKS_PLACEHOLDER
SP_ROOTS_LAST = SP_ROOTS_LAST_PLACEHOLDER
# The top layer's leaf, 20 bits, is dispatched in SP_TOP_WINDOWS windows.
SP_TOP_HEIGHT = 20
# Window w's first bit is 7 w, its width 7 - w // 2: 7, 7 and 6 bits.
SP_TOP_WINDOWS = 3
# The index's hinted parts: the two lower leaves, then four per top window; the top windows' parts of the address
# words below them, 7 + 14.
SP_INDEX_PARTS = 14
SP_TOP_Q = 21

# --------------------------------------------------------------- node capacities
# The coverage table's slots, both schemes' declared claims and their duplicates, are
# bounded by the memory itself: each count is a g-power address (`assert_gpow`), so its
# log is below the announced memory size, at most 2^30, and sums of a few never wrap.
# MAX_RECURSIONS is the arity of an aggregation tree.
MAX_RECURSIONS = MAX_RECURSIONS_PLACEHOLDER


# ---------------------------------- LeanDA ------------------------------------------
# Blob and cell widths are fixed. The blob count is hinted and bounded by DA_MAX_ROWS;
# zero rows pad the matrix to DA_MAX_ROWS.
LOG_BLOB_SYMBOLS = LOG_BLOB_SYMBOLS_PLACEHOLDER
LOG_CELL_SYMBOLS = LOG_CELL_SYMBOLS_PLACEHOLDER
DA_MAX_ROWS = DA_MAX_ROWS_PLACEHOLDER
DA_LOG_MAX_ROWS = DA_LOG_MAX_ROWS_PLACEHOLDER
DA_PAD_BLOB_0 = DA_PAD_BLOB_0_PLACEHOLDER
DA_PAD_BLOB_1 = DA_PAD_BLOB_1_PLACEHOLDER
# Vhat_j at the points the membership vector's product tree needs (da_factors): each
# parent node of the tree over a cell index, then of the tree inside a cell, at the bit
# j it splits; and Vhat_j(beta_(LOG_CELL_SYMBOLS + b)) at LOG_CELL_SYMBOLS * b + j, for
# each factor j inside a cell and bit b of the cell index.
DA_VHAT = DA_VHAT_PLACEHOLDER
DA_VHAT_COLUMN = DA_VHAT_COLUMN_PLACEHOLDER

DA_LOG_M = LOG_BLOB_SYMBOLS + 1              # log of the symbols per encoded row
DA_CELL = 2 ** LOG_CELL_SYMBOLS              # symbols in a cell
DA_BLOCK_BITS = DA_LOG_M - LOG_CELL_SYMBOLS  # log of the cells per row
DA_CELLS = 2 ** DA_BLOCK_BITS                # cells per row
DA_SUM = 4 * DA_CELLS                        # where a blob's running sum starts, past its tree
DA_REGION = DA_SUM + DA_CELLS + 1            # cells of one blob's tree and running sum

# =================================== field packing ==================================
# A word is a cell, so a value a transcript absorbs whole needs no check of its own.
# Exposing a word's K limbs is the one thing that does: the tower representation is
# unique, so proving that the exposed limbs are in K and weigh back to the word is the
# whole check, no equality to make, one less hint to distrust. A KECCAK cell's top limb
# is zero by the memory bus, which binds the limb a hash input leaves out.


@inline
def pack64x2(a, b):
    assert_in_k(a, b)
    return a + Y_TOWER * b


@inline
def split_limbs(word):
    # A word whose top limb is zero as its two limbs: hint the low one and derive the
    # quotient by Y. Requiring both in K proves `word = lo + Y*hi`, which binds them and
    # the zero top limb.
    lo = StackBuf(1)
    hint_limbs(lo, word)
    hi = (word + lo[0]) * Y_INV
    assert_in_k(lo[0], hi)
    return lo[0], hi


@inline
def top_limb(word):
    # A word's top limb, hinted in K as the low limb of word * Y = c2 + (c0 + c2) Y + c1 Y^2,
    # so no hinted cell goes unread. The caller binds it by a KECCAK cell it clears the
    # word's top limb of: `word + Y_SQ * top`.
    top = StackBuf(1)
    hint_limbs(top, word * Y_TOWER)
    assert_in_k(top[0], top[0])
    return top[0]


def is_zero(word):
    # 1 if the word is zero, else 0: its three limbs, hinted in K and weighed back to it,
    # tested in turn.
    limbs = StackBuf(2)
    hint_limbs(limbs, word)
    top = ((word + limbs[0]) * Y_INV + limbs[1]) * Y_INV
    assert_in_k(limbs[0], limbs[1])
    assert_in_k(top, top)
    z = StackBuf(1)
    if limbs[0] == 0:
        if limbs[1] == 0:
            if top == 0:
                z[0] = 1
            else:
                z[0] = 0
        else:
            z[0] = 0
    else:
        z[0] = 0
    return z[0]


@inline
def challenge_from_state(state):
    # A permutation's output as the challenge: its first two cells as words,
    # state[0] + y^2 state[1], the sum of lane i times y^i for i < 4.
    return state[0] + Y_SQ * state[1]


@inline
def challenge_lanes(state):
    # The challenge, and the output's fourth lane, where a grind's proof of work is:
    # state[1] holds lanes 2 and 3.
    lane2, lane3 = split_limbs(state[1])
    return challenge_from_state(state), lane3


# ==================================== Fiat-Shamir ===================================
# A duplex sponge over Keccak-f in overwrite mode (fiat_shamir_prover::FiatShamirState). The
# sponge is the state its last permutation wrote, KECCAK_STATE cells in the even layout,
# whose cells 8 to 12 the next permutation keeps, its rate the waiting scalars: between
# functions and loop frames a pointer to those cells is all that travels, `fs0`
# (`fs_ptr`). Scalars absorbed since wait in an eight-cell `rate` run, two cells a
# scalar, at most four. How many wait is a compile-time count at every call site, `k`. A
# fifth scalar, or a challenge, permutes; every challenge is a permutation of its own.


@inline
def fs_pack(rate, k: Const, x, tag: Const):
    # Scalar x as lanes (c0, c1, c2, tag) over rate cells 2k and 2k + 1: x less its top
    # limb, then that limb and the tag (`top_limb`).
    top = top_limb(x)
    rate[2 * k] = x + Y_SQ * top
    rate[2 * k + 1] = top + Y_TOWER * tag
    return


@inline
def fs_pack_cell(rate, k: Const, x, tag: Const):
    # fs_pack of a word whose top limb is zero, a digest half or a K value: the cell x
    # itself, whose top limb KECCAK pins, then the tag.
    rate[2 * k] = x
    rate[2 * k + 1] = Y_TOWER * tag
    return


@inline
def fs_perm(sp, rate, k: Const):
    # The permutation taking the k waiting scalars over the rate, zeros past them. `sp` is a state or a pointer to one.
    nxt = StackBuf(KECCAK_STATE)
    if k == 0:
        keccak([0, 0], [0, 0], nxt, state=sp)
    if k == 1:
        keccak(rate[0:2], [0, 0], nxt, state=sp)
    if k == 2:
        keccak(rate[0:2], rate[2:4], nxt, state=sp)
    if k == 3:
        keccak(rate[0:2], rate[2:4], nxt, tail=[rate[4], rate[5], 0, 0], state=sp)
    if k == 4:
        keccak(rate[0:2], rate[2:4], nxt, tail=rate[4:8], state=sp)
    return nxt


@inline
def fs_absorb_nonce(sp, rate, k: Const, nonce):
    # A grinding nonce as waiting scalar k (k < 4), with its own tag, then the
    # permutation that draws the next challenge and carries the proof of work, its
    # fourth lane (`challenge_lanes`).
    fs_pack(rate, k, nonce, DS_POW_NONCE)
    nxt = fs_perm(sp, rate, k + 1)
    return nxt


@inline
def fs_perm_pending(rec):
    # The permutation of a PEND_SLOTS record: its sponge, then the full rate waiting.
    sp = rec[GEN ** 0]
    nxt = StackBuf(KECCAK_STATE)
    keccak([rec[GEN ** 1], rec[GEN ** 2]], [rec[GEN ** 3], rec[GEN ** 4]], nxt, tail=[rec[GEN ** 5], rec[GEN ** 6], rec[GEN ** 7], rec[GEN ** 8]], state=sp)
    return nxt


@inline
def fs_ptr(sp):
    # The carried sponge of permutation output `sp`: a pointer to its cells, pinned by the frame it lies in.
    p = addr(sp)
    return p


@inline
def fs_store(rec, field: Const, stride: Const, sp):
    # Store permutation output `sp`'s carried sponge, a pointer to its cells, at `field`.
    p = addr(sp)
    rec[GEN ** (field * stride)] = p
    return


@inline
def fs_next(rate, k: Const, cursor):
    # Fetch and absorb in one act: the word under `cursor` becomes waiting scalar k
    # (k < 4), and the cursor steps one word on. Reading and absorbing are inseparable,
    # so no proof-stream word can enter the computation unbound: the soundness
    # invariant the whole guest rests on.
    x = cursor[GEN ** 0]
    fs_pack(rate, k, x, DS_OBSERVE)
    return x, cursor * GEN


@inline
def fs_next_cell(rate, k: Const, cursor):
    # fs_next of a digest half, which the transcript reads as a word whose top limb is zero (`fs_pack_cell`).
    x = cursor[GEN ** 0]
    fs_pack_cell(rate, k, x, DS_OBSERVE)
    return x, cursor * GEN


@inline
def squeeze(sp, rate, k: Const):
    # A challenge: the permutation taking the k waiting scalars, read off its first two
    # cells (challenge_from_state). Returns the new sponge and the challenge.
    nxt = fs_perm(sp, rate, k)
    challenge = challenge_from_state(nxt)
    return nxt, challenge


# ============================ bits, logs, and the exponent ==========================


def exponent_tables():
    # A read-only lookup table over the exponent domain, indexed at runtime g-powers
    # (so it must be heap, not stack): g_squares[g^j] = g^(2^j) turns integer sums of
    # powers of two into field products. It spans SIZE_BITS because
    # `log2_ceil_in_the_exponent` bounds its result there and indexes it at g^L.
    # Past them, the opening selector's nibble shares: g^(u 2^(4j)) at SIZE_BITS + 16j + u.
    g_squares = HeapBuf(WIN_TAB_AT + SPLIT_TAB + 2 * SPLIT_TAB_LEN)
    sq_run = GEN
    for j in unroll(0, SIZE_BITS):
        g_squares[GEN ** j] = sq_run
        sq_run *= sq_run
    # Then the rank keys g^(kappa RANK_STRIDE) of the placement orders.
    for k in unroll(0, SIZE_BITS):
        g_squares[GEN ** (RANK_KEYS_AT + k)] = GEN ** (k * RANK_STRIDE)
    # Then each bus block group's side.
    for s in unroll(0, N_GKR_SIDES):
        for gi in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            g_squares[GEN ** (SIDE_TAB_AT + gi)] = s
    base = GEN
    for j in unroll(0, SEL_TAB_NIBBLES):
        share = GEN ** 0
        for u in unroll(0, 16):
            g_squares[GEN ** (SIZE_BITS + 16 * j + u)] = share
            share *= base
        base = share
    # Then a bit window's pattern by its g-power, for `query_window`.
    for n in unroll(0, WIN_TAB_LEN):
        g_squares[GEN ** (WIN_TAB_AT + n)] = const(n)
    # Last, a path window's shift past a bit, by the bit's value, for `walk_link`.
    for b in unroll(0, QW):
        for n in unroll(0, 2 ** QW):
            at = WIN_TAB_AT + SPLIT_TAB + 2 ** QW * b + n
            if const((n // 2 ** b) % 2 == 0):
                g_squares[GEN ** at] = GEN ** (n // 2 ** (b + 1))
                g_squares[GEN ** (at + SPLIT_TAB_LEN)] = GEN ** (2 ** QW)
            else:
                g_squares[GEN ** at] = 0
                g_squares[GEN ** (at + SPLIT_TAB_LEN)] = GEN ** (n // 2 ** (b + 1))
    return g_squares


def g_power_of_word(value):
    # g^value for a concrete integer `value` < 2^LOG_WORD_BITS: advice-decompose its
    # bits, tie them back to the word, and assemble Π g^(bit_j·2^j).
    bits = StackBuf(LOG_WORD_BITS)
    hint_decompose_bits(bits, value, LOG_WORD_BITS)
    word = 0
    g_value = GEN ** 0
    for j in unroll(0, LOG_WORD_BITS):
        bit = bits[j]
        bits[j] = bit * bit
        word += bit * (2 ** j)
        g_value *= 1 + bit * (1 + GEN ** (2 ** j))
    assert word == value
    return g_value


def assert_small_g_power(x, g_squares):
    # x = g^e with e < 2^(4 SEL_TAB_NIBBLES): hinted g-power digits, each range-checked
    # below 16, whose weighted product is x. A g-power past that, a "negative"
    # difference of two small exponents above all, has no such digits.
    digits = StackBuf(SEL_TAB_NIBBLES)
    hint_decompose_digits_exponent(digits, x, 4 * SEL_TAB_NIBBLES, SEL_TAB_NIBBLES, 4, 0)
    shares = g_squares * GEN ** SIZE_BITS
    for j in unroll(0, SEL_TAB_NIBBLES):
        d = digits[j]
        assert log(d) < 16
        if const(j == 0):
            rebuilt = shares[d]
        else:
            rebuilt *= shares[GEN ** (16 * j) * d]
    assert rebuilt == x
    return


def log2_ceil_in_the_exponent(g_N, g_squares, floor: Const, nbits: Const):
    # g^L, L = max(log2_ceil(N), floor), given g_N = g^N. L is advice, pinned by
    # 2^L - N >= 0 and, above the floor, N - 2^(L-1) - 1 >= 0, each a g-power with a
    # small exponent (a negative one wraps around the order of g). The first bounds
    # N below 2^nbits, as L < SIZE_BITS = nbits. N must be known nonnegative: at the
    # floor only 2^floor - N is checked, which a small negative N passes too. Both
    # callers build g_N as a product of certified powers g^(2^kappa).
    bits = StackBuf(SIZE_BITS)  # nbits = SIZE_BITS at both callers
    hint_decompose_bits_exponent(bits, g_N, nbits)
    g_log = hint_log2_ceil(bits, nbits, floor)
    assert log(g_log) < SIZE_BITS
    assert log(g_log / GEN ** floor) < SIZE_BITS
    assert_small_g_power(g_squares[g_log] / g_N, g_squares)
    if g_log != GEN ** floor:
        assert_small_g_power(g_N * INV_GEN / g_squares[g_log * INV_GEN], g_squares)
    return g_log


@inline
def assert_window(w, width: Const):
    # log(w) < 2^width, the bound spelled out per width (a range check takes a literal bound).
    if const(width == 1):
        assert log(w) < 2
    elif const(width == 2):
        assert log(w) < 4
    elif const(width == 3):
        assert log(w) < 8
    elif const(width == 4):
        assert log(w) < 16
    elif const(width == 5):
        assert log(w) < 32
    elif const(width == 6):
        assert log(w) < 64
    elif const(width == 7):
        assert log(w) < 128
    elif const(width == 8):
        assert log(w) < 256
    elif const(width == 9):
        assert log(w) < 512
    elif const(width == 10):
        assert log(w) < 1024
    elif const(width == 11):
        assert log(w) < 2048
    else:
        assert 0 == 1  # no window is wider than the window table covers
    return


@inline
def query_window(word, wins, tabs, at: Const, start: Const, width: Const):
    # Bits start..start+width of `word` into wins[at] as g^n, n the integer they spell, range checked below
    # 2^width. Returns n's bit pattern, `tabs[g^n]` (`query_tables`).
    hint_windows_exponent(wins, word, start, width, 1, at)
    w = wins[at]
    assert_window(w, width)
    return tabs[w]


@inline
def query_window_split(word, wins, tabs, parts, at: Const, start: Const, width: Const, cut: Const):
    # A window whose bits cross a limb boundary `cut` bits in: its two runs hinted and range checked apart,
    # each read as its bit pattern into parts[0], parts[1], and joined in the exponent into wins[at].
    hint_windows_exponent(parts, word, start, cut, 1, 2)
    hint_windows_exponent(parts, word, start + cut, width - cut, 1, 3)
    lo = parts[2]
    hi = parts[3]
    assert_window(lo, cut)
    assert_window(hi, width - cut)
    hp = hi
    for s in unroll(0, cut):
        hp = hp * hp
    wins[at] = lo * hp
    parts[0] = tabs[lo]
    parts[1] = tabs[hi]
    return


def decode_query_windows(squeezed_word, queries, tabs, depth: Const, cap_depth: Const):
    # The squeezed word's bits are advice HERE, in windows: a window of w bits is hinted as g^n, n the integer
    # they spell, range checked below 2^w and read back as n's bit pattern. Each depth-bit group is a query
    # position (little-endian), whose windows are its path bits QW at a time from the bottom, then the cap
    # leaf's index: `walk_path` dispatches on the path's. Query j's run of windows is at queries[g^(Q_WINS + j)].
    # The bits above the last position are windows too, and the windows' patterns, shifted to their places,
    # must rebuild the word. A position whose bits cross a 64-bit limb splits there, the polynomial basis
    # shifting a run as a whole only inside one limb.
    per_word = FIELD_BITS // depth
    path = depth - cap_depth
    n_win = path // QW + 1
    wins = StackBuf(QUERY_WINDOWS_CAP)
    wins_ptr = addr(wins)
    reconstructed = 0
    for j in unroll(0, per_word):
        base = j * depth
        at0 = j * n_win
        # bits of this position below the next limb; at least `depth` when it does not cross one
        cut = 64 - base % 64
        p_lo = 0
        p_hi = 0
        for i in unroll(0, n_win):
            # window i: QW path bits, then the cap leaf's index
            if const(i + 1 == n_win):
                off = path
                width = cap_depth
            else:
                off = QW * i
                width = QW
            if const((off + width) // (cut + 1) == 0):
                p_lo += query_window(squeezed_word, wins, tabs, at0 + i, base + off, width) * COORD_BASIS[off]
            elif const(off // cut == 0):
                parts = StackBuf(4)
                query_window_split(squeezed_word, wins, tabs, parts, at0 + i, base + off, width, cut - off)
                p_lo += parts[0] * COORD_BASIS[off]
                p_hi += parts[1]
            else:
                p_hi += query_window(squeezed_word, wins, tabs, at0 + i, base + off, width) * COORD_BASIS[off - cut]
        if const(cut // depth == 0):
            queries[GEN ** j] = p_lo + COORD_BASIS[cut] * p_hi
            reconstructed += COORD_BASIS[base] * p_lo + COORD_BASIS[base + cut] * p_hi
        else:
            queries[GEN ** j] = p_lo
            reconstructed += COORD_BASIS[base] * p_lo
        queries[GEN ** (Q_WINS + j)] = wins_ptr * GEN ** at0
    rest = StackBuf(4)
    for i in unroll(0, (FIELD_BITS - per_word * depth + 6) // 7):
        start = per_word * depth + 7 * i
        if const((start + 7) // (FIELD_BITS + 1) == 0):
            width = 7
        else:
            width = FIELD_BITS - start
        reconstructed += query_window(squeezed_word, rest, tabs, i, start, width) * COORD_BASIS[start]
    assert reconstructed == squeezed_word
    return


@inline
def grind_check(lane, tabs, nbits: Const):
    # The permutation that absorbs a grinding nonce must leave its fourth lane, `lane`,
    # which `challenge_lanes` proves in K, with the low nbits zero (transcript::grind_check,
    # 0 < nbits < 64). That lane is rebuilt from windows of its bits at and above nbits
    # only, which IS the claim. The windows are WIN_TAB_BITS wide but the top one, each
    # range checked and read as its bit pattern, then joined by Horner in x, which is GEN:
    # no shift leaves the limb. The honest prover searches the smallest nonces while
    # verification permits the full field: each candidate still costs one permutation and
    # passes with probability 2^-nbits.
    n_win = (BASE_FIELD_BITS - nbits + WIN_TAB_BITS - 1) // WIN_TAB_BITS
    top = BASE_FIELD_BITS - nbits - WIN_TAB_BITS * (n_win - 1)
    wins = StackBuf(BASE_FIELD_BITS // WIN_TAB_BITS + 1)
    hint_windows_exponent(wins, lane, nbits, WIN_TAB_BITS, n_win - 1, 0)
    hint_windows_exponent(wins, lane, nbits + WIN_TAB_BITS * (n_win - 1), top, 1, n_win - 1)
    w = wins[n_win - 1]
    assert_window(w, top)
    rebuilt = tabs[w]
    for i in unroll(1, n_win):
        w = wins[n_win - 1 - i]
        assert_window(w, WIN_TAB_BITS)
        rebuilt = rebuilt * GEN ** WIN_TAB_BITS + tabs[w]
    assert rebuilt * GEN ** nbits == lane
    return


# =============================== multilinear primitives =============================


@inline
def eqtree(point_ptr, out, n_coords: Const):
    # The eq tensor of the n_coords challenges at point_ptr[0..n_coords), built by
    # doubling into out (size 2^(n_coords+1) - 2); the final 2^n_coords values start
    # at offset 2^n_coords - 2.
    r0 = point_ptr[GEN ** 0]
    out[GEN ** 0] = 1 + r0
    out[GEN ** 1] = r0
    for t in unroll(1, n_coords):
        rt = point_ptr[GEN ** t]
        one_plus_rt = 1 + rt
        for i in unroll(0, 2 ** t):
            pw = out[GEN ** (2 ** t - 2 + i)]
            out[GEN ** (2 ** (t + 1) - 2 + i)] = pw * one_plus_rt
            out[GEN ** (2 ** (t + 1) - 2 + 2 ** t + i)] = pw * rt
    return


@inline
def eqtree_frame(point_ptr, out, n_coords: Const, count: Const):
    # eqtree into frame cells, in the same layout, the last level cut at `count`
    # (which must exceed half of it).
    r0 = point_ptr[GEN ** 0]
    out[0] = 1 + r0
    out[1] = r0
    for t in unroll(1, n_coords):
        rt = point_ptr[GEN ** t]
        one_plus_rt = 1 + rt
        for i in unroll(0, 2 ** t):
            pw = out[2 ** t - 2 + i]
            out[2 ** (t + 1) - 2 + i] = pw * one_plus_rt
            if const(t + 1 == n_coords):
                if (2 ** t + i) // count == 0:
                    out[2 ** (t + 1) - 2 + 2 ** t + i] = pw * rt
            else:
                out[2 ** (t + 1) - 2 + 2 ** t + i] = pw * rt
    return


def eq_prefix_chain(chain, seed, a, b1, count_g):
    # Prefix products of eq(a_k, b_k) = a_k + b1_k, b1 = 1 + b, from `seed`, so a
    # reader picks the partial product up at its own certified length. Entry t is
    # written from inputs with index < t only, so a garbage tail past a buffer's
    # written extent cannot corrupt any shorter prefix.
    assert log(count_g) < EQ_CHAIN_ARMS
    done = match(log(count_g), range(0, EQ_CHAIN_ARMS), lambda n: eq_prefix_run(chain, seed, a, b1, n))  # a match needs a target
    return


def eq_prefix_run(chain, seed, a, b1, n: Const):
    chain[GEN ** 0] = seed
    v = seed
    for k in unroll(0, n):
        v = v * (a[GEN ** k] + b1[GEN ** k])
        chain[GEN ** (k + 1)] = v
    return 0


def eq_prefix_chain_rev(chain, out, src, b1, count_g):
    # eq_prefix_chain from 1 over a = src reversed, n = log(count_g) entries, which it also
    # writes out in order: out[k] = src[n - 1 - k].
    assert log(count_g) < COUNT_BITS
    done = match(log(count_g), range(0, COUNT_BITS), lambda n: eq_prefix_run_rev(chain, out, src, b1, n))  # a match needs a target
    return


def eq_prefix_run_rev(chain, out, src, b1, n: Const):
    chain[GEN ** 0] = 1
    v = 1
    for k in unroll(0, n):
        a = src[GEN ** (n - 1 - k)]
        out[GEN ** k] = a
        v = v * (a + b1[GEN ** k])
        chain[GEN ** (k + 1)] = v
    return 0


def plus_one_run(out, src, n: Const):
    for k in unroll(0, n):
        out[GEN ** k] = 1 + src[GEN ** k]
    return 0


def rs_eq_rows(row, zs, ps, n: Const):
    # Coordinates 0..n of zs/ps multiply rows 0..64 of `row` into the next row, row k
    # by prod_i (zs_i^(2^k) + ps_i), the Frobenius powers walked inside.
    nxt = row * GEN ** BASE_FIELD_BITS
    if const(n == 0):
        nxt = row
    else:
        zv = StackBuf(RS_CHUNK * BASE_FIELD_BITS)  # zv[64 i + k] = zs_i^(2^k)
        a = StackBuf(RS_CHUNK)
        for i in unroll(0, n):
            zv[BASE_FIELD_BITS * i] = zs[GEN ** i]
            a[i] = ps[GEN ** i]
        for k in unroll(0, BASE_FIELD_BITS):
            acc = row[GEN ** k]
            for i in unroll(0, n):
                acc *= zv[BASE_FIELD_BITS * i + k] + a[i]
                if const(k != BASE_FIELD_BITS - 1):
                    zv[BASE_FIELD_BITS * i + k + 1] = zv[BASE_FIELD_BITS * i + k] * zv[BASE_FIELD_BITS * i + k]
            nxt[GEN ** k] = acc
    return nxt


def rs_eq_run(z_vals, point1, count_g):
    # One run of the telescoped ring-switch product E = sum_k c_k * prod_j
    # (z_j^(2^k) + 1 + ris_j): coordinate x multiplies row k by (z^(2^k) + 1 +
    # point_x), z evolving by squaring per row. The runtime coordinates walk
    # OUTSIDE and the fixed Frobenius powers inside, so nothing stores a z-power
    # table. Coordinates go RS_CHUNK an iteration, so a row is read and written once
    # per chunk; count = RS_CHUNK q + r is pinned from advice bits, and the r left
    # over run after the loop, on q + 2 rows from the first, all ones. Returns the final row.
    bits = StackBuf(RS_COUNT_BITS)
    hint_decompose_bits_exponent(bits, count_g, RS_COUNT_BITS)
    r_g = GEN ** 0
    q_g = GEN ** 0
    for k in unroll(0, RS_COUNT_BITS):
        b = bits[k]
        bits[k] = b * b
        if const(k // RS_CHUNK_BITS == 0):
            r_g *= 1 + b * (1 + GEN ** (2 ** k))
        else:
            q_g *= 1 + b * (1 + GEN ** (2 ** (k - RS_CHUNK_BITS)))
    assert q_g ** RS_CHUNK * r_g == count_g
    chain = HeapBuf((q_g * GEN ** 2) ** BASE_FIELD_BITS)
    for k in unroll(0, BASE_FIELD_BITS):
        chain[GEN ** k] = 1
    for xq in mul_range(1, q_g):
        base = xq ** RS_CHUNK
        done = rs_eq_rows(chain * xq ** BASE_FIELD_BITS, z_vals * base, point1 * base, RS_CHUNK)
    base = q_g ** RS_CHUNK
    row = chain * q_g ** BASE_FIELD_BITS
    last = match(log(r_g), range(0, RS_CHUNK), lambda n: rs_eq_rows(row, z_vals * base, point1 * base, n))
    return last


def fold_final_msg(msg, point, log_len: Const):
    weights = StackBuf(2 * YR_LOG_CAP)
    for j in unroll(0, log_len):
        weights[2 * j] = 1 + point[GEN ** j]
        weights[2 * j + 1] = point[GEN ** j]
    # Weighted fold of the final_msg multilinear over 2^log_len values (log_len is
    # the candidate's yr_log_n; the frame buffers use the global max size).
    l0 = StackBuf(2 ** YR_LOG_CAP)
    for t in unroll(0, 2 ** log_len // 2):
        l0[t] = weights[0] * msg[GEN ** (2 * t)] + weights[1] * msg[GEN ** (2 * t + 1)]
    cursor = l0
    n = 2 ** log_len // 2
    for j in unroll(1, log_len):
        nxt = StackBuf(2 ** YR_LOG_CAP)
        for t in unroll(0, n // 2):
            nxt[t] = weights[2 * j] * cursor[2 * t] + weights[2 * j + 1] * cursor[2 * t + 1]
        cursor = nxt
        n = n // 2
    return cursor[0]


@inline
def sumcheck_round4(rd, msg_cursor, claim):
    # One PLAIN sumcheck round, from the sponge of round record `rd` into the next
    # record's. The prover sends the round polynomial's coefficients bar the one the
    # split h(0) + h(1) == claim fixes, so the verifier derives that one and reads h
    # at the challenge by Horner. Nothing is reapplied: no eq factor, no separate
    # term for the tables still waiting, and the eq point is not read here at all.
    sp = rd[GEN ** ROUND_FS]
    rate = StackBuf(8)
    c0, msg_cursor = fs_next(rate, 0, msg_cursor)
    c2, msg_cursor = fs_next(rate, 1, msg_cursor)
    c3, msg_cursor = fs_next(rate, 2, msg_cursor)
    # The split identity fixes c1 = claim + c2 + c3, so it is neither sent nor bound,
    # and h(y) = c0 + y (claim + (1 + y) (c2 + (1 + y) c3)).
    sp, y = squeeze(sp, rate, 3)
    fs_store(rd * GEN ** ROUND_SLOTS, ROUND_FS, 1, sp)
    y1 = 1 + y
    return msg_cursor, c0 + y * (claim + y1 * (c2 + y1 * c3)), y


def batch_sumcheck(sp, msgs, running, point, n_rounds: Const):
    # The rounds of a claim-batching sumcheck: two hinted values per round
    # (g(1) and g(inf)), the split fixing the third against the running claim, and the
    # challenges collected into `point`.
    for rd in unroll(0, n_rounds):
        rate = StackBuf(8)
        msg_g1, c = fs_next(rate, 0, msgs * GEN ** (BC_ROUND_WORDS * rd))
        msg_ginf, c = fs_next(rate, 1, c)
        sp, rv = squeeze(sp, rate, 2)
        point[GEN ** rd] = rv
        g_zero = running + msg_g1
        c_one = g_zero + msg_g1 + msg_ginf
        running = (msg_ginf * rv + c_one) * rv + g_zero  # fold the degree-2 round at rv
    return fs_ptr(sp), running


# ==================================== Merkle paths ==================================


def verify_merkle_cap(cap, flags, depth: Const):
    # Unrolled over the cap's nodes, so every address is an immediate. Every node's
    # hinted digest (node k at heap cells 2k, 2k+1) is read once into a frame run,
    # node k at cells 2(k - 1) and 2k - 1, where an internal node's hash writes its
    # digest, landing on (and so asserting) the hinted value. An active (flagged)
    # node is hashed; an inactive one pins its children's flags to zero, so every
    # active node's parent is active too, up to the root, which is always hashed.
    # The queries flag the cap leaves they reach. The flags no path reaches are
    # unconstrained, harmlessly: cells 0 and 1, and the flag of an unreached cap leaf
    # under a hashed parent. Nothing reads them, so an extra flag adds no obligation
    # and lifts none. The run is sized per depth, at the cap depths a configuration reaches.
    if depth != 0:
        n_leaves = 2 ** depth
        if const(depth == 4):
            runs = StackBuf(4 * 16 - 2)
        elif const(depth == 5):
            runs = StackBuf(4 * 32 - 2)
        elif const(depth == 6):
            runs = StackBuf(4 * 64 - 2)
        elif const(depth == 7):
            runs = StackBuf(4 * 128 - 2)
        else:
            runs = StackBuf(4 * 256 - 2)
        for node in unroll(1, 2 * n_leaves):
            at = 2 * (node - 1)
            runs[at] = cap[GEN ** (2 * node)]
            runs[at + 1] = cap[GEN ** (2 * node + 1)]
        for node in unroll(1, n_leaves):
            left = 2 * (2 * node - 1)
            right = left + 2
            at = 2 * (node - 1)
            if const(node == 1):
                keccak(runs[left:left + 2], runs[right:right + 2], runs[at:at + 2])
            else:
                if flags[GEN ** node] != 0:
                    keccak(runs[left:left + 2], runs[right:right + 2], runs[at:at + 2])
                else:
                    flags[GEN ** (2 * node)] = 0
                    flags[GEN ** (2 * node + 1)] = 0
        root_0 = runs[0]
        root_1 = runs[1]
    else:
        root_0 = cap[GEN ** 2]
        root_1 = cap[GEN ** 3]
    return root_0, root_1


