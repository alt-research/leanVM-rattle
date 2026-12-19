# ============================== the stacked WHIR opening ============================
# Each of a level's fold rounds is a plain degree-2 sumcheck round, its challenge alpha
# folding the next lane variable of the oracle and of the weight, so the alphas are the
# weight's point (verifier::whir::verify_whir). A non-final level then commits the folded
# polynomial and glues its OOD claim and its queries, each opened row folded as the lanes
# were: lanes 2m and 2m + 1 to (1 + alpha) v_2m + alpha v_(2m+1). The final level sends
# the folded polynomial, checks its queries against it, and closes with a sumcheck over it.


def opening_message(sp, cursor, out, n: Const, nonce: Const):
    # n stream words into out, then, with `nonce`, a grinding nonce, then the
    # permutation the next challenge comes from. Returns that challenge, the permutation's
    # fourth lane (where the proof of work is), its pointer (`fs_ptr`) and the cursor.
    rate = StackBuf(8)
    for pos in unroll(0, n):
        if pos % 4 == 0:
            if pos != 0:
                sp = fs_perm(sp, rate, 4)
                rate = StackBuf(8)
        value, cursor = fs_next(rate, pos % 4, cursor)
        out[GEN ** pos] = value
    if const(nonce == 1):
        if const(n % 4 == 0):
            if const(n != 0):
                sp = fs_perm(sp, rate, 4)
                rate = StackBuf(8)
        sp = fs_absorb_nonce(sp, rate, n % 4, cursor[GEN ** 0])
        cursor = cursor * GEN
    elif const(n == 0):
        sp = fs_perm(sp, rate, 0)
    else:
        sp = fs_perm(sp, rate, (n + 3) % 4 + 1)
    challenge, pow_lane = challenge_lanes(sp)
    return challenge, pow_lane, fs_ptr(sp), cursor


def squeeze_point_from(sp, first, point, n: Const):
    # n challenges whose first, `first`, a permutation already drew, the sponge its
    # state: the other n - 1 are fresh squeezes.
    point[GEN ** 0] = first
    if const(n // 2 == 0):
        out = sp
    else:
        no_rate = StackBuf(8)
        for x in unroll(1, n):
            sp, r = squeeze(sp, no_rate, 0)
            point[GEN ** x] = r
        out = fs_ptr(sp)
    return out


def plain_round(sp, cursor, claim):
    # One plain degree-2 sumcheck round: h(0) + h(1) == claim fixes h's linear
    # coefficient, so c0 and c2 are sent and h(r) = c0 + r (claim + (1 + r) c2).
    rate = StackBuf(8)
    c0, cursor = fs_next(rate, 0, cursor)
    c2, cursor = fs_next(rate, 1, cursor)
    sp, r = squeeze(sp, rate, 2)
    return fs_ptr(sp), cursor, c0 + r * (claim + (1 + r) * c2), r


@inline
def walk_run(path_depth: Const):
    # A path's run, of path_depth // QW windows: level l's node at cells 4l, 4l + 1 and its sibling
    # at 4l + 2, 4l + 3, from the leaf up, then the cap leaf's node, then the position's windows
    # (`decode_query_windows`), its path's and the cap leaf's index, then its query's fold.
    if const(path_depth == QW):
        walk = StackBuf(4 * QW + 5)
    elif const(path_depth == 2 * QW):
        walk = StackBuf(8 * QW + 6)
    elif const(path_depth == 3 * QW):
        walk = StackBuf(12 * QW + 7)
    else:
        walk = StackBuf(16 * QW + 8)
    return walk


@inline
def walk_window(walk, i: Const, k: Const):
    # Window i of a Merkle path, QW levels whose order bits are k's: each hashes its node with the
    # node's sibling, on the side the bit names, into the node above. Returns the last one, a
    # `match` taking a result.
    for r in unroll(0, QW):
        at = 4 * (QW * i + r)
        if const((k // 2 ** r) % 2 == 0):
            keccak(walk[at:at + 2], walk[at + 2:at + 4], walk[at + 4:at + 6])
        else:
            keccak(walk[at + 2:at + 4], walk[at:at + 2], walk[at + 4:at + 6])
    return walk[4 * QW * i + 4 * QW]


@inline
def walk_link(walk, run, prev, tabs, cap, flags, path_depth: Const, c: Const):
    # Ties a hashed path to the one before it in position order, whose run is at `prev`, where they
    # part: c = 1 at two cap leaves, 2 + t at level t, each putting this position after that one;
    # or c = path_depth + 2 at the same position. c = 0 is the first position, with 0 for `prev`.
    # Every cell it stores into is written, by the hints or the hashes, so each store is an equality.
    win = 4 * path_depth + 2
    index = win + path_depth // QW
    if const(c // 2 == 0):
        # A cap leaf no earlier position reached, at node 2^cap_depth + its index: its flag at cell
        # node, which the cap check carries to the root, and its digest at cells 2 node, 2 node + 1,
        # which the walk must hash to. `level_queries` folds the constant parts into `cap` and
        # `flags`, so one copy serves every cap depth.
        if const(c == 0):
            assert prev == 0
        else:
            assert log(prev[GEN ** index]) < log(walk[index])
        flag = flags * walk[index]
        flag[GEN ** 0] = 1
        leaf = cap * walk[index] * walk[index]
        walk[4 * path_depth] = leaf[GEN ** 0]
        walk[4 * path_depth + 1] = leaf[GEN ** 1]
    elif const(c == path_depth + 2):
        # The same position: its windows, its fold, its row's digest and its siblings are the
        # other's, so its path is the other's, its fold is that of the other's row, and its run is
        # the other's to a later path.
        for j in unroll(0, path_depth // QW + 2):
            walk[win + j] = prev[GEN ** (win + j)]
        for half in unroll(0, 2):
            walk[half] = prev[GEN ** half]
            for lvl in unroll(0, path_depth):
                walk[4 * lvl + 2 + half] = prev[GEN ** (4 * lvl + 2 + half)]
    else:
        # The same bits above bit t, bit b of window i, which is 0 there and 1 here. So at level t
        # each one's node is the other's sibling, and from there up the two paths are one: this
        # one's siblings are the other's, and so is its cap leaf.
        t = const(c - 2)
        i = const(t // QW)
        b = const(t % QW)
        for j in unroll(i + 1, path_depth // QW + 1):
            walk[win + j] = prev[GEN ** (win + j)]
        there = tabs * prev[GEN ** (win + i)]
        here = tabs * walk[win + i]
        here[GEN ** (SPLIT_TAB + SPLIT_TAB_LEN + 2 ** QW * b)] = there[GEN ** (SPLIT_TAB + 2 ** QW * b)]
        for half in unroll(0, 2):
            walk[4 * t + 2 + half] = prev[GEN ** (4 * t + half)]
            walk[4 * t + half] = prev[GEN ** (4 * t + 2 + half)]
            for lvl in unroll(t + 1, path_depth):
                walk[4 * lvl + 2 + half] = prev[GEN ** (4 * lvl + 2 + half)]
    # Returns the cap leaf's index window read through `run`, the walk's own address: the load makes
    # the pointer the next path takes as `prev` a readable address, so not the first path's `0`.
    return run[GEN ** index]


@inline
def walk_path(walk, run, wins, fold, prev, tie, tabs, cap, flags, path_depth: Const):
    # A Merkle path from its leaf's digest, in walk[0:2], into the cap, with its query's windows
    # and fold: its siblings hinted, a window of QW levels a dispatch, each arm knowing its levels'
    # order bits. Then `walk_link` ties it to the path before it, where the hinted g^tie says they
    # part. The dispatches sit in one `unroll`, which chains them: an arm ends in the next one's.
    # Their ranges are literals: 2^QW windows, path_depth + 3 ties.
    win = 4 * path_depth + 2
    for i in unroll(0, path_depth // QW + 1):
        walk[win + i] = wins[GEN ** i]
    walk[win + path_depth // QW + 1] = fold
    for lvl in unroll(0, path_depth):
        hint_witness(walk[4 * lvl + 2:4 * lvl + 4], "merkle_children")
    if const(path_depth == QW):
        assert log(tie) < 9
        for once in unroll(0, 1):
            top = match(log(walk[win]), range(0, 64), lambda k: walk_window(walk, 0, k))
            tied = match(log(tie), range(0, 9), lambda c: walk_link(walk, run, prev, tabs, cap, flags, path_depth, c))
    elif const(path_depth == 2 * QW):
        assert log(tie) < 15
        for once in unroll(0, 1):
            top = match(log(walk[win]), range(0, 64), lambda k: walk_window(walk, 0, k))
            top = match(log(walk[win + 1]), range(0, 64), lambda k: walk_window(walk, 1, k))
            tied = match(log(tie), range(0, 15), lambda c: walk_link(walk, run, prev, tabs, cap, flags, path_depth, c))
    elif const(path_depth == 3 * QW):
        assert log(tie) < 21
        for once in unroll(0, 1):
            top = match(log(walk[win]), range(0, 64), lambda k: walk_window(walk, 0, k))
            top = match(log(walk[win + 1]), range(0, 64), lambda k: walk_window(walk, 1, k))
            top = match(log(walk[win + 2]), range(0, 64), lambda k: walk_window(walk, 2, k))
            tied = match(log(tie), range(0, 21), lambda c: walk_link(walk, run, prev, tabs, cap, flags, path_depth, c))
    else:
        assert log(tie) < 27
        for once in unroll(0, 1):
            top = match(log(walk[win]), range(0, 64), lambda k: walk_window(walk, 0, k))
            top = match(log(walk[win + 1]), range(0, 64), lambda k: walk_window(walk, 1, k))
            top = match(log(walk[win + 2]), range(0, 64), lambda k: walk_window(walk, 2, k))
            top = match(log(walk[win + 3]), range(0, 64), lambda k: walk_window(walk, 3, k))
            tied = match(log(tie), range(0, 27), lambda c: walk_link(walk, run, prev, tabs, cap, flags, path_depth, c))
    return


@inline
def novel_eval(coefs, ws, n: Const, nbits: Const):
    # sum_(c < n) coefs[c] prod_(i: c_i = 1) ws[i], the novel basis at a point whose
    # What_i normalizers the coefficients already carry: folded the lowest bit first,
    # out[m] = in[2m] + ws[i] in[2m + 1], level i of `buf` at 2^(nbits+1) - 2^(nbits+1-i).
    if const(nbits // 4 == 0):
        buf = StackBuf(16)
    elif const(nbits == 4):
        buf = StackBuf(32)
    elif const(nbits == 5):
        buf = StackBuf(64)
    else:
        buf = StackBuf(128)
    if const(nbits == 0):
        out = coefs[GEN ** 0]
    else:
        for i in unroll(0, nbits):
            n_in = const((n + 2 ** i - 1) // 2 ** i)
            at = const(2 ** (nbits + 1) - 2 ** (nbits + 1 - i))
            for m in unroll(0, (n_in + 1) // 2):
                if const(i == 0):
                    lo = coefs[GEN ** (2 * m)]
                    if const((2 * m + 1) // n_in == 0):
                        hi = coefs[GEN ** (2 * m + 1)]
                else:
                    src = const(2 ** (nbits + 1) - 2 ** (nbits + 2 - i))
                    lo = buf[src + 2 * m]
                    if const((2 * m + 1) // n_in == 0):
                        hi = buf[src + 2 * m + 1]
                if const((2 * m + 1) // n_in == 0):
                    buf[at + m] = lo + ws[i] * hi
                else:
                    buf[at + m] = lo
        out = buf[2 ** (nbits + 1) - 4]
    return out


@inline
def level0_leaf(row, digest, interleave: Const, z: Const):
    # The leaf digest of a level-0 row whose first z words are the compile-time zeros of
    # the lanes the commitment leaves out, the rest hinted. Packing proves each hinted lane
    # is in K before hashing or folding it.
    hint_witness(row[z:interleave], "merkle_leaf_rows")
    packed = StackBuf(LANES_0 // 2)
    for jb in unroll(0, interleave // 2):
        if const((2 * jb + 2) // (z + 1) == 0):  # both words below z: zero
            packed[jb] = 0
        elif const((2 * jb + 1) // (z + 1) == 0):  # the first below z
            assert_in_k(row[2 * jb + 1], row[2 * jb + 1])
            packed[jb] = Y_TOWER * row[2 * jb + 1]
        else:
            packed[jb] = pack64x2(row[2 * jb], row[2 * jb + 1])
    keccak_cells(packed[0:interleave // 2], digest)
    return


@inline
def level0_fold(row, eqw, interleave: Const, z: Const):
    # A level-0 row folded at the level's challenges: sum_l eqw[l] v_l over the committed lanes
    # l < interleave - z, lane l the leaf word interleave - 1 - l; the others are zero.
    acc = StackBuf(LANES_0)
    acc[0] = eqw[GEN ** 0] * row[interleave - 1]
    for l in unroll(1, const(interleave - z)):
        acc[l] = acc[l - 1] + eqw[GEN ** l] * row[interleave - 1 - l]
    return acc[interleave - z - 1]


def level0_row(eqw, query, folds: Const, z: Const):
    # A level-0 row: 2^folds K lanes, its leaf image listing them from the top down, its
    # first z words the lanes the commitment leaves out (`open_stacked`). Those are the
    # compile-time zeros the native verifier puts there: only the rest is hinted, packed,
    # hashed and folded. Returns the leaf's digest, and leaves in the query's fold cell the
    # row folded at the level's challenges, whose eq table is eqw (`level0_fold`).
    interleave = const(2 ** folds)
    row = StackBuf(LANES_0)
    digest = StackBuf(2)
    level0_leaf(row, digest, interleave, z)
    query[GEN ** Q_FOLD] = level0_fold(row, eqw, interleave, z)
    return digest[0], digest[1]


def level0_rows(eqw, query0, query1, folds: Const, z: Const):
    # `level0_row` for two queries.
    interleave = const(2 ** folds)
    row0 = StackBuf(LANES_0)
    row1 = StackBuf(LANES_0)
    digest0 = StackBuf(2)
    digest1 = StackBuf(2)
    level0_leaf(row0, digest0, interleave, z)
    level0_leaf(row1, digest1, interleave, z)
    query0[GEN ** Q_FOLD] = level0_fold(row0, eqw, interleave, z)
    query1[GEN ** Q_FOLD] = level0_fold(row1, eqw, interleave, z)
    return digest0[0], digest0[1], digest1[0], digest1[1]


@inline
def open_query(queries, n_last, mark):
    # The next query to open: g^its index hinted, below n_last * g. Marks it with `mark`, which no
    # other opening of the level writes, so no query is opened twice; returns its cells and the tie
    # of its path (`walk_link`).
    slot = StackBuf(2)
    hint_witness(slot, "merkle_slots")
    assert log(slot[0]) < log(n_last * GEN)
    query = queries * slot[0]
    query[GEN ** Q_MARK] = mark
    return query, slot[1]


@inline
def opening_query(cap, flags, eqw, queries, link, mark, tabs, n_last, zeros, base: Const, folds: Const, leaf_cells: Const, path_depth: Const):
    # One opened query: the hinted row hashed up its Merkle path, tied to the path whose run is at link[0], and
    # folded as the prover folded the lanes, into the query's fold cell, a dot product with the level's eq table eqw.
    # A level-0 row is one hinted K word a lane, its leaf image listing the lanes from the top down. A deeper row is
    # its leaf's hinted cells, three for every two E lanes, (c0, c1) (c2, c0') (c1', c2'): the middle one's limbs
    # exposed (`split_limbs`), they are the lanes again. Stores the path's run at link[1], before the walk reads
    # through it. Marks the query with `mark`.
    query, tie = open_query(queries, n_last, mark)
    walk = walk_run(path_depth)
    if const(base == 1):
        # The row's shape depends on its zero lanes, one arm each.
        walk[0], walk[1] = match(log(zeros), range(0, ZERO_LANES_CAP), lambda z: level0_row(eqw, query, folds, z))
    else:
        interleave = const(2 ** folds)
        cells = StackBuf(3 * LIG_ROW_CAP // 2)
        hint_witness(cells[0:leaf_cells], "merkle_leaf_rows")
        keccak_cells(cells[0:leaf_cells], walk[0:2])
        row = StackBuf(LIG_ROW_CAP)
        for p in unroll(0, interleave // 2):
            lo, hi = split_limbs(cells[3 * p + 1])
            row[2 * p] = cells[3 * p] + Y_SQ * lo
            row[2 * p + 1] = hi + Y_TOWER * cells[3 * p + 2]
        acc = StackBuf(LIG_ROW_CAP)
        acc[0] = eqw[GEN ** 0] * row[0]
        for l in unroll(1, interleave):
            acc[l] = acc[l - 1] + eqw[GEN ** l] * row[l]
        query[GEN ** Q_FOLD] = acc[interleave - 1]
    run = addr(walk)
    link[GEN ** 1] = run
    walk_path(walk, run, query[GEN ** Q_WINS], query[GEN ** Q_FOLD], link[GEN ** 0], tie, tabs, cap, flags, path_depth)
    return


def opening_first(cap, flags, eqw, queries, links, tabs, n_last, zeros, folds: Const, leaf_cells: Const, path_depth: Const):
    # A level-0 opening's odd first query, the first of all, marked 0: tied to nothing, its run
    # stored for the path after it (`opening_query`). A function of its own, where its path's
    # dispatches chain.
    opening_query(cap, flags, eqw, queries, links, 0, tabs, n_last, zeros, 1, folds, leaf_cells, path_depth)
    return


def opening_queries(cap, flags, eqw, queries, tabs, n_iters_g, odd_g, n_last, zeros, base: Const, folds: Const, leaf_cells: Const, path_depth: Const):
    # A level's queries, each opened, in the order of their positions, its path tied to the one
    # before it: two an iteration at level 0, in one call for their rows, after one alone when
    # odd_g = g; one an iteration deeper, odd_g = 1. A query at another's position is opened
    # again, tied to it, so two children of one shape pop and allocate alike. Specialized by row and
    # path shape, so opening configurations share the code. links holds each path's run, in
    # position order, after 0 for the first of all: a path stores its own after the run before it,
    # which it reads. Each opening marks its query with a value no other writes: at level 0
    # iteration xi's two xi^2 and xi^2 * g, the first of all 0; deeper iteration xi's xi.
    if const(base == 1):
        links = HeapBuf(n_iters_g * n_iters_g * GEN * GEN)
        links[GEN ** 0] = 0
        if odd_g != 1:
            assert odd_g == GEN
            opening_first(cap, flags, eqw, queries, links, tabs, n_last, zeros, folds, leaf_cells, path_depth)
        loop_links = links * odd_g
    else:
        links = HeapBuf(n_iters_g * GEN * GEN)
        links[GEN ** 0] = 0
        loop_links = links
    for xi in mul_range(1, n_iters_g):
        if const(base == 1):
            link = loop_links * xi * xi
            mark = xi * xi
            query_a, tie_a = open_query(queries, n_last, mark)
            query_b, tie_b = open_query(queries, n_last, mark * GEN)
            walk_a = walk_run(path_depth)
            walk_b = walk_run(path_depth)
            walk_a[0], walk_a[1], walk_b[0], walk_b[1] = match(log(zeros), range(0, ZERO_LANES_CAP), lambda z: level0_rows(eqw, query_a, query_b, folds, z))
            run_a = addr(walk_a)
            link[GEN ** 1] = run_a
            walk_path(walk_a, run_a, query_a[GEN ** Q_WINS], query_a[GEN ** Q_FOLD], link[GEN ** 0], tie_a, tabs, cap, flags, path_depth)
            run_b = addr(walk_b)
            link[GEN ** 2] = run_b
            walk_path(walk_b, run_b, query_b[GEN ** Q_WINS], query_b[GEN ** Q_FOLD], run_a, tie_b, tabs, cap, flags, path_depth)
        else:
            link = loop_links * xi
            opening_query(cap, flags, eqw, queries, link, xi, tabs, n_last, 0, base, folds, leaf_cells, path_depth)
    return


def final_folds(queries, hs, n_g, mu: Const):
    # The final level's queries are checks: each one's fold is P_final at its point x, hs its
    # 2^mu coefficients scaled by their basis elements' normalizers (`open_stacked`).
    for xq in mul_range(1, n_g):
        query = queries * xq
        # The unnormalized W_i(x) for i < mu, W_(i+1) = W_i (W_i + W_i(beta_i)).
        ws = StackBuf(YR_LOG_CAP)
        ws[0] = query[GEN ** 0]
        for i in unroll(1, mu):
            ws[i] = ws[i - 1] * (ws[i - 1] + VANISH_BY_COLS[mu * (mu + 1) // 2 + i - 1])
        assert query[GEN ** Q_FOLD] == novel_eval(hs, ws, const(2 ** mu), mu)
    return


@inline
def residual_query(basis_chain, row_d, n_cols: Const):
    # prod_t (d_t + chain_t) over one query's message-column coordinates, chain_t =
    # W_t(x), x the query position.
    prefix_eq = row_d[GEN ** 0] + basis_chain
    for t in unroll(1, n_cols):
        # subspace-vanishing recurrence for the novel-basis point, a function of n_cols alone
        basis_chain *= basis_chain + VANISH_BY_COLS[n_cols * (n_cols + 1) // 2 + t - 1]
        prefix_eq *= row_d[GEN ** t] + basis_chain
    return prefix_eq


def level_residual(queries, row_d, lam_inv, batches_g, rest_g, n_cols: Const):
    # A non-final level's residual chains at the terminal point, over n = RES_BATCH b + r
    # queries, batches_g = g^b and rest_g = g^r: RES_BATCH queries an iteration sharing the
    # row's reads and constants, then the r left one at a time. The counts are runtime, so
    # levels of one column shape share this code. Query q is weighted lam^q: each chain
    # runs h <- (h + term_q) * lam_inv, ending at lam^-n * sum_q lam^q term_q. The second
    # chain's term is the query's value, its row's fold, from its cell.
    chain = HeapBuf((batches_g * rest_g * GEN) ** 2)
    chain[GEN ** 0] = 0
    chain[GEN ** 1] = 0
    for xr in mul_range(1, batches_g):
        batch = queries * xr ** RES_BATCH
        rec = chain * xr * xr
        h = rec[GEN ** 0]
        h_fold = rec[GEN ** 1]
        for k in unroll(0, RES_BATCH):
            h = (h + residual_query(batch[GEN ** k], row_d, n_cols)) * lam_inv
            h_fold = (h_fold + batch[GEN ** (Q_FOLD + k)]) * lam_inv
        rec[GEN ** 2] = h
        rec[GEN ** 3] = h_fold
    rest = chain * batches_g ** 2
    tail = queries * batches_g ** RES_BATCH
    for xq in mul_range(1, rest_g):
        rq = rest * xq * xq
        query = tail * xq
        rq[GEN ** 2] = (rq[GEN ** 0] + residual_query(query[GEN ** 0], row_d, n_cols)) * lam_inv
        rq[GEN ** 3] = (rq[GEN ** 1] + query[GEN ** Q_FOLD]) * lam_inv
    end = rest * rest_g ** 2
    return end[GEN ** 0], end[GEN ** 1]


def residual_query_slow(x, fold_cs, tail_cs, prefix_len: Const, yr_log: Const, vanish: Const):
    # prod_t (a_t + b_t chain_t) at the query position x, unfactored, the challenges read at
    # runtime: residual_query's weight for a level with a zero challenge.
    chain = x
    prod = 1
    for t in unroll(0, prefix_len):
        c = fold_cs[GEN ** t]
        prod *= 1 + c + c * VANISH_INVS_BY_COLS[vanish + t] * chain
        chain *= chain + VANISH_BY_COLS[vanish + t]
    for j in unroll(0, yr_log):
        c = tail_cs[GEN ** j]
        prod *= 1 + c + c * VANISH_INVS_BY_COLS[vanish + prefix_len + j] * chain
        chain *= chain + VANISH_BY_COLS[vanish + prefix_len + j]
    return prod


def level_residual_slow(queries, fold_cs, tail_cs, lam, zero, batches_g, rest_g, prefix_len: Const, yr_log: Const, vanish: Const):
    # On a level with a zero challenge (zero = 1), where b_t = 0 leaves the factored chains
    # nothing to divide by: lam^2 sum_q lam^q (the query's unfactored weight); 0 otherwise.
    # The query count, RES_BATCH b + r with batches_g = g^b and rest_g = g^r, is runtime, so
    # levels of one column shape share this code.
    out = StackBuf(1)
    if zero == 0:
        out[0] = zero
    else:
        out[0] = level_residual_sum(queries, fold_cs, tail_cs, lam, batches_g, rest_g, prefix_len, yr_log, vanish)
    return out[0]


def level_residual_sum(queries, fold_cs, tail_cs, lam, batches_g, rest_g, prefix_len: Const, yr_log: Const, vanish: Const):
    # lam^2 sum_q lam^q (the query's unfactored weight) over the n = RES_BATCH b + r queries, in
    # level_residual's order: RES_BATCH an iteration, then the r left one at a time. Each step
    # carries the sum and lam^(2 + q) in two cells.
    st = HeapBuf((batches_g * rest_g * GEN) ** 2)
    st[GEN ** 0] = 0
    st[GEN ** 1] = lam * lam
    for xr in mul_range(1, batches_g):
        batch = queries * xr ** RES_BATCH
        rec = st * xr * xr
        acc = rec[GEN ** 0]
        pw = rec[GEN ** 1]
        for k in unroll(0, RES_BATCH):
            acc = acc + pw * residual_query_slow(batch[GEN ** k], fold_cs, tail_cs, prefix_len, yr_log, vanish)
            pw = pw * lam
        rec[GEN ** 2] = acc
        rec[GEN ** 3] = pw
    rest = st * batches_g ** 2
    tail = queries * batches_g ** RES_BATCH
    for xq in mul_range(1, rest_g):
        rq = rest * xq * xq
        w = residual_query_slow(tail[xq], fold_cs, tail_cs, prefix_len, yr_log, vanish)
        rq[GEN ** 2] = rq[GEN ** 0] + rq[GEN ** 1] * w
        rq[GEN ** 3] = rq[GEN ** 1] * lam
    end = rest * rest_g ** 2
    return end[GEN ** 0]


def level_positions(word0, fs0, queries, tabs, squeezes_g, depth: Const, cap_depth: Const):
    # A level's query positions, FIELD_BITS // depth a word: the first word, word0, drawn
    # by the query nonce's permutation, the rest one squeeze each. Row k of sqz is the
    # sponge of the permutation that drew word k - 1; returns the last one. The count of
    # squeezes, squeezes_g = g^count, is runtime, so levels of one path shape share this code.
    sqz = HeapBuf(squeezes_g * GEN)
    sqz[GEN] = fs0
    decode_query_windows(word0, queries, tabs, depth, cap_depth)
    for xs in mul_range(GEN, squeezes_g):
        row = sqz * xs
        row_cap = row[GEN ** 0]
        no_rate = StackBuf(8)
        row_sp, packed_word = squeeze(row_cap, no_rate, 0)
        fs_store(row * GEN, 0, 1, row_sp)
        query_ptr = xs ** (FIELD_BITS // depth)
        decode_query_windows(packed_word, queries * query_ptr, tabs, depth, cap_depth)
    last = sqz * squeezes_g
    return last[GEN ** 0]


def level_queries(lam, alphas, hs, queries, zeros, tabs, n_queries: Const, base: Const, folds: Const, leaf_cells: Const, depth: Const, cap_depth: Const, mu: Const, final: Const):
    # A level's Merkle cap, hinted and checked up to its root, and its queries opened and walked
    # into it (`opening_queries`), which leaves every query's fold in its cell: for
    # `level_residual`, or at the final level for `final_folds`. Returns the root and
    # lam^n_queries. At level 0 a leaf image lists its lanes from the top down: the lanes a
    # padding-free commitment leaves out are its LEADING words, whose whole blocks the committer
    # hashes once for all leaves. The flip is a compile-time index. Every opened row folds by the
    # eq table of the level's challenges.
    eqs = HeapBuf(GEN ** (2 ** (folds + 1) - 2))
    eqtree(alphas, eqs, folds)
    eqw = eqs * GEN ** (2 ** folds - 2)
    cap = HeapBuf(GEN ** (4 * 2 ** cap_depth))
    hint_witness(cap[0:4 * 2 ** cap_depth], "merkle_caps")
    flags = HeapBuf(GEN ** (2 ** (cap_depth + 1)))
    hint_witness(flags[0:2 ** (cap_depth + 1)], "merkle_cap_active")
    root_0, root_1 = verify_merkle_cap(cap, flags, cap_depth)
    # At level 0, two queries an iteration, g when one more leads.
    if const(base == 1):
        n_iters_g = GEN ** (n_queries // 2)
        odd_g = GEN ** (n_queries % 2)
    else:
        n_iters_g = GEN ** n_queries
        odd_g = 1
    # A cap leaf's cells and flag, offset past the levels above it.
    opening_queries(cap * GEN ** (2 ** (cap_depth + 1)), flags * GEN ** (2 ** cap_depth), eqw, queries, tabs, n_iters_g, odd_g, GEN ** (n_queries - 1), zeros, base, folds, leaf_cells, depth - cap_depth)
    if const(final == 1):
        final_folds(queries, hs, GEN ** n_queries, mu)
    return root_0, root_1, lam ** n_queries


@inline
def level_rate(ml: Const, r: Const):
    # A level's values that its rate sets, as g-powers: where its query positions start, its
    # squeezes, its queries in residual batches and the rest. Bound once, they leave the level's
    # rate dispatches the same runtime arguments in every arm, which fuses them.
    q = LIG_QUERIES[ml + r * LIG_RATE_STRIDE]
    return GEN ** LIG_POS_OFF[ml + r * LIG_RATE_STRIDE], GEN ** LIG_SQUEEZES[ml + r * LIG_RATE_STRIDE], GEN ** (q // RES_BATCH), GEN ** (q % RES_BATCH)


@inline
def positions_total(m_idx: Const, r: Const):
    # Every level's query positions at rate r, as the g-power a HeapBuf takes.
    return GEN ** LIG_POS_TOTAL[m_idx + r * LIG_N_LOG_SIZES]


def open_stacked(m_idx: Const, rate_sel, fs0, target, commit_root_0, commit_root_1, g_total, cursor, tabs, g_squares):
    # The stacked WHIR opening, one specialization per committed log-size m_idx, the
    # rate g^rate_sel dispatched per level by a `match` into `level_rate` (query positions'
    # offsets, squeezes, query counts), `level_positions` and `level_queries` (tree and cap
    # depths, query counts), which read the tables a rate changes at `ml + r *
    # LIG_RATE_STRIDE`, and once into `positions_total` (LIG_POS_TOTAL). Every other LIG_*
    # table is read at the size's first-rate row `ml`, which `opening_placeholders` checks
    # does not vary by rate. Only the executed arm pops the opening's hint streams.
    # The opening's scalars (the rounds' coefficients, level roots, OOD values, nonces, the
    # final polynomial, the closing rounds) ride the SHARED stream, walked on in protocol
    # order. A Merkle root is its two halves, exactly the root's two cells.
    #
    # Returns the closing claim, the point in witness order (and 1 + it), the glued
    # claims' weights at it, and the final polynomial at the closing point.
    n_levels = LIG_N_LEVELS[m_idx]
    last = LIG_YR_LEVEL[m_idx]  # the final level, n_levels - 1
    # Level 0 commits the lanes holding the g_total = g^placed placed words, n =
    # ceil(placed / L) of the 2^lane_folds, each L = 2^lane_log words, and its leaves
    # lead with the others' zeros (verifier::layout::committed_lanes). n is advice, lanes[0]
    # = g^n, pinned by 0 <= placed + L - 1 - n L and 0 <= n L - placed, each a small g-power.
    # Those two pin only spread = lanes[0]^L, to g^(placed + a) for some 0 <= a < L: g has
    # odd order, so each such power has an L-th root. The range check on the zero lanes,
    # 2^lane_folds - n, is what makes that root g^n, so n L = placed + a. 2^(m - 1) < placed
    # <= 2^m puts the honest zero lanes under ZERO_LANES_CAP.
    lane_folds = LIG_FOLDS[m_idx * LIG_MAX_LEVELS]
    lane_log = LIG_MIN_LOG_SIZE + m_idx - lane_folds
    lane_len = 2 ** lane_log
    g_rounded = g_total * GEN ** (lane_len - 1)
    lanes = StackBuf(1)
    hint_decompose_digits_exponent(lanes, g_rounded, SIZE_BITS, 1, lane_folds + 1, lane_log)
    spread = lanes[0]
    for i in unroll(0, lane_log):
        spread = spread * spread
    rest = g_rounded / spread
    zeros = GEN ** LANES_0 / lanes[0]
    assert log(zeros) < ZERO_LANES_CAP
    yr_log = LIG_YR_LOG_LEN[m_idx]
    yr_len = LIG_YR_LEN[m_idx]
    n_folds = LIG_TOTAL_FOLDS[m_idx]

    # The final polynomial, read from the stream.
    final_msg = HeapBuf(GEN ** yr_len)
    # Each cap root is checked against its transcript-bound level root.
    level_roots = HeapBuf(GEN ** (2 * n_levels))
    level_roots[GEN ** 0] = commit_root_0
    level_roots[GEN ** 1] = commit_root_1
    # The alphas in round order: the point's fold coordinates, and what the row folds read.
    fold_challenges = HeapBuf(GEN ** n_folds)
    # Per non-final level: its glued query batch's scalar lam^2 times lam^n (the inverse
    # chains' correction), 1/lam, and its OOD claim's point and scalar lam, at row lvl + 1.
    level_scales = HeapBuf(GEN ** n_levels)
    level_lam_invs = HeapBuf(GEN ** n_levels)
    ood_z = HeapBuf(GEN ** (n_levels * LIG_LOG_MSG_COLS_CAP))
    ood_scalars = HeapBuf(GEN ** n_levels)
    # A level's query positions, as many as its rate squeezes, start at LIG_POS_OFF.
    # Read from a table, not a `match`: no branch before a `HeapBuf`.
    pos_totals = HeapBuf(LIG_N_RATES)
    for r in unroll(0, LIG_N_RATES):
        pos_totals[GEN ** r] = positions_total(m_idx, r)
    pos_total = pos_totals[rate_sel]
    queries = HeapBuf(pos_total * GEN ** Q_FOLD)
    # n's pin, each side a small g-power: a range check's cells would scale with the child.
    assert_small_g_power(rest, g_squares)
    assert_small_g_power(spread / g_total, g_squares)

    claim = target
    rates = StackBuf(4 * LIG_MAX_LEVELS)  # each level's `level_rate`
    for lvl in unroll(0, n_levels):
        ml = m_idx * LIG_MAX_LEVELS + lvl
        folds = LIG_FOLDS[ml]
        mu = LIG_LOG_MSG_COLS[ml]
        folds_off = LIG_FOLDS_OFF[ml]
        vanish = mu * (mu + 1) // 2
        rates[4 * lvl], rates[4 * lvl + 1], rates[4 * lvl + 2], rates[4 * lvl + 3] = match(log(rate_sel), range(0, LIG_N_RATES), lambda r: level_rate(ml, r))
        squeezes_g = rates[4 * lvl + 1]
        lvl_queries = queries * rates[4 * lvl]
        for j in unroll(0, folds):
            fs0, cursor, claim, alpha = plain_round(fs0, cursor, claim)
            fold_challenges[GEN ** (folds_off + j)] = alpha

        if const(lvl == last):
            word0, pow0, fs0, cursor = opening_message(fs0, cursor, final_msg, yr_len, 1)
        else:
            # The next level's root, whose two halves the OOD point's first permutation
            # takes, then the OOD value and the query nonce.
            rate = StackBuf(8)
            root_a, cursor = fs_next_cell(rate, 0, cursor)
            root_b, cursor = fs_next_cell(rate, 1, cursor)
            level_roots[GEN ** (2 * lvl + 2)] = root_a
            level_roots[GEN ** (2 * lvl + 3)] = root_b
            sp, z_first = squeeze(fs0, rate, 2)
            ood_row = ood_z * GEN ** ((lvl + 1) * LIG_LOG_MSG_COLS_CAP)
            sp = squeeze_point_from(fs_ptr(sp), z_first, ood_row, mu)
            rate = StackBuf(8)
            ood_y, cursor = fs_next(rate, 0, cursor)
            sp = fs_absorb_nonce(sp, rate, 1, cursor[GEN ** 0])
            cursor = cursor * GEN
            word0, pow0 = challenge_lanes(sp)
            fs0 = fs_ptr(sp)
        # The nonce, a raw transport word, is bound by its DS_POW_NONCE absorb above;
        # its permutation draws the first query word, word0.
        grind_check(pow0, tabs, QUERY_GRIND_BITS)
        fs0 = match(log(rate_sel), range(0, LIG_N_RATES), lambda r: level_positions(word0, fs0, lvl_queries, tabs, squeezes_g, LIG_TREE_DEPTH[ml + r * LIG_RATE_STRIDE], LIG_CAP_DEPTH[ml + r * LIG_RATE_STRIDE]))
        if const(lvl != last):
            # The level's batching challenge, the query message's last squeeze.
            no_rate = StackBuf(8)
            sp, lam = squeeze(fs0, no_rate, 0)
            lam_inv = 1 / (lam + is_zero(lam))  # any value at lam = 0, which scales every use
            fs0 = fs_ptr(sp)
            hs = 0  # the queries are not checked against a sent polynomial here
        else:
            lam = 0
            lam_inv = 0
            # The final polynomial scaled by the What_i normalizers of its basis elements,
            # so a query evaluates it at the unnormalized W_i(x).
            hs = HeapBuf(GEN ** yr_len)
            for c in unroll(0, yr_len):
                sc = 1
                for i in unroll(0, yr_log):
                    if const((c // 2 ** i) % 2 == 1):
                        sc = sc * VANISH_INVS_BY_COLS[vanish + i]
                hs[GEN ** c] = final_msg[GEN ** c] * sc

        fin = (lvl + 1) // (last + 1)  # 1 at the final level, whose queries are checks
        root_0, root_1, lam_pow = match(log(rate_sel), range(0, LIG_N_RATES), lambda r: level_queries(lam, fold_challenges * GEN ** folds_off, hs, lvl_queries, zeros, tabs, LIG_QUERIES[ml + r * LIG_RATE_STRIDE], 1 // (lvl + 1), folds, LIG_LEAF_CELLS[ml], LIG_TREE_DEPTH[ml + r * LIG_RATE_STRIDE], LIG_CAP_DEPTH[ml + r * LIG_RATE_STRIDE], mu * fin, fin))
        level_roots[GEN ** (2 * lvl)] = root_0
        level_roots[GEN ** (2 * lvl + 1)] = root_1

        if const(lvl != last):
            # The OOD claim takes lam, the query batch lam^2 times its own powers of lam.
            # A query's value, its row's fold, enters the claim linearly: the residual pass
            # adds it, scaled by every alpha and tail challenge drawn after this level, the
            # claim's factor from here on.
            ood_scalars[GEN ** (lvl + 1)] = lam
            claim = claim + lam * ood_y
            level_scales[GEN ** lvl] = lam * lam * lam_pow
            level_lam_invs[GEN ** lvl] = lam_inv

    # ---- the closing sumcheck over the final polynomial ----
    tail_challenges = HeapBuf(GEN ** YR_LOG_CAP)
    for j in unroll(0, yr_log):
        fs0, cursor, claim, tail_c = plain_round(fs0, cursor, claim)
        tail_challenges[GEN ** j] = tail_c
    for j in unroll(yr_log, YR_LOG_CAP):
        tail_challenges[GEN ** j] = 0

    yr_at_tail = fold_final_msg(final_msg, tail_challenges, yr_log)

    # ---- the same point, indexed by committed-witness coordinate ----
    # The alphas bind coordinates in ROUND order, and level 0's are the lane fold,
    # binding the witness's TOP k coordinates: lane l of the commitment is the stack
    # block q[l * 2^(mu-k) ...], which is what makes the witness's zero padding whole
    # lanes for the committer to leave out of the encode. Every transparent weight
    # downstream is written in witness coordinates, so rotate the point left by those
    # k rounds here, while the level shape is still compile-time. Padding is zero so
    # shared prefix chains may compute unused entries above m without reading
    # uninitialized cells.
    fold_head = n_folds - lane_folds
    # point1 = 1 + point, the form every eq factor reads.
    point = HeapBuf(SIZE_BITS + QKECCAK_SLOT_LOG)
    point1 = HeapBuf(SIZE_BITS + QKECCAK_SLOT_LOG)
    for j in unroll(0, fold_head):
        point[GEN ** j] = fold_challenges[GEN ** (lane_folds + j)]
        point1[GEN ** j] = 1 + fold_challenges[GEN ** (lane_folds + j)]
    for j in unroll(0, yr_log):
        point[GEN ** (fold_head + j)] = tail_challenges[GEN ** j]
        point1[GEN ** (fold_head + j)] = 1 + tail_challenges[GEN ** j]
    for j in unroll(0, lane_folds):
        point[GEN ** (fold_head + yr_log + j)] = fold_challenges[GEN ** j]
        point1[GEN ** (fold_head + yr_log + j)] = 1 + fold_challenges[GEN ** j]
    for j in unroll(n_folds + yr_log, SIZE_BITS + QKECCAK_SLOT_LOG):
        point[GEN ** j] = 0
        point1[GEN ** j] = 1

    # ---- each non-final level's glued query batch, at the terminal point ----
    # Every query of a level runs the SAME product shape over its message-column
    # coordinates, the column weight prod_t (1 + c_t (1 + What_t(x))); only the
    # novel-basis chain (the query position's subspace-vanishing walk) differs. Since
    #     1 + c_t * (1 + chain_t * inv_t) == (1 + c_t) + (c_t * inv_t) * chain_t
    # a coordinate's two coefficients depend on the challenge and the baked
    # vanishing inverse alone, so they hoist out of the query loop (one row a level,
    # alphas then tail coords). Factoring b_t = c_t * inv_t out of every coordinate
    # leaves (a_t / b_t) + chain_t per query, so a query is one add and one multiply
    # a coordinate, and the level's product of the b_t scales its sum once.
    basis_d = HeapBuf(GEN ** (n_levels * LIG_LOG_MSG_COLS_CAP))
    level_scale = HeapBuf(GEN ** n_levels)
    level_after = HeapBuf(GEN ** n_levels)  # the product of the challenges after the level
    for lvl in unroll(0, last):
        ml = m_idx * LIG_MAX_LEVELS + lvl
        prefix_len = LIG_RESIDUAL_PREFIX_LEN[ml]
        vanish = LIG_LOG_MSG_COLS[ml] * (LIG_LOG_MSG_COLS[ml] + 1) // 2
        scale = level_scales[GEN ** lvl]
        after = GEN ** 0
        for t in unroll(0, prefix_len):
            after *= fold_challenges[GEN ** (LIG_RESIDUAL_FOLD_OFF[ml] + t)]
        for j in unroll(0, yr_log):
            after *= tail_challenges[GEN ** j]
        # On a level with a zero challenge every division takes 1, and the scale, from the
        # true coef_b, is zero: level_residual_slow sums that level.
        zero = is_zero(after)
        nonzero = 1 + zero
        for t in unroll(0, prefix_len):
            fold_c = fold_challenges[GEN ** (LIG_RESIDUAL_FOLD_OFF[ml] + t)]
            coef_b = fold_c * VANISH_INVS_BY_COLS[vanish + t]
            basis_d[GEN ** (lvl * LIG_LOG_MSG_COLS_CAP + t)] = (1 + fold_c) * (1 / (coef_b * nonzero + zero))
            scale *= coef_b
        for j in unroll(0, yr_log):
            tail_c = tail_challenges[GEN ** j]
            coef_b = tail_c * VANISH_INVS_BY_COLS[vanish + prefix_len + j]
            basis_d[GEN ** (lvl * LIG_LOG_MSG_COLS_CAP + prefix_len + j)] = (1 + tail_c) * (1 / (coef_b * nonzero + zero))
            scale *= coef_b
        level_scale[GEN ** lvl] = scale
        level_after[GEN ** lvl] = after
    # Per level: the glued weights' sum, then the claim's correction.
    inner_chain = HeapBuf(GEN ** (2 * n_levels))
    inner_chain[GEN ** 0] = 0
    inner_chain[GEN ** 1] = claim
    for lvl in unroll(0, last):
        ml = m_idx * LIG_MAX_LEVELS + lvl
        # level_scales carries the lam^(n + 2) that the chains' 1/lam steps leave out.
        lvl_queries = queries * rates[4 * lvl]
        h, h_fold = level_residual(lvl_queries, basis_d * GEN ** (lvl * LIG_LOG_MSG_COLS_CAP), level_lam_invs[GEN ** lvl], rates[4 * lvl + 2], rates[4 * lvl + 3], LIG_LOG_MSG_COLS[ml])
        # accumulate lam^(n+2) * prod_t b_t * (the level's residual chain), or on a level with
        # a zero challenge its slow sum, into the total, and lam^(n+2) * (the challenges after
        # the level) * (its chain of row folds) into the claim
        zero = is_zero(level_after[GEN ** lvl])
        slow = level_residual_slow(lvl_queries, fold_challenges * GEN ** LIG_RESIDUAL_FOLD_OFF[ml], tail_challenges, ood_scalars[GEN ** (lvl + 1)], zero, rates[4 * lvl + 2], rates[4 * lvl + 3], LIG_RESIDUAL_PREFIX_LEN[ml], yr_log, LIG_LOG_MSG_COLS[ml] * (LIG_LOG_MSG_COLS[ml] + 1) // 2)
        acc = inner_chain * GEN ** (2 * lvl)
        acc[GEN ** 2] = acc[GEN ** 0] + level_scale[GEN ** lvl] * h + slow
        acc[GEN ** 3] = acc[GEN ** 1] + level_scales[GEN ** lvl] * level_after[GEN ** lvl] * h_fold

    # The OOD claims' eq weights at the same terminal point, each glued with its level's
    # lam.
    ood_inner = 0
    for ood_lvl in unroll(1, n_levels):
        ml = m_idx * LIG_MAX_LEVELS + ood_lvl
        z_folded = LIG_LOG_MSG_COLS[ml - 1] - yr_log
        ris_start = LIG_FOLDS_OFF[ml]
        oz = ood_z * GEN ** (ood_lvl * LIG_LOG_MSG_COLS_CAP)
        scalar = ood_scalars[GEN ** ood_lvl]
        for t in unroll(0, z_folded):
            scalar *= (1 + oz[GEN ** t] + fold_challenges[GEN ** (ris_start + t)])
        for t in unroll(0, yr_log):
            scalar *= (1 + oz[GEN ** (z_folded + t)] + tail_challenges[GEN ** t])
        ood_inner += scalar
    total = inner_chain * GEN ** (2 * last)
    return total[GEN ** 1], point, point1, total[GEN ** 0] + ood_inner, yr_at_tail


