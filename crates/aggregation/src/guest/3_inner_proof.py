# ============================== inner-proof verification ============================
# The phases of `verify_sub`, in the order it runs them. Each takes and returns the
# Fiat-Shamir state pair and the stream cursor, so the sequence is what binds them.


@inline
def gkr_combine(vals, lam):
    # The trees' claims batched by powers of the combiner, tree t at lam^t.
    claim = vals[N_GKR_TREES - 1]
    for i in unroll(1, N_GKR_TREES):
        claim = vals[N_GKR_TREES - 1 - i] + lam * claim
    return claim


@inline
def gkr_children(sp, cursor, evals, n: Const):
    # Every tree's n children, tree by tree, nothing waiting before them. Returns the
    # sponge, the rate left waiting (its last one to four scalars) and the cursor.
    rate = StackBuf(8)
    for i in unroll(0, N_GKR_TREES * n):
        if i % 4 == 0:
            if i != 0:
                sp = fs_perm(sp, rate, 4)
                rate = StackBuf(8)
        ev, cursor = fs_next(rate, i % 4, cursor)
        evals[i] = ev
    return sp, rate, cursor


@inline
def gkr_product_check(evals, lam, claim, n: Const):
    # The layer's sumcheck claim is the combined product of each tree's n children.
    combined = 0
    for i in unroll(0, N_GKR_TREES):
        tree = N_GKR_TREES - 1 - i  # Horner in lam, so the top tree lands last
        product = evals[n * tree]
        for j in unroll(1, n):
            product = product * evals[n * tree + j]
        combined = product + lam * combined
    assert claim == combined
    return


@inline
def gkr_round(sp, cur, claim, pt, npt, q: Const):
    # GKR round q from the point row `pt`: the prover sends every coefficient but c0, which
    # the round's pulled-out eq factor leaves fixed: c0 + r (c1 + ... + c4) == claim, r
    # being the previous point's coordinate pt[q]; the challenge goes to npt[q], npt being
    # where pt is in the next row, two cells on.
    rate = StackBuf(8)
    c1, cur = fs_next(rate, 0, cur)
    c2, cur = fs_next(rate, 1, cur)
    c3, cur = fs_next(rate, 2, cur)
    c4, cur = fs_next(rate, 3, cur)
    nsp, rk = squeeze(sp, rate, 4)
    c0 = claim + pt[GEN ** q] * (c1 + c2 + c3 + c4)
    npt[GEN ** q] = rk
    nclaim = c0 + rk * (c1 + rk * (c2 + rk * (c3 + rk * c4)))
    return nsp, cur, nclaim


def gkr_layers(layers, rounds, gkr_pts, n_four, rem_g, start_g, stream, odd: Const):
    # Radix-four layers 4m .. 4m + 3 a loop step, then the r = rem_g's log left.
    for x_m in mul_range(1, n_four):
        x4 = x_m ** 4
        gkr_layer(layers, rounds, gkr_pts, x_m, x4, start_g, stream, 0, odd)
        gkr_layer(layers, rounds, gkr_pts, x_m, x4 * GEN, start_g, stream, 1, odd)
        gkr_layer(layers, rounds, gkr_pts, x_m, x4 * GEN ** 2, start_g, stream, 2, odd)
        gkr_layer(layers, rounds, gkr_pts, x_m, x4 * GEN ** 3, start_g, stream, 3, odd)
    m4 = n_four ** 4
    done = match(log(rem_g), range(0, 4), lambda r: gkr_last_layers(layers, rounds, gkr_pts, n_four, m4, start_g, stream, r, odd))  # a match needs a target
    return 0


def gkr_last_layers(layers, rounds, gkr_pts, n_four, m4, start_g, stream, r: Const, odd: Const):
    for p in unroll(0, r):
        gkr_layer(layers, rounds, gkr_pts, n_four, m4 * GEN ** p, start_g, stream, p, odd)
    return 0


def gkr_layer(layers, rounds, gkr_pts, x_m, x_j, start_g, stream, par: Const, odd: Const):
    # Radix-four layer j = 4m + par (x_m = g^m, x_j = g^j) sits at binary layer 2j + 2 - odd,
    # its record's index, and runs 2j + 2 - odd rounds: 2 par rounds first, then m rounds of
    # eight, then the last one or two. It reads row j + 1 of the point triangle and fills row
    # j + 2, a row holding its point's coordinates from cell 0 and, at an odd length, a zero
    # cell more; so each step's eight rounds read the cells the previous layer's wrote.
    x_layer = x_j * x_j * start_g
    layer = layers * x_layer ** LAYER_SLOTS
    layer_cap = layer[GEN ** LAYER_FS]
    layer_rate = StackBuf(8)
    layer_sp, layer_lam = squeeze(layer_cap, layer_rate, 0)
    layer_cur = layer[GEN ** LAYER_CURSOR]
    layer_vals = StackBuf(N_GKR_TREES)
    for t in unroll(0, N_GKR_TREES):
        layer_vals[t] = layer[GEN ** (LAYER_VALS + t)]
    round_pos = layer[GEN ** LAYER_POS]
    point_row = gkr_pts * (x_j * GEN) ** MU_CAP
    nextrow = point_row * GEN ** MU_CAP
    # The steps' records: step i's keeps field k at rounds * g^(ROUND_SLOTS i + k), one product
    # away from the layer's head.
    head = rounds * round_pos
    hsp = layer_sp
    hcur = layer_cur
    hclaim = gkr_combine(layer_vals, layer_lam)
    for q in unroll(0, 2 * par):
        hsp, hcur, hclaim = gkr_round(hsp, hcur, hclaim, point_row, nextrow * GEN ** 2, q)
    fs_store(head, ROUND_FS, 1, hsp)
    head[GEN ** ROUND_CURSOR] = hcur
    head[GEN ** ROUND_CLAIM] = hclaim
    qrow = point_row * GEN ** (2 * par)
    nqrow = nextrow * GEN ** (2 * par + 2)
    for y in mul_range(1, x_m):
        rd = head * y ** ROUND_SLOTS
        y2 = y * y
        y4 = y2 * y2
        y8 = y4 * y4
        pt = qrow * y8
        npt = nqrow * y8
        sp = rd[GEN ** ROUND_FS]
        cur = rd[GEN ** ROUND_CURSOR]
        claim = rd[GEN ** ROUND_CLAIM]
        for q in unroll(0, 8):
            sp, cur, claim = gkr_round(sp, cur, claim, pt, npt, q)
        rd_next = rd * GEN ** ROUND_SLOTS
        fs_store(rd_next, ROUND_FS, 1, sp)
        rd_next[GEN ** ROUND_CURSOR] = cur
        rd_next[GEN ** ROUND_CLAIM] = claim
    # The last one or two rounds, their state kept in the frame.
    rd_last = head * x_m ** ROUND_SLOTS
    m2 = x_m * x_m
    m4 = m2 * m2
    m8 = m4 * m4
    tpt = qrow * m8
    ntpt = nqrow * m8
    tail_sp = rd_last[GEN ** ROUND_FS]
    tcur = rd_last[GEN ** ROUND_CURSOR]
    tclaim = rd_last[GEN ** ROUND_CLAIM]
    for q in unroll(0, 2 - odd):
        tail_sp, tcur, tclaim = gkr_round(tail_sp, tcur, tclaim, tpt, ntpt, q)
    if const(odd == 1):
        ntpt[GEN] = 0
    evals = StackBuf(4 * N_GKR_TREES)  # the four children of each tree, in tree order
    tail_sp, rate, tcur = gkr_children(tail_sp, tcur, evals, 4)
    gkr_product_check(evals, layer_lam, tclaim, 4)
    tail_sp, c0 = squeeze(tail_sp, rate, (4 * N_GKR_TREES + 3) % 4 + 1)
    no_rate = StackBuf(8)
    tail_sp, c1 = squeeze(tail_sp, no_rate, 0)
    nextrow[GEN ** 0] = c0
    nextrow[GEN ** 1] = c1
    nxt = layer * GEN ** (2 * LAYER_SLOTS)
    fs_store(nxt, LAYER_FS, 1, tail_sp)
    nxt[GEN ** LAYER_CURSOR] = tcur
    for t in unroll(0, N_GKR_TREES):
        lo = evals[4 * t] + c0 * (evals[4 * t] + evals[4 * t + 1])
        hi = evals[4 * t + 2] + c0 * (evals[4 * t + 2] + evals[4 * t + 3])
        nxt[GEN ** (LAYER_VALS + t)] = lo + c1 * (lo + hi)
    nxt[GEN ** LAYER_POS] = round_pos * (x_m * GEN) ** ROUND_SLOTS
    return


def verify_bus_gkr(sp, cursor, g_bus_mu, zeta, stream):
    # ONE GKR grand product over the N_GKR_TREES trees (push, pull, then count), batched by powers of a combiner. Push and pull have
    # equal depth (matched blocks) and the count tree is padded with identity leaves
    # up to it (product unchanged), so a single sumcheck serves them all. Radix four
    # contracts two binary levels per layer, each batched by a fresh combiner. All the
    # trees reduce to the one shared point `zeta`, which this
    # fills, returning their leaf values with the walked Fiat-Shamir state and stream
    # cursor. The root-most layer, which has no rounds and finds the roots waiting in
    # the sponge, runs on its own: a binary layer for an odd depth, else a radix-four
    # one. It is never the last, the depth being at least BUS_MIN_MU (`verify_sub`).
    layers = HeapBuf((g_bus_mu * GEN ** 2) ** LAYER_SLOTS)
    # The round records and point rows a depth reaches, past L <= depth // 2 radix-four layers: layer
    # j's j // 4 + 1 records after one unused, and rows 0 to L + 1 of MU_CAP cells.
    gkr_sizes = HeapBuf(2 * COUNT_BITS)
    for depth in unroll(0, COUNT_BITS):
        gkr_sizes[GEN ** depth] = GEN ** (ROUND_SLOTS * (1 + depth // 2 + 2 * (depth // 8) * (depth // 8) + (depth // 2 % 4) * (depth // 8) - 2 * (depth // 8)))
        gkr_sizes[GEN ** (COUNT_BITS + depth)] = GEN ** ((depth // 2 + 2) * MU_CAP)
    assert log(g_bus_mu) < COUNT_BITS
    rounds = HeapBuf(gkr_sizes[g_bus_mu])
    gkr_pts = HeapBuf(gkr_sizes[g_bus_mu * GEN ** COUNT_BITS])
    rate = StackBuf(8)
    # Push and pull's one root, then the count's.
    vals = StackBuf(N_GKR_TREES)
    root, cursor = fs_next(rate, 0, cursor)
    vals[PUSH_SIDE] = root
    vals[PULL_SIDE] = root
    root_count, cursor = fs_next(rate, 1, cursor)
    vals[COUNT_SIDE] = root_count
    assert root_count != 0  # count-tree root nonzero: no read count self-cancels
    sp, lam = squeeze(sp, rate, 2)
    claim = gkr_combine(vals, lam)
    # Past the root-most layer, L = (depth - 1) // 2 radix-four layers: g^(L // 4) and
    # g^(L % 4); and g exactly when the depth is odd.
    depth_odd = HeapBuf(COUNT_BITS)
    depth_odd[GEN ** 0] = GEN ** 0
    four_bounds = HeapBuf(COUNT_BITS)
    four_rem = HeapBuf(COUNT_BITS)
    four_bounds[GEN ** 0] = GEN ** 0
    four_rem[GEN ** 0] = GEN ** 0
    for depth in unroll(1, COUNT_BITS):
        depth_odd[GEN ** depth] = GEN ** (depth % 2)
        four_bounds[GEN ** depth] = GEN ** ((depth - 1) // 8)
        four_rem[GEN ** depth] = GEN ** (((depth - 1) // 2) % 4)
    odd_g = depth_odd[g_bus_mu]
    nextrow = gkr_pts * GEN ** MU_CAP
    # The root-most layer's record: binary layer 1 for an odd depth, else 2.
    start_g = GEN ** 2 / odd_g
    nxt = layers * start_g ** LAYER_SLOTS
    if odd_g != 1:
        # The binary root layer: two children a tree, y one coordinate.
        evals = StackBuf(2 * N_GKR_TREES)
        sp, rate, cursor = gkr_children(sp, cursor, evals, 2)
        gkr_product_check(evals, lam, claim, 2)
        sp, c0 = squeeze(sp, rate, (2 * N_GKR_TREES + 3) % 4 + 1)
        nextrow[GEN ** 0] = c0
        nextrow[GEN ** 1] = 0
        fs_store(nxt, LAYER_FS, 1, sp)
        nxt[GEN ** LAYER_CURSOR] = cursor
        for t in unroll(0, N_GKR_TREES):
            nxt[GEN ** (LAYER_VALS + t)] = evals[2 * t] + c0 * (evals[2 * t] + evals[2 * t + 1])
        nxt[GEN ** LAYER_POS] = GEN ** ROUND_SLOTS
    else:
        # The radix-four root layer: four children a tree, y two coordinates.
        evals = StackBuf(4 * N_GKR_TREES)
        sp, rate, cursor = gkr_children(sp, cursor, evals, 4)
        gkr_product_check(evals, lam, claim, 4)
        sp, c0 = squeeze(sp, rate, (4 * N_GKR_TREES + 3) % 4 + 1)
        no_rate = StackBuf(8)
        sp, c1 = squeeze(sp, no_rate, 0)
        nextrow[GEN ** 0] = c0
        nextrow[GEN ** 1] = c1
        fs_store(nxt, LAYER_FS, 1, sp)
        nxt[GEN ** LAYER_CURSOR] = cursor
        for t in unroll(0, N_GKR_TREES):
            lo = evals[4 * t] + c0 * (evals[4 * t] + evals[4 * t + 1])
            hi = evals[4 * t + 2] + c0 * (evals[4 * t + 2] + evals[4 * t + 3])
            nxt[GEN ** (LAYER_VALS + t)] = lo + c1 * (lo + hi)
        nxt[GEN ** LAYER_POS] = GEN ** ROUND_SLOTS
    # The radix-four layers past the root-most, four a step (gkr_layers).
    n_four = four_bounds[g_bus_mu]
    rem_g = four_rem[g_bus_mu]
    n_pairs = n_four ** 4 * rem_g
    done = match(log(odd_g), range(0, 2), lambda odd: gkr_layers(layers, rounds, gkr_pts, n_four, rem_g, start_g, stream, odd))  # a match needs a target
    last = layers * (n_pairs * n_pairs * start_g) ** LAYER_SLOTS  # binary layer g_bus_mu
    cursor = last[GEN ** LAYER_CURSOR]
    final_point_row = gkr_pts * (n_pairs * GEN) ** MU_CAP
    for xt in mul_range(1, g_bus_mu):
        zeta[xt] = final_point_row[xt]  # the ONE shared point
    leaves = HeapBuf(N_GKR_TREES)
    for t in unroll(0, N_GKR_TREES):
        leaves[GEN ** t] = last[GEN ** (LAYER_VALS + t)]
    return last[GEN ** LAYER_FS], cursor, leaves


def index_mle(zeta, n: Const):
    # The Index coordinate's MLE over the block's n = κ low coords:
    # prod_t (1 + zeta_t * (1 + g^(2^t))).
    v = GEN ** 0
    for t in unroll(0, n):
        if t == 0:
            v = 1 + zeta[GEN ** t] * INDEX_MLE_FACTORS[t]
        else:
            v *= 1 + zeta[GEN ** t] * INDEX_MLE_FACTORS[t]
    return v


@inline
def sel_eq_nibble(out, z, z1, width: Const):
    # The eq tables over coordinates z[0..t] for t < width, level t at 2^(t+1) - 2,
    # coordinate t being index bit t; z1 = 1 + z.
    levels = StackBuf(SEL_EQ_STRIDE)
    levels[0] = z1[GEN ** 0]
    levels[1] = z[GEN ** 0]
    for t in unroll(1, width):
        r = z[GEN ** t]
        r1 = z1[GEN ** t]
        for i in unroll(0, 2 ** t):
            levels[2 ** (t + 1) - 2 + i] = levels[2 ** t - 2 + i] * r1
            levels[2 ** (t + 1) - 2 + 2 ** t + i] = levels[2 ** t - 2 + i] * r
    for i in unroll(0, 2 ** (width + 1) - 2):
        out[GEN ** i] = levels[i]
    # padded to 8·width cells, so the tables of n coordinates fill [0, 8n)
    for i in unroll(2 ** (width + 1) - 2, 8 * width):
        out[GEN ** i] = 0
    return


@inline
def sel_g_nibble(out, gs, width: Const):
    # out[u] = prod_t gs[t]^(bit t of u) for u < 2^width.
    vals = StackBuf(16)
    vals[0] = 1
    vals[1] = gs[GEN ** 0]
    for t in unroll(1, width):
        g_t = gs[GEN ** t]
        for i in unroll(0, 2 ** t):
            vals[2 ** t + i] = vals[i] * g_t
    for i in unroll(0, 2 ** width):
        out[GEN ** i] = vals[i]
    # padded to 4·width cells, so the tables of n coordinates fill [0, 4n)
    for i in unroll(2 ** width, 4 * width):
        out[GEN ** i] = 0
    return


def sel_partial_nibble(eq_out, g_out, z, z1, gs, width: Const):
    if const(width != 0):
        sel_eq_nibble(eq_out, z, z1, width)
        sel_g_nibble(g_out, gs, width)
    return 0


def shared_selector_tables(eq_tab, g_tab, zeta_hi, zeta1_hi, gsq_hi, len_g):
    # Per nibble j of a selector run of length n = 4q + r (coordinates 4j..4j+3
    # past κ, the last nibble r wide), the eq tables over its low 1..4
    # coordinates and the g-powers of its indices' offset shares. The split of n
    # is advice, each bit pinned and the whole tied back to len_g.
    nb = StackBuf(6)
    hint_decompose_bits_exponent(nb, len_g, 6)
    for k in unroll(0, 6):
        b = nb[k]
        nb[k] = b * b
    r_g = (1 + nb[0] * (1 + GEN)) * (1 + nb[1] * (1 + GEN ** 2))
    q_g = GEN ** 0
    for k in unroll(2, 6):
        q_g *= 1 + nb[k] * (1 + GEN ** (2 ** (k - 2)))
    q4 = q_g ** 4
    assert q4 * r_g == len_g
    for xq in mul_range(1, q_g):
        x4 = xq ** 4
        x16 = x4 ** 4
        sel_eq_nibble(eq_tab * x16 * x16, zeta_hi * x4, zeta1_hi * x4, 4)
        sel_g_nibble(g_tab * x16, gsq_hi * x4, 4)
    q16 = q4 ** 4
    done = match(log(r_g), range(0, 4), lambda w: sel_partial_nibble(eq_tab * q16 * q16, g_tab * q16, zeta_hi * q4, zeta1_hi * q4, gsq_hi * q4, w))  # a match needs a target
    return


@inline
def assert_digit(d, width: Const):
    # d = g^u with u < 2^width: three cycles, no XOR.
    if const(width == 1):
        assert log(d) < 2
    if const(width == 2):
        assert log(d) < 4
    if const(width == 3):
        assert log(d) < 8
    if const(width == 4):
        assert log(d) < 16
    return


def block_selector_tab(digits, eq_tab, g_tab, n: Const):
    # block_selector off the shared tables: per nibble, a hinted g-power digit g^u,
    # range-checked below the nibble's table size, reads its eq factor and its share
    # of g^offset. The caller pins the shares' product to the certified offset, which
    # makes every digit the offset's own (a base-16 representation is unique).
    eq = GEN ** 0
    rebuilt = GEN ** 0
    for j in unroll(0, (n + 3) // 4):
        width = 4
        if const(j == n // 4):
            width = n - 4 * j
        d = digits[GEN ** j]
        assert_digit(d, width)
        if const(j == 0):
            eq = eq_tab[GEN ** (SEL_TAB_EQ_STRIDE * j + 2 ** width - 2) * d]
            rebuilt = g_tab[GEN ** (16 * j) * d]
        else:
            eq *= eq_tab[GEN ** (SEL_TAB_EQ_STRIDE * j + 2 ** width - 2) * d]
            rebuilt *= g_tab[GEN ** (16 * j) * d]
    return eq, rebuilt


def block_selector(sel_bits, zeta1_hi, idxc_hi, n: Const):
    # A bus block's eq over its n = mu - κ selector bits, the offset's bits above κ,
    # each boolean-pinned, and g^offset rebuilt from those bits alone (weights
    # g^(2^(κ+k)) = idxc_hi[k] + 1), which the caller pins to the certified offset.
    eq = GEN ** 0
    rebuilt = GEN ** 0
    for k in unroll(0, n):
        sbit = sel_bits[GEN ** k]
        sel_bits[GEN ** k] = sbit * sbit  # booleanity as a write-once pin
        if k == 0:
            eq = sbit + zeta1_hi[GEN ** k]  # eq over GF(2) is 1 + b + z
            rebuilt = 1 + sbit * idxc_hi[GEN ** k]
        else:
            eq *= sbit + zeta1_hi[GEN ** k]
            rebuilt *= 1 + sbit * idxc_hi[GEN ** k]
    return eq, rebuilt


def padding_weight(rows, zeta, tau: Const):
    # pad_n(zeta[..tau]) for n = rows <= 2^tau (doc lem:suffix). The advice is the bits
    # of n + (2^tau - 1): the complements of n's low bits, as the step reads them, then
    # n's bit tau, set only alone.
    word = rows + const(2 ** tau - 1)
    bits = StackBuf(N_COLUMN_LOGS)
    hint_decompose_bits(bits, word, tau + 1)
    pad = 1
    for k in unroll(0, tau):
        c = bits[k]
        bits[k] = c * c
        z = zeta[GEN ** k]
        pad = c * z + (c + z) * pad
    top = bits[tau]
    bits[tau] = top * top
    # tau is the least height holding n iff lead == 1 and rest != 0: n's highest
    # bit is tau - 1 with more below it, or n = 2^tau.
    if tau == 0:
        low = 0
        lead = 1
        rest = 1
    else:
        # The bits below bit tau - 1, by Horner from their high end: one constant, 2.
        below = 0
        for k in unroll(1, tau):
            below = below * 2 + bits[tau - 1 - k]
        low = below + bits[tau - 1] * (2 ** (tau - 1))
        lead = top + 1 + bits[tau - 1]
        rest = top + below + const(2 ** (tau - 1) - 1)
    assert low + top * (2 ** tau) == word
    assert top * (low + const(2 ** tau - 1)) == 0
    return (1 + top) * pad, lead, rest


def verify_tables(sp, cursor, pi_0, pi_1, zeta, g_bus_mu, dims_g, table_rows, g_squares, fp_w, beta, claim_pool, chi, idxc_tab, gkr_leaves, bc_point, stream):
    # Settle the bus against the six tables, in four steps: certify each side's
    # leaf-cube tiling, decompose the sides' GKR leaf values over it, run the ONE
    # table sumcheck they all reduce to, and bind the public input. Pooled claims land
    # in claim_pool, the reduced point in `chi` and the bytecode sumcheck's in
    # `bc_point`; the batch's round count g^n, the bytecode value there (the deferred
    # claim) and the PI point come back.
    #
    # Bus-leaf packing offsets, for the selector certification. Each side's blocks
    # tile its leaf cube, block b at offset_b, and offsets accumulate as
    # g^offset = Π_{earlier} g^(2^κ). The hinted order is certified to be the
    # native one, as certify_placement does for the columns: descending κ, then
    # ascending block index, the guest's per-side block order being the native
    # verifier's (framework blocks, then each table's in table order). The
    # decompose below pins each block's selector bits against this offset, forcing
    # κ-alignment. Pull's blocks mirror push's and share zeta, so only push and
    # count need offsets (pull's slots go unread).
    rate = StackBuf(8)
    kb = StackBuf(N_TABLES + 2)  # kappa_base, in the frame
    kb[0] = 1
    for t in unroll(0, N_TABLES + 1):
        kb[1 + t] = dims_g[GEN ** t]
    # A block group, a run of a side's blocks sharing one kappa source, is consecutive
    # in its side's order, so a hinted order of the groups, certified strictly
    # descending in its rank key (descending κ, then ascending first index: a side's
    # blocks share one base, so the native ascending index), places every block.
    group_side_tab = g_squares * GEN ** SIDE_TAB_AT  # group -> its side (exponent_tables)
    rank_keys = g_squares * GEN ** RANK_KEYS_AT
    group_key = HeapBuf(N_BLOCK_GROUPS)
    group_size = HeapBuf(N_BLOCK_GROUPS)
    group_base = HeapBuf(N_BLOCK_GROUPS)
    group_order = HeapBuf(N_BLOCK_GROUPS)
    hint_witness(group_order[0:N_BLOCK_GROUPS], "block_group_order")
    block_off = StackBuf(N_BLOCKS)  # g^offset per push and count block
    for cert in unroll(0, 2):
        s = COUNT_SIDE * cert  # PUSH_SIDE (0), then COUNT_SIDE (2)
        for gi in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            b0 = BLOCK_GROUP_START[gi]
            kappa_g = kb[BLOCK_KAPPA_SRC[b0]] * GEN ** BLOCK_KAPPA_ADJ[b0]
            group_key[GEN ** gi] = rank_keys[kappa_g] * INV_GEN ** b0
            group_size[GEN ** gi] = g_squares[kappa_g] ** (BLOCK_GROUP_START[gi + 1] - b0)
        g_off = GEN ** 0
        for r in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            gi = group_order[GEN ** r]
            assert log(gi) < N_BLOCK_GROUPS  # a valid group...
            group_side_tab[gi] = s           # ...of THIS side
            key = group_key[gi]
            if r != SIDE_GROUP_START[s]:
                assert log(prev_key / key * INV_GEN) < RANK_KEY_BOUND
            # write-once: a repeat collides (g_off has grown since), so the side's
            # ranks name as many distinct groups of the side as it has, omitting none
            group_base[gi] = g_off
            g_off *= group_size[gi]
            prev_key = key
        for gi in unroll(SIDE_GROUP_START[s], SIDE_GROUP_START[s + 1]):
            b0 = BLOCK_GROUP_START[gi]
            step = g_squares[kb[BLOCK_KAPPA_SRC[b0]] * GEN ** BLOCK_KAPPA_ADJ[b0]]
            block_off[b0] = group_base[GEN ** gi]
            for b in unroll(b0 + 1, BLOCK_GROUP_START[gi + 1]):
                block_off[b] = block_off[b - 1] * step

    # ---- the leaf decomposition (claims pooled; bytecode Public DEFERRED) ----
    # Reconstruct Ṽ₀(ζ) per side and assert it equals the GKR leaf value. The
    # committed-coordinate values ride the stream (observed, pooled); Index
    # coordinates use the factored index MLE; and the program's whole share of a
    # bytecode leaf, its slots being aligned with the tuple, is ONE sum over the
    # slots of the stacked polynomial at ζ_lo, which rides the stream after the
    # framework values and a sumcheck reduces to one evaluation, the deferred claim
    # (doc sec:e2e-bc).
    #
    # Pull's blocks mirror push's (same kappas, same offsets, generator-asserted
    # pairing) and share zeta, so each pull block REUSES its push twin's eq_hi and
    # Index-MLE value instead of recomputing them; its column values are mostly
    # deduped pool reads (COORD_FRESH). The identity check against pull's own GKR
    # claim still binds everything.
    # Each table's padding rows: their weight on a claim at zeta[..tau], dispatched on
    # its hinted log height tau, which this certifies: the least holding its rows, or
    # its floor. A table is at most the stack, so tau has an arm.
    # Table t's selector run and its shared tables (below), sized before this function's first call.
    shared_len = StackBuf(N_TABLES)
    shared_eq = StackBuf(N_TABLES)
    shared_g = StackBuf(N_TABLES)
    for t in unroll(0, N_TABLES):
        shared_len[t] = g_bus_mu / kb[2 + t]
        assert log(shared_len[t]) < SIZE_BITS
        len1 = shared_len[t] * GEN
        shared_eq[t] = HeapBuf(len1 ** 8)
        shared_g[t] = HeapBuf(len1 ** 4)
    pad_weight = StackBuf(N_TABLES)
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        assert log(tau_g) < N_COLUMN_LOGS
        rows = table_rows[GEN ** t]
        pad_weight[t], lead, rest = match(log(tau_g), range(0, N_COLUMN_LOGS), lambda tau: padding_weight(rows, zeta, tau))
        if FLOORS[t] == 0:
            assert lead == 1
            assert rest != 0
        else:
            assert log(tau_g / GEN ** FLOORS[t]) < N_COLUMN_LOGS
            if tau_g != GEN ** FLOORS[t]:
                assert lead == 1
                assert rest != 0
    zeta1 = HeapBuf(g_bus_mu)  # 1 + zeta, so an eq factor 1 + b + z is one XOR
    zeta1_done = match(log(g_bus_mu), range(0, SIZE_BITS), lambda n: plus_one_run(zeta1, zeta, n))  # a match needs a target
    # A block sized by table t's tau (kappa source 2 + t, unadjusted) has
    # block_kappa = kappa_base[2 + t] = dims_g[t + 1] (verify_sub), so all of one
    # table's blocks walk the same selector run and read the same tables.
    # A run of n = 4q + r coordinates fills 32q eq cells and 16q g cells, then at
    # most 2^(r+1) - 2 and 2^r: 8(n + 1) and 4(n + 1) bound them.
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        shared_selector_tables(shared_eq[t], shared_g[t], zeta * tau_g, zeta1 * tau_g, g_squares * tau_g, shared_len[t])
    block_eq_hi = StackBuf(N_BLOCKS)         # every block's eq_hi, reused below
    block_index_mle = HeapBuf(N_BLOCKS)      # per push block with an Index coord
    # A framework coordinate's value at zeta, and a table coordinate's at the table
    # sumcheck's point (a pull one's less its push twin's), by coordinate index.
    coord_vals = StackBuf(N_COORDS)
    selector_sums = StackBuf(N_GKR_SIDES)    # per side, its blocks' eq_hi summed
    public_eqs = StackBuf(N_GKR_SIDES)       # per side, the eq_hi of its blocks with public slots
    for s in unroll(0, N_GKR_SIDES):
        selector_sum = 0
        public_eq = 0
        for b in unroll(SIDE_BLOCK_START[s], SIDE_BLOCK_START[s + 1]):
            block_has_public = 0
            kappa_g = kb[BLOCK_KAPPA_SRC[b]] * GEN ** BLOCK_KAPPA_ADJ[b]
            # Every certified log is under SIZE_BITS (log_mem below COUNT_BITS, a tau
            # below N_COLUMN_LOGS), so only an adjusted one needs bounding.
            if const(BLOCK_KAPPA_SRC[b] != 0):
                if const(BLOCK_KAPPA_ADJ[b] != 0):
                    assert log(kappa_g) < SIZE_BITS
            if s == PULL_SIDE:
                eq_hi = block_eq_hi[b - SIDE_BLOCK_START[PULL_SIDE]]
            else:
                # eq_hi over the ζ coords above κ against the selector bits, whose
                # run is mu_s − κ = g^mu_s / g^κ long. Selector bits = offset >> κ:
                # advice-decompose the offset and read it shifted by κ. Rebuilding
                # g^offset from those high bits alone (weights g^(2^(κ+k))) and
                # asserting it equals block_off_g pins the bits AND the κ-alignment
                # in one shot; the low κ bit cells are written but never read.
                shared = 0
                if const(BLOCK_KAPPA_SRC[b] // 2 != 0):
                    if const(BLOCK_KAPPA_ADJ[b] == 0):
                        shared = 1
                if const(shared == 1):
                    t = BLOCK_KAPPA_SRC[b] - 2
                    digits = HeapBuf(SEL_TAB_NIBBLES)
                    hint_decompose_digits_exponent(digits, block_off[b], SIZE_BITS, SEL_TAB_NIBBLES, 4, kb[2 + t])
                    len_g = shared_len[t]
                    tab_eq = shared_eq[t]
                    tab_g = shared_g[t]
                    eq_hi, goff = match(log(len_g), range(0, SIZE_BITS), lambda n: block_selector_tab(digits, tab_eq, tab_g, n))
                else:
                    sel_len_g = g_bus_mu / kappa_g  # g^(mu - κ)
                    assert log(sel_len_g) < SIZE_BITS
                    offset_bits = HeapBuf(GEN ** SIZE_BITS)
                    hint_decompose_bits_exponent(offset_bits, block_off[b], SIZE_BITS)
                    sel_bits = offset_bits * kappa_g
                    zeta1_hi = zeta1 * kappa_g
                    idxc_hi = idxc_tab * kappa_g
                    eq_hi, goff = match(log(sel_len_g), range(0, SIZE_BITS), lambda n: block_selector(sel_bits, zeta1_hi, idxc_hi, n))
                assert goff == block_off[b]  # bits == offset >> κ, κ-aligned
            selector_sum += eq_hi
            block_eq_hi[b] = eq_hi
            # A TABLE's block streams no value here: the table sumcheck settles its
            # fingerprint from that table's column evaluations. Only the framework
            # blocks (boundary, memory, bytecode) still decompose.
            if BLOCK_TABLE[b] == NO_TABLE:
                for i in unroll(0, BLOCK_COORD_COUNT[b]):
                    ci = BLOCK_COORD_OFF[b] + i  # a compile-time index, so `ci` costs nothing
                    if COORD_TYPE[ci] == COORD_KIND_CONST:
                        coord_vals[ci] = COORD_CONST[ci]
                    if COORD_TYPE[ci] == COORD_KIND_COL:
                        if COORD_FRESH[ci] == 1:
                            if COORD_FRESH_POS[ci] % 4 == 0:
                                if COORD_FRESH_POS[ci] != 0:
                                    sp = fs_perm(sp, rate, 4)
                                    rate = StackBuf(8)
                            coord_val, cursor = fs_next(rate, COORD_FRESH_POS[ci] % 4, cursor)
                            claim_pool[GEN ** COORD_CLAIM_SLOT[ci]] = coord_val
                        else:
                            coord_val = claim_pool[GEN ** COORD_CLAIM_SLOT[ci]]
                        coord_vals[ci] = coord_val
                    if COORD_TYPE[ci] == COORD_KIND_SCALED:
                        if COORD_FRESH[ci] == 1:
                            if COORD_FRESH_POS[ci] % 4 == 0:
                                if COORD_FRESH_POS[ci] != 0:
                                    sp = fs_perm(sp, rate, 4)
                                    rate = StackBuf(8)
                            rawv, cursor = fs_next(rate, COORD_FRESH_POS[ci] % 4, cursor)
                            claim_pool[GEN ** COORD_CLAIM_SLOT[ci]] = rawv
                        else:
                            rawv = claim_pool[GEN ** COORD_CLAIM_SLOT[ci]]
                        coord_vals[ci] = COORD_CONST[ci] * rawv
                    if COORD_TYPE[ci] == COORD_KIND_INDEX:
                        if s == PULL_SIDE:
                            coord_vals[ci] = block_index_mle[GEN ** (b - SIDE_BLOCK_START[PULL_SIDE])]
                        else:
                            coord_val = match(log(kappa_g), range(0, SIZE_BITS), lambda n: index_mle(zeta, n))
                            coord_vals[ci] = coord_val
                            if s == PUSH_SIDE:
                                block_index_mle[GEN ** b] = coord_val
                    if COORD_TYPE[ci] == COORD_KIND_PUBLIC:
                        # The public slots carry no value of their own here: their
                        # weighted sum IS bc_share, added once per block below
                        # (push and pull share zeta, so both get the same one).
                        coord_vals[ci] = 0
                        block_has_public = 1
                if const(block_has_public == 1):
                    public_eq += eq_hi
        selector_sums[s] = selector_sum
        public_eqs[s] = public_eq

    # ---- the bytecode's share (verifier::bus) ----
    # S = sum_x fp_w[x] P(ζ_lo, x) over the stacked bytecode P's slots x, after the
    # framework values, then a sumcheck over x, low bit first, of degree two: each
    # round sends c0 and c2, and the first round's two join S in the rate.
    bc_msg = StackBuf(3)  # S, then the first round's c0 and c2
    for j in unroll(0, 3):
        if const((N_FRESH + j) % 4 == 0):
            sp = fs_perm(sp, rate, 4)
            rate = StackBuf(8)
        bc_word, cursor = fs_next(rate, (N_FRESH + j) % 4, cursor)
        bc_msg[j] = bc_word
    bc_share = bc_msg[0]
    sp, bc_r = squeeze(sp, rate, (N_FRESH + 2) % 4 + 1)
    bc_point[GEN ** 0] = bc_r
    bc_claim = bc_msg[1] + bc_r * (bc_share + (1 + bc_r) * bc_msg[2])
    bfs0 = fs_ptr(sp)
    for x in unroll(1, N_TUPLE_BITS):
        bfs0, cursor, bc_claim, bc_r = plain_round(bfs0, cursor, bc_claim)
        bc_point[GEN ** x] = bc_r
    # It ends on fp_w's multilinear at bc_point times P(ζ_lo, bc_point), the value read
    # next, which the deferred claim pins. fp_w folds a round at a time: round j's
    # 2^(3 - j) values from offset N_TUPLE_SLOTS - 2^(4 - j).
    sp = bfs0
    rate = StackBuf(8)
    bc_value, cursor = fs_next(rate, 0, cursor)
    w_fold = StackBuf(N_TUPLE_SLOTS - 1)
    r0 = bc_point[GEN ** 0]
    for i in unroll(0, N_TUPLE_SLOTS // 2):
        w_lo = fp_w[GEN ** (2 * i)]
        w_fold[i] = w_lo + r0 * (w_lo + fp_w[GEN ** (2 * i + 1)])
    for j in unroll(1, N_TUPLE_BITS):
        rj = bc_point[GEN ** j]
        for i in unroll(0, 2 ** (N_TUPLE_BITS - 1 - j)):
            w_lo = w_fold[N_TUPLE_SLOTS - 2 ** (N_TUPLE_BITS + 1 - j) + 2 * i]
            w_hi = w_fold[N_TUPLE_SLOTS - 2 ** (N_TUPLE_BITS + 1 - j) + 2 * i + 1]
            w_fold[N_TUPLE_SLOTS - 2 ** (N_TUPLE_BITS - j) + i] = w_lo + rj * (w_lo + w_hi)
    assert bc_claim == w_fold[N_TUPLE_SLOTS - 2] * bc_value

    # ---- the sides' framework decomposition ----
    # Per side, what its tables' blocks owe: its GKR leaf value less the framework
    # blocks' fingerprints and the padding mass. DERIVED, not read: a transmitted
    # total would be a free value in its own check. The table sumcheck's target pins
    # it below. Pull's padding is push's (same blocks, same padding tuples), and the
    # count side weighs its counts alone, at beta = 0.
    bus_table_total = StackBuf(N_GKR_SIDES)
    beta_1 = beta + 1
    for s in unroll(0, N_GKR_SIDES):
        acc = 0
        for b in unroll(SIDE_BLOCK_START[s], SIDE_BLOCK_START[s + 1]):
            if BLOCK_TABLE[b] == NO_TABLE:
                inner_sum = 0
                for i in unroll(0, BLOCK_COORD_COUNT[b]):
                    ci = BLOCK_COORD_OFF[b] + i
                    if const(COORD_TYPE[ci] != COORD_KIND_PUBLIC):
                        if s == COUNT_SIDE:
                            inner_sum += coord_vals[ci]
                        else:
                            inner_sum += fp_w[GEN ** i] * coord_vals[ci]
                if s == COUNT_SIDE:
                    acc += block_eq_hi[b] * inner_sum
                else:
                    acc += block_eq_hi[b] * (beta + inner_sum)
        if const(s != COUNT_SIDE):
            acc += public_eqs[s] * bc_share
        # The table sumcheck sums a table block's form phi over every row, padding
        # rows included, whose leaves are 1 instead: the difference, (1 - phi(p_j))
        # times the table's pad_weight, is public and joins the padding mass.
        if s == PULL_SIDE:
            acc += push_padding
        else:
            padding_sum = 0
            for t in unroll(0, N_TABLES):
                table_sum = 0
                for b in unroll(SIDE_BLOCK_START[s], SIDE_BLOCK_START[s + 1]):
                    if BLOCK_TABLE[b] == t:
                        if s == COUNT_SIDE:
                            coeff = 1
                        else:
                            coeff = beta_1
                        for i in unroll(0, BLOCK_COORD_COUNT[b]):
                            ci = BLOCK_COORD_OFF[b] + i
                            if const(COORD_PADDING[ci] != 0):
                                if s == COUNT_SIDE:
                                    coeff += COORD_PADDING[ci]
                                else:
                                    coeff += fp_w[GEN ** i] * COORD_PADDING[ci]
                        table_sum += block_eq_hi[b] * coeff
                padding_sum += pad_weight[t] * table_sum
            acc += padding_sum
            if s == PUSH_SIDE:
                push_padding = padding_sum
        acc += 1 + selector_sums[s]
        bus_table_total[s] = acc + gkr_leaves[GEN ** s]
    claim_idx = N_BUS_CLAIMS  # the table and public-input claims follow the deduped bus claims

    # ---- ONE table sumcheck for all six tables ----
    # Mirrors crates/verifier's table_sumcheck. zc_xi ONCE, each table folding its own
    # identities with a DISJOINT range of its powers (ETA_OFFSET[t]); one shared
    # point zeta (the bus GKR's); n = max_t tau_t rounds. Rounds bind the HIGHEST
    # variable first, so a 2^tau table sits out the first n - tau and joins carrying
    # the challenges it sat out, weighing cprod[n - tau] * peq[tau] where peq[tau] =
    # eq(zeta[..tau], chi[..tau]); the zc_xi-powers are inside constraint_eval.
    #
    # g^n is hinted, then pinned exactly: the range-checked division slacks force it
    # to dominate every certified tau and the product identity forces it to BE one.
    g_zc_n = hint_witness("zc_tau_max")
    zc_is_a_tau = 1
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        assert log(g_zc_n / tau_g) < COUNT_BITS
        zc_is_a_tau *= g_zc_n + tau_g
    assert zc_is_a_tau == 0
    # n <= mu, the `Error::Truncated` of constraints.rs. Every table pushes at
    # kappa = tau, so it holds structurally, but zc_peq below reads zeta[..n] and
    # zeta only holds mu coords: unwritten heap there is prover-chosen.
    assert log(g_bus_mu / g_zc_n) < COUNT_BITS
    # xi, the bytecode value waiting.
    sp, zc_xi = squeeze(sp, rate, 1)
    zc_xi_pows = StackBuf(N_ETA_POWS)
    zc_xi_pows[0] = 1
    for k in unroll(1, N_ETA_POWS):
        zc_xi_pows[k] = zc_xi_pows[k - 1] * zc_xi
    # The eq point is the bus GKR's zeta, NOT a fresh one, which is what lets the
    # batch settle the bus forms alongside the constraints. It is also why no target
    # is read: what the three sides' tables owe, each in its own shared power of
    # zc_xi, IS the sum the batch must reach, and zc_xi is squeezed after those
    # totals are fixed, so hitting one number forces all three side equations.
    bus_target = 0
    for sd in unroll(0, N_GKR_SIDES):
        bus_target += zc_xi_pows[ETA_FORM_BASE + sd] * bus_table_total[sd]
    # n vanilla sumcheck rounds: the round polynomial arrives whole, so a round is
    # `h(0) + h(1) == claim` and a fold, with no eq to reapply. The tables still
    # waiting ride inside h, so nothing here is indexed by height; the heights enter
    # only the per-table weights below.
    # Sized at their cap, n <= mu <= SIZE_BITS, so that they are reserved before the first call.
    zc_rounds = HeapBuf((SIZE_BITS + 1) * ROUND_SLOTS)
    zc_cprod = HeapBuf(SIZE_BITS + 1)  # the challenges bound so far, multiplied
    fs_store(zc_rounds, ROUND_FS, 1, sp)
    zc_rounds[GEN ** ROUND_CURSOR] = cursor
    zc_rounds[GEN ** ROUND_CLAIM] = bus_target
    zc_cprod[GEN ** 0] = 1
    zc_rk = HeapBuf(SIZE_BITS)  # round j's challenge, as chi holds at most SIZE_BITS
    for xk in mul_range(1, g_zc_n):
        rd = zc_rounds * xk ** ROUND_SLOTS
        ncur, nclaim, rk = sumcheck_round4(rd, rd[GEN ** ROUND_CURSOR], rd[GEN ** ROUND_CLAIM])
        zc_rk[xk] = rk
        nxt = rd * GEN ** ROUND_SLOTS
        nxt[GEN ** ROUND_CURSOR] = ncur
        nxt[GEN ** ROUND_CLAIM] = nclaim
        # cprod is the weight of a table that joins here; peq below is the rest
        zc_cprod[xk * GEN] = zc_cprod[xk] * rk
    zc_last = zc_rounds * g_zc_n ** ROUND_SLOTS
    sp = zc_last[GEN ** ROUND_FS]
    rate = StackBuf(8)
    cursor = zc_last[GEN ** ROUND_CURSOR]
    claim = zc_last[GEN ** ROUND_CLAIM]
    # peq[g^tau] = eq(zeta[..tau], chi[..tau]), as a prefix chain.
    zc_peq = HeapBuf(SIZE_BITS + 1)
    # chi[i]: the variable round n - 1 - i binds, written in the order chi is read
    eq_prefix_chain_rev(zc_peq, chi, zc_rk, zeta1, g_zc_n)
    # Per table: every committed column's evaluation (pooled), its AIR constraint
    # at its own reduced point chi[..tau_t], weighted into the batch's final claim.
    air_acc = 0
    # The column evaluations stay where the stream holds them, N_COL_EVALS
    # consecutive words that fs_next bound: the pool's slots from N_BUS_CLAIMS on are
    # read there rather than copied.
    col_eval_words = cursor
    for t in unroll(0, N_TABLES):
        tau_g = kb[2 + t]
        col_evals = StackBuf(TABLE_COLS_CAP)
        for pos in unroll(TABLE_COL_BASE[t], TABLE_COL_BASE[t] + TABLE_WIDTHS[t]):
            if pos % 4 == 0:
                if pos != 0:
                    sp = fs_perm(sp, rate, 4)
                    rate = StackBuf(8)
            e, cursor = fs_next(rate, pos % 4, cursor)
            col_evals[pos - TABLE_COL_BASE[t]] = e
            claim_idx += 1
        # The table's AIR constraint at the final point (col_evals is indexed by
        # local column index; the formulas mirror tables.rs Table::constraint). Every
        # value relation rides the bus as a degree-2 coordinate, so only JUMP's
        # is-nonzero indicator has identities of its own.
        constraint_eval = 0
        if t == TABLE_JUMP:
            # `b = c*w` and `c*(b+1) = 0`. The condition is K-valued, its memory read
            # carrying literal zeros above the low limb, so both identities are
            # single-lane (tables.rs JumpTable::constraint). Local columns: v_cond at 5, w at
            # 12, the indicator b at 13.
            c = col_evals[5]
            b = col_evals[13]
            constraint_eval = zc_xi_pows[ETA_OFFSET[t] + 0] * (b + c * col_evals[12])
            constraint_eval += zc_xi_pows[ETA_OFFSET[t] + 1] * (c * (b + 1))
        # The table's bus coordinates, evaluated at the SAME column evaluations, each
        # the sum of its terms over this table's column evaluations (a product term, an
        # address or an arithmetic result, is degree 2, which the batch's round
        # polynomial already allows); a pull coordinate as its difference from its push
        # twin's, where the two differ. This is what replaces opening those columns at ζ.
        for b in unroll(0, N_BLOCKS):
            if BLOCK_TABLE[b] == t:
                for i in unroll(0, BLOCK_COORD_COUNT[b]):
                    ci = BLOCK_COORD_OFF[b] + i  # a compile-time index, so `ci` costs nothing
                    if const(BLOCK_SIDE[b] == PULL_SIDE):
                        n_terms = COORD_DIFF_COUNT[ci]
                        first = COORD_DIFF_OFF[ci]
                    else:
                        n_terms = COORD_TERM_COUNT[ci]
                        first = COORD_TERM_OFF[ci]
                    if const(n_terms != 0):
                        cv = 0
                        for j in unroll(0, n_terms):
                            tj = first + j
                            if TERM_TYPE[tj] == COORD_KIND_CONST:
                                cv += TERM_CONST[tj]
                            if TERM_TYPE[tj] == COORD_KIND_COL:
                                cv += col_evals[TERM_COL_A[tj]]
                            if TERM_TYPE[tj] == COORD_KIND_SCALED:
                                cv += TERM_CONST[tj] * col_evals[TERM_COL_A[tj]]
                            if TERM_TYPE[tj] == COORD_KIND_PROD:
                                cv += TERM_CONST[tj] * (col_evals[TERM_COL_A[tj]] * col_evals[TERM_COL_B[tj]])
                        coord_vals[ci] = cv
        # Its forms, one a side: Σ_b eq_hi(b) · (β + Σ_i w(i) · coord_i). A pull
        # block shares its push twin's eq_hi, so a pull form is push's plus the
        # coordinates where the two differ.
        for sd in unroll(0, N_GKR_SIDES):
            form = 0
            for b in unroll(SIDE_BLOCK_START[sd], SIDE_BLOCK_START[sd + 1]):
                if BLOCK_TABLE[b] == t:
                    inner = 0
                    for i in unroll(0, BLOCK_COORD_COUNT[b]):
                        ci = BLOCK_COORD_OFF[b] + i
                        if const(sd == PULL_SIDE):
                            n_terms = COORD_DIFF_COUNT[ci]
                        else:
                            n_terms = COORD_TERM_COUNT[ci]
                        if const(n_terms != 0):
                            if sd == COUNT_SIDE:
                                inner += coord_vals[ci]
                            else:
                                inner += fp_w[GEN ** i] * coord_vals[ci]
                    if sd == PUSH_SIDE:
                        form += block_eq_hi[b] * (beta + inner)
                    else:
                        form += block_eq_hi[b] * inner
            if const(sd == PUSH_SIDE):
                push_form = form
            if const(sd == PULL_SIDE):
                form = push_form + form
            constraint_eval += zc_xi_pows[ETA_FORM_BASE + sd] * form
        air_acc += zc_cprod[g_zc_n / tau_g] * zc_peq[tau_g] * constraint_eval  # cprod[n - tau] * peq[tau]
    assert air_acc == claim

    # ---- public-input binding claim: one per MEM limb, read off no stream ----
    # The VM's bind_pi_claim claims each committed MEM limb at [rm, 0..] equals
    # that limb's line through the public words, lo_0 + rm*(lo_0 + lo_1) and so
    # on, which the statement alone determines. split_limbs binds each word's
    # two limbs, and the public words' top limbs are zero, as is the top limb's line
    # (doc sec:e2e-pi).
    sp, rm = squeeze(sp, rate, (N_COL_EVALS + 3) % 4 + 1)
    lo_0, hi_0 = split_limbs(pi_0)
    lo_1, hi_1 = split_limbs(pi_1)
    claim_pool[GEN ** claim_idx] = lo_0 + rm * (lo_0 + lo_1)
    claim_idx += 1
    claim_pool[GEN ** claim_idx] = hi_0 + rm * (hi_0 + hi_1)
    claim_idx += 1
    claim_pool[GEN ** claim_idx] = 0
    claim_idx += 1
    return fs_ptr(sp), cursor, g_zc_n, bc_value, rm, col_eval_words


@inline
def carry_step(c0, c1, n0, n1, e_t, u_t, v_t, t: Const):
    # Extend every t-bit prefix p of r by bit t of r, to p and p + 2^t: c0[p], c1[p]
    # weigh the carry 0 and 1 into bit t, and e_t, u_t, v_t are bit t's weights for
    # (x, y) equal, (1, 0) and (0, 1). The zero prefix never carries.
    for p in unroll(0, 2 ** t):
        if p == 0:
            n0[0] = c0[0] * e_t
            n0[2 ** t] = c0[0] * u_t
            n1[2 ** t] = c0[0] * v_t
        else:
            n0[p] = c0[p] * e_t + c1[p] * u_t
            n1[p] = c1[p] * v_t
            n0[p + 2 ** t] = c0[p] * u_t
            n1[p + 2 ** t] = c0[p] * v_t + c1[p] * e_t
    return


@inline
def carry_wrap(c0, c1, out, e_t, s_t, t: Const):
    # carry_step's last bit, the carry out dropped: u_t + v_t = s_t weighs it either way.
    for p in unroll(0, 2 ** t):
        if p == 0:
            out[0] = c0[0] * e_t
            out[2 ** t] = c0[0] * s_t
        else:
            out[p] = c0[p] * e_t + c1[p] * s_t
            out[p + 2 ** t] = c0[p] * s_t + c1[p] * e_t
    return


@inline
def keccak_shifts_eq(a, b, shifts):
    # shifts[r] for every used r: the multilinear extension of "x = y + r mod 64" at
    # (a, b), a ripple of the carry over the six bits. Split r = rl + 8 rh: the low
    # three bits leave a carry c into the high three, which then add rh + c, so
    # shifts[r] = L0[rl] H[rh] + L1[rl] H[rh + 1] over tables of eight.
    w_eq = StackBuf(KECCAK_Z_BITS)
    w_sum = StackBuf(KECCAK_Z_BITS)
    w_up = StackBuf(KECCAK_Z_BITS)
    w_down = StackBuf(KECCAK_Z_BITS)
    # Bits 0 and 3 start the two tables: their weights are the first level itself.
    lo0 = StackBuf(2)
    lo1 = StackBuf(2)
    hi0 = StackBuf(2)
    hi1 = StackBuf(2)
    # As products, (1 + a)(1 + b) + ab, a(1 + b) and (1 + a)b, trading XORs for MULs;
    # b's 1 + b_t is the local sumcheck's, already in the frame.
    for t in unroll(0, KECCAK_Z_BITS):
        a_t = a[GEN ** t]
        b_t = b[GEN ** t]
        a_t1 = 1 + a_t
        b_t1 = 1 + b_t
        if t == 0:
            lo0[0] = a_t1 * b_t1 + a_t * b_t
            lo0[1] = a_t * b_t1
            lo1[1] = a_t1 * b_t
        elif t == 3:
            hi0[0] = a_t1 * b_t1 + a_t * b_t
            hi0[1] = a_t * b_t1
            hi1[1] = a_t1 * b_t
        elif const(t + 1 == KECCAK_Z_BITS):
            w_eq[t] = a_t1 * b_t1 + a_t * b_t
            w_sum[t] = a_t + b_t
        else:
            w_eq[t] = a_t1 * b_t1 + a_t * b_t
            w_up[t] = a_t * b_t1
            w_down[t] = a_t1 * b_t
    mid0 = StackBuf(4)
    mid1 = StackBuf(4)
    carry_step(lo0, lo1, mid0, mid1, w_eq[1], w_up[1], w_down[1], 1)
    low0 = StackBuf(8)
    low1 = StackBuf(8)
    carry_step(mid0, mid1, low0, low1, w_eq[2], w_up[2], w_down[2], 2)
    hmid0 = StackBuf(4)
    hmid1 = StackBuf(4)
    carry_step(hi0, hi1, hmid0, hmid1, w_eq[4], w_up[4], w_down[4], 1)
    high = StackBuf(8)
    carry_wrap(hmid0, hmid1, high, w_eq[5], w_sum[5], 2)
    for r in unroll(0, 64):
        if KECCAK_SHIFT_USED[r] == 1:
            if r % 8 == 0:
                shifts[r] = low0[0] * high[r // 8]
            else:
                shifts[r] = low0[r % 8] * high[r // 8] + low1[r % 8] * high[(r // 8 + 1) % 8]
    return


@inline
def fold_node(src, dst, a_t, a_t1, p: Const, b: Const, t: Const):
    # x0 + a (x0 + x1) as (1 + a) x0 + a x1: a MUL for an XOR, the scarcer row.
    n = 2 ** (KECCAK_Z_BITS - t)
    for k in unroll(0, n // 2):
        x0 = src[p * n + (2 * k + (n - 1) * b) % n]
        x1 = src[p * n + (2 * k + 1 + (n - 1) * b) % n]
        dst[(p + 2 ** t * b) * (n // 2) + k] = a_t1 * x0 + a_t * x1
    return


@inline
def fold_shifts(src, dst, a_t, t: Const):
    # One level of sum_w eq(a, w) V[w - r] for every used r at once, LSB first: node
    # p of depth t is the vector for the residue p of r mod 2^t, 2^(6 - t) cells at
    # p 2^(6 - t). Folding bit t splits it by bit t of r, b: V[w - r] pairs the
    # parent's cells 2k - b and 2k + 1 - b.
    a_t1 = 1 + a_t
    for p in unroll(0, 2 ** t):
        for b in unroll(0, 2):
            if const(t + 1 == KECCAK_Z_BITS):
                if KECCAK_SHIFT_USED[p + 2 ** t * b] == 1:
                    fold_node(src, dst, a_t, a_t1, p, b, t)
            else:
                fold_node(src, dst, a_t, a_t1, p, b, t)
    return

