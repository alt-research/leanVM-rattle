# ============================ a raw signature's claims ============================
# A raw signature's check builds its claim's cells, its message digest's input cells and its hashes' first cell from one
# hint h (`claim_cells`): P's five 32-bit words P[0..4] to P[16..20], the root's last four bytes, its limbs root[0..8]
# and root[8..16], and the message's five limbs. The digest's input is R | P | root | FRAME | M | tail, 16 bytes a cell:
# P and the root sit 20 bytes past the claim's, so P's words are a limb's halves and the root's limbs whole, and the
# message fills cells 5 to 7 from their start. Every hinted piece is in K, and the 32-bit ones are below 2^32
# (`range_row`), so every cell holds the bytes it names. The top node of the signature's path writes the root into the
# digest input's cells 2 and 3, so the signature is the key's.


@inline
def range_row(a, ka: Const, b, kb: Const, c2):
    # One KECCAK row whose reads bound values, its output unused. A value slot's bytes 20 to 32 are zero, so the second
    # cell of each slot, a[ka + 1] and b[kb + 1], read in place, is (v, 0, 0) for a v below 2^32: in K, with no
    # assert_in_k. Message cell 2 is zero from byte 42, so c2 = Y_TOWER u for u in K is u below 2^16.
    spare = StackBuf(2)
    keccak_row([0, 0, c2, 0, 0, 0, 0, 0, 0], spare, x0=a[ka:ka + 2], x1=b[kb:kb + 2], val=1, place=0)
    return


@inline
def claim_cells(signer, h, r, dg, frame0, tail):
    # Writes the claim's cells into `signer` and the digest input's cells 1, 2, 3, 5, 6 and 7 into dg, from the claim's
    # hint h, R's last four bytes r, FRAME's first four bytes frame0 (at bit 32) and the input's bytes after the
    # message, `tail`. Returns the hashes' first cell, P[0..16].
    q = h[3] + X32 * h[4]
    dg[1] = r + X32 * h[0] + Y_TOWER * (h[1] + X32 * h[2])
    dg[2] = q + Y_TOWER * h[6]
    dg[3] = h[7] + Y_TOWER * (h[5] + frame0)
    dg[5] = h[8] + Y_TOWER * h[9]
    dg[6] = h[10] + Y_TOWER * h[11]
    dg[7] = h[12] + Y_TOWER * tail
    signer[GEN ** 0] = h[6] + Y_TOWER * h[7]
    signer[GEN] = dg[1] + r + h[5]
    signer[GEN ** 2] = q + Y_TOWER * h[8]
    signer[GEN ** 3] = h[9] + Y_TOWER * h[10]
    signer[GEN ** 4] = h[11] + Y_TOWER * h[12]
    return h[0] + X32 * h[1] + Y_TOWER * (h[2] + X32 * h[3])


@inline
def adrs_words(w2: Const, w3: Const):
    # The address words w2 and w3 where cell 2 holds them, one constant: w2's last byte at bit 40, BE32(w3)'s first two
    # bytes at bits 48 to 64 and its last two at 64 to 80.
    return const(w2 * W2_AT + (w3 // 2 ** 24) % 256 * 2 ** 48 + (w3 // 2 ** 16) % 256 * 2 ** 56 + (w3 // 2 ** 8) % 256 * 2 ** 64 + w3 % 256 * W3_AT)


@inline
def byte_value(tabs, e):
    # A byte hinted in the exponent, range checked, as the K value of its bits: the window table's entry.
    assert log(e) < BYTE_VALUES
    return tabs[e]


@inline
def th_value(c0, t, a, src, out, k: Const, at: Const, place: Const):
    # The hash of one value, the slot src[2 k..2 k + 2], under the address cells t and a: its value written at byte
    # `place` of out's cells from `at`, two, three when `place` is 14.
    keccak_row([c0, t, a, 0, 0, 0, 0, 0, CLOSE], out[at:at + 2 + place // 14], x0=src[2 * k:2 * k + 2], x1=[1, 0], val=1, place=place)
    return


@inline
def chain_end(c0, tc, a, src, vals, grid, k: Const, i: Const):
    # A chain's last step, from the slot src[2 k..2 k + 2], its end the key's input value i: the slot vals[2 i..2 i + 2]
    # for the first two, else the bytes 42 + 20 i on of the key's stream, where grid cell 0 is stream cell GRID_AT.
    if const(i // 2 == 0):
        th_value(c0, tc, a, src, vals, k, 2 * i, 0)
    else:
        th_value(c0, tc, a, src, grid, k, (42 + 20 * i) // 16 - GRID_AT, (42 + 20 * i) % 16)
    return


@inline
def step_words(ja, kp, steps: Const):
    # Writes ja[j], a chain step's address cell 2 but for the chain's word w2: the key pair's last bytes kp plus the
    # step's word w3 = j, for each of the `steps` steps.
    ja[0] = kp
    for j in unroll(1, steps):
        ja[j] = kp + adrs_words(0, j)
    return


@inline
def wots_chain(c0, tc, ja, grid, vals, starts, i: Const, d: Const, steps: Const):
    # Chain i, either scheme's, from digit d to its end: step j hashes the slot the step before wrote, the first the
    # hinted start starts[2 i..2 i + 2], under the address cells tc and ja[j] (`step_words`) plus the word w2 = i, the
    # last writing the end (`chain_end`). A chain at the top digit is its own end, the hinted start.
    if const(d == steps):
        if const(i // 2 == 0):
            vals[2 * i] = starts[2 * i]
            vals[2 * i + 1] = starts[2 * i + 1]
    else:
        src = starts
        k = i
        for j in unroll(d, steps):
            a = ja[j]
            if const(i != 0):
                a = ja[j] + adrs_words(i, 0)
            if const(j + 1 == steps):
                chain_end(c0, tc, a, src, vals, grid, k, i)
            else:
                nxt = StackBuf(2)
                th_value(c0, tc, a, src, nxt, k, 0, 0)
                src = nxt
                k = 0
    return


@inline
def stream_hash(c0, t, kp, vals, grid, states, out, last: Const, blocks: Const):
    # Th(P, A, stream) over `blocks` blocks, the address A's cells t and kp, the stream's values 0 and 1 the slots vals
    # and its cells from GRID_AT to `last` the grid's, zero past it. Block 0 reads the values by `val`; block b > 0
    # reads its nine cells from stream cell 17 b // 2 in the layout of its parity, each XORed into the cell of the state
    # the block before wrote in that layout, then that state's capacity. The last block, an even one, adds the closing
    # byte and writes the hash into the slot `out`, the blocks before it their states into `states`.
    keccak_row([c0, t, kp, 0, grid[0], grid[1], grid[2], grid[3], grid[4]], states[0:KECCAK_STATE], x0=vals[0:2], x1=vals[2:4], val=1, state=1, out_odd=1)
    for b in unroll(1, blocks):
        m = const(17 * b // 2)
        at = const(KECCAK_STATE * (b - 1))
        x = StackBuf(9)
        for j in unroll(0, 9):
            if const((m + j) // (last + 1) == 0):
                x[j] = grid[m + j - GRID_AT] + states[at + j]
            else:
                if const(j == 8):
                    if const(b + 1 == blocks):
                        x[j] = states[at + j] + CLOSE
                    else:
                        x[j] = states[at + j]
                else:
                    x[j] = states[at + j]
        # Cells 4 to 7 wholly past the stream's end are the state's own run, read in place.
        tail = x
        k = 4
        if const((m + 4) // (last + 1) != 0):
            tail = states
            k = const(at + 4)
        if const(b + 1 == blocks):
            keccak_row([x[0], x[1], x[2], x[3], tail[k], tail[k + 1], tail[k + 2], tail[k + 3], x[8]], out[0:2], cap=states[at + 9:at + KECCAK_STATE], odd=b % 2, place=0)
        else:
            keccak_row([x[0], x[1], x[2], x[3], tail[k], tail[k + 1], tail[k + 2], tail[k + 3], x[8]], states[at + KECCAK_STATE:at + 2 * KECCAK_STATE], cap=states[at + 9:at + KECCAK_STATE], odd=b % 2, state=1, out_odd=(b + 1) % 2)
    return


@inline
def th_node(c0, t, a, node_tail, cur, sib, out, z: Const, bit: Const, at: Const, place: Const):
    # Node z of a tree, over node z - 1 (the slot cur[2 z - 2..2 z]) and its sibling's slot in sib, the left one by
    # `bit`, under the address cells t and a, its message cells 4 to 7 node_tail: its value written at byte `place` of
    # out's cells from `at`, two, three when `place` is 14.
    if const(bit == 0):
        keccak_row([c0, t, a, 0, node_tail[0], node_tail[1], node_tail[2], node_tail[3], CLOSE], out[at:at + 2 + place // 14], x0=cur[2 * z - 2:2 * z], x1=sib[2 * z - 2:2 * z], val=1, place=place)
    else:
        keccak_row([c0, t, a, 0, node_tail[0], node_tail[1], node_tail[2], node_tail[3], CLOSE], out[at:at + 2 + place // 14], x0=sib[2 * z - 2:2 * z], x1=cur[2 * z - 2:2 * z], val=1, place=place)
    return


@inline
def node_tail_run():
    # A node's message cells 4 to 7, `th_node`'s node_tail: zero but for the padding's first byte after its two values.
    run = StackBuf(4)
    run[0] = 0
    run[1] = PAD_NODE
    run[2] = 0
    run[3] = 0
    return run


# ========================= leanXMSS signature verification ========================
# The claim's hint, R, the leaf index's windows, the digest's bytes in the exponent and the one-time key's stream are
# hinted; the cells of every hash are built as `claim_cells` and the section above say. The leaf index e rides the
# signature's witness, not the claim: his[w] is e >> (LX_WINDOW w), a field's value, each window hinted again in the
# exponent, range checked and dispatched on by the path (`lx_window`), so the index the keys and the digest hash is the
# one the path takes. Its bytes, most significant first, are BE32(e): the key pair's at the hashes' byte 30 (cell 1's
# bits 112 to 128, cell 2's bits 0 to 16) and the digest's tail.


@inline
def lx_group(c0, tc, ja, grid, vals, starts, powers, product, encoded, g: Const, v: Const):
    # The DIGIT_GROUP chains of byte g of the digest at the digits of its value v, most significant first. Folds the
    # digits' sum into `product`, in the exponent, and v into `encoded` where the digest's cell g // 16 holds byte g.
    for r in unroll(0, DIGIT_GROUP):
        wots_chain(c0, tc, ja, grid, vals, starts, const(DIGIT_GROUP * g + r), const(v // CHAIN_LENGTH ** (DIGIT_GROUP - 1 - r) % CHAIN_LENGTH), CHAIN_STEPS)
    return product * powers[DIGIT_SUMS[v]], encoded + const(v * 2 ** (8 * (g % 16)))


@inline
def lx_levels(c0, tt, node_tail, dg, cur, sib, q, w: Const, b: Const):
    # Window w of the path, whose index bits are b's: node z = LX_WINDOW w + s for s = 1 to LX_WINDOW, its children
    # ordered by bit s - 1 of b. Node z's address words are (z, e >> z): the arm's constant for z and b's bits from s,
    # plus q's cells of the windows above, each pinned by its window's arm. The top node writes the root into the digest
    # input's cells 2 and 3. Pins q's cells of window w, its part of the address words of the nodes below it.
    for s in unroll(1, LX_WINDOW + 1):
        z = const(LX_WINDOW * w + s)
        a = adrs_words(z, const(b // 2 ** s))
        for u in unroll(w + 1, LX_WINDOWS):
            a = a + q[const(4 * u * (u - 1) + z - 1)]
        if const(z == LX_HEIGHT):
            th_node(c0, tt, a, node_tail, cur, sib, dg, z, b // 2 ** (s - 1) % 2, 2, 8)
        else:
            th_node(c0, tt, a, node_tail, cur, sib, cur, z, b // 2 ** (s - 1) % 2, 2 * z, 0)
    if const(w != 0):
        for z in unroll(1, LX_WINDOW * w + 1):
            pin = adrs_words(0, const(b * 2 ** (LX_WINDOW * w - z)))
            q[const(4 * w * (w - 1) + z - 1)] = pin
    return


@inline
def lx_window(c0, tt, node_tail, dg, cur, sib, q, his, w: Const, b: Const):
    # `lx_levels`, returning his[w] as his[w + 1] and b spell it, which the dispatch writes where the hinted his[w]
    # already is.
    lx_levels(c0, tt, node_tail, dg, cur, sib, q, w, b)
    return his[w + 1] * GEN ** LX_WINDOW + b


@inline
def lx_top_window(c0, tt, node_tail, dg, cur, sib, q, w: Const, b: Const):
    # The top window, nothing above it: his[w] is b alone.
    lx_levels(c0, tt, node_tail, dg, cur, sib, q, w, b)
    return const(b)


@inline
def verify_lean_xmss(signer):
    # `signer` is one entry of the leanXMSS coverage table, written from the claim's hint (`claim_cells`).
    h = StackBuf(CLAIM_HINT)
    hint_witness(h, "lx_claim")
    # R's first 16 bytes as a cell, its last four in K.
    rnd = StackBuf(2)
    hint_witness(rnd, "lx_rand")
    # The one-time key's stream's last cell: its low limb and the last value's last two bytes, before the padding.
    edge = StackBuf(2)
    hint_witness(edge, "lx_stream_edge")
    # The hint's 32-bit words h[0..6] and rnd[1], each the second cell of a slot (`range_row`); the rest in K.
    for k in unroll(3, CLAIM_HINT // 2):
        assert_in_k(h[2 * k], h[2 * k + 1])
    assert_in_k(h[CLAIM_HINT - 1], edge[0])
    assert_in_k(edge[1], edge[1])
    first = [0, h[0]]
    range_row(h, 0, h, 1, Y_TOWER * edge[1])
    range_row(h, 2, h, 3, 0)
    range_row(h, 4, first, 0, 0)
    range_row(rnd, 0, rnd, 0, 0)

    his = StackBuf(LX_WINDOWS)
    hint_witness(his, "lx_index")
    windows = StackBuf(LX_WINDOWS)
    hint_witness(windows, "lx_windows")
    # The index's bytes, most significant first, each a window (b3 = e >> 24).
    b3 = his[3]
    b2 = his[2] + GEN ** 8 * his[3]
    b1 = his[1] + GEN ** 8 * his[2]
    b0 = his[0] + GEN ** 8 * his[1]
    kp = b1 + GEN ** 8 * b0
    tail = b3 + GEN ** 8 * b2 + GEN ** 16 * b1 + GEN ** 24 * b0 + X32
    dg = StackBuf(KECCAK_STATE)
    dg[4] = LX_FRAME
    dg[8] = CLOSE
    c0 = claim_cells(signer, h, rnd[1], dg, LX_FRAME0, tail)
    node_tail = node_tail_run()
    # The hashes' cells 1: a chain step's (type CHAIN, the key pair's first bytes), the one-time key's, a node's (key
    # pair 0).
    tc = h[4] + Y_TOWER * (GEN ** 48 * b3 + GEN ** 56 * b2)
    tpk = tc + LX_LEAF_TYPE
    tt = h[4] + LX_NODE_TYPE

    # The digest Keccak-256(R | P | root | FRAME | M | BE32(e)), one even row, its first 20 bytes the codeword's digits
    # placed in a slot.
    digest = StackBuf(2)
    keccak_row([rnd[0], dg[1], dg[2], dg[3], dg[4], dg[5], dg[6], dg[7], dg[8]], digest, place=0)

    # The codeword: its digits a byte at a time, each byte hinted in the exponent, range checked and dispatched on, the
    # arm walking its chains' remaining steps; the digits' sum must be the target, and the bytes the digest's.
    groups = StackBuf(V // DIGIT_GROUP)
    hint_witness(groups, "lx_digits")
    # Every chain's start, a slot each, in one entry, so that every signature pops as much. The start of a chain at the
    # top digit is its end.
    starts = StackBuf(2 * V)
    hint_witness(starts, "wots_chain")
    # The one-time key's stream from cell GRID_AT: zero, hinted from GRID0, the last one from its edge and the padding's
    # first byte.
    grid = StackBuf(LX_LAST - GRID_AT + 1)
    grid[0] = 0
    hint_witness(grid[1:LX_LAST - GRID_AT], "lx_stream")
    grid[LX_LAST - GRID_AT] = edge[0] + Y_TOWER * (edge[1] + GEN ** 16)
    vals = StackBuf(4)
    for g in unroll(0, V // DIGIT_GROUP):
        assert log(groups[g]) < DIGIT_GROUPS
    powers = StackBuf(DIGIT_GROUP * CHAIN_STEPS + 1)
    for s in unroll(0, DIGIT_GROUP * CHAIN_STEPS + 1):
        powers[s] = GEN ** s
    ja = StackBuf(CHAIN_STEPS)
    step_words(ja, kp, CHAIN_STEPS)
    digit_product = 1
    encoded_lo = 0
    encoded_hi = 0
    for g in unroll(0, 16):
        digit_product, encoded_lo = match(log(groups[g]), range(0, DIGIT_GROUPS), lambda v: lx_group(c0, tc, ja, grid, vals, starts, powers, digit_product, encoded_lo, g, v))
    for g in unroll(16, V // DIGIT_GROUP):
        digit_product, encoded_hi = match(log(groups[g]), range(0, DIGIT_GROUPS), lambda v: lx_group(c0, tc, ja, grid, vals, starts, powers, digit_product, encoded_hi, g, v))
    digest[0] = encoded_lo
    digest[1] = encoded_hi
    assert digit_product == GEN ** LX_TARGET_SUM

    # The one-time public key, Th(P, (WOTS_PK, e, 0, 0), ends), WOTS_BLOCKS rows (`stream_hash`): node 0.
    cur = StackBuf(2 * LX_HEIGHT)
    states = StackBuf(KECCAK_STATE * (WOTS_BLOCKS - 1))
    stream_hash(c0, tpk, kp, vals, grid, states, cur, LX_LAST, WOTS_BLOCKS)

    # The path, a window at a time, over the hinted siblings. q holds each window's part of the address words of the
    # nodes below it, window u's for nodes 1 to LX_WINDOW u from 4 u (u - 1), hinted and pinned by its arm.
    sib = StackBuf(2 * LX_HEIGHT)
    hint_witness(sib, "lx_sibs")
    q = StackBuf(4 * LX_WINDOWS * (LX_WINDOWS - 1))
    hint_witness(q, "lx_q")
    for w in unroll(0, LX_WINDOWS):
        assert log(windows[w]) < LX_WINDOW_ARMS
        if const(w + 1 == LX_WINDOWS):
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda b: lx_top_window(c0, tt, node_tail, dg, cur, sib, q, w, b))
        else:
            his[w] = match(log(windows[w]), range(0, LX_WINDOW_ARMS), lambda b: lx_window(c0, tt, node_tail, dg, cur, sib, q, his, w, b))
    return


# ======================== leanSPHINCS signature verification ======================
# One KECCAK row a hash, as leanXMSS's. The message digest H_msg is one even row over the claim's cells (`claim_cells`),
# its 32 bytes written as two cells. Its bits name each FORS leaf and the hypertree's index: each window of them is
# hinted in the exponent and dispatched on, the arm hashing its levels, and its bits folded into the digest's cells
# where H_msg's output holds them; the bits no window reads are hinted in K, below their width. A FORS tree is its leaf,
# over the hinted secret, then its nodes over the hinted siblings; its top node writes its root into the FORS key's
# stream. Each layer's key signs the slot the hash below writes (the FORS key or the root below): the encoding
# reads it with the hinted counter's four bytes, its digits are dispatched one at a time (`sp_digit`), the key's rows
# follow, the last one its leaf, then its tree's path. The index's parts each address needs are hinted, each pinned by
# the arm of its window: the bottom and middle leaves, and per top window its part of the bottom tree, of the middle
# tree (the top leaf), and of the top key pair, big endian where the addresses hold them.


@inline
def sp_md_bits(acc, ch: Const, w: Const, k: Const, q: Const):
    # acc plus the bits digest cell q holds of FORS leaf ch's half w (0 the low one) at value k. A leaf's bits run most
    # significant first from digest bit SP_FORS_HEIGHT ch (base_2b), so the half's lowest is digest bit p and the
    # others below it: in p's byte from bit 7 - p % 8 up, then in the byte before from bit 0 up.
    p = const(SP_FORS_HEIGHT * ch + SP_FORS_HEIGHT - 1 - SP_FORS_HALF * w)
    n = const(p % 8 + 1)
    v = 0
    if const(n // SP_FORS_HALF != 0):
        if const(p // SP_CELL_BITS == q):
            v = const(k * 2 ** (8 * (p // 8 % 16) + 7 - p % 8))
    else:
        if const(p // SP_CELL_BITS == q):
            v = const(k % 2 ** n * 2 ** (8 * (p // 8 % 16) + 7 - p % 8))
        if const((p // 8 - 1) // 16 == q):
            v = const(v + k // 2 ** n * 2 ** (8 * ((p // 8 - 1) % 16)))
    return acc + v


@inline
def sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch: Const, b: Const, q: Const):
    # FORS tree ch's leaf, over its hinted secret, and its nodes 1 to SP_FORS_HALF, node z's children ordered by bit
    # z - 1 of b, the leaf index's low half. Node z's address words are (z, (ch, index) >> z): the arm's constant for z,
    # ch and b, plus kp and fq[z], the high half's, which its arm pins. Returns acc with b's bits, digest cell q's.
    for z in unroll(0, SP_FORS_HALF + 1):
        a = kp + fq[z] + adrs_words(z, const(ch * 2 ** (SP_FORS_HEIGHT - z) + b // 2 ** z))
        if const(z == 0):
            th_value(c0, tf, a, sec, cur, 0, 0, 0)
        else:
            th_node(c0, tf, a, node_tail, cur, sib, cur, z, b // 2 ** (z - 1) % 2, 2 * z, 0)
    return sp_md_bits(acc, ch, 0, b, q)


@inline
def sp_fors_low2(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, acc_next, ch: Const, b: Const, q: Const):
    # `sp_fors_low` for a half across digest cells q and q + 1.
    return sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch, b, q), sp_md_bits(acc_next, ch, 0, b, q + 1)


@inline
def sp_fors_high(c0, tf, kp, node_tail, cur, sib, fq, rv, rgrid, acc, ch: Const, hb: Const, q: Const):
    # FORS tree ch's nodes from SP_FORS_HALF + 1 up, ordered by the bits of hb, the leaf index's high half, their
    # address words kp and the arm's constants. The top node writes the root, the FORS key's input value ch: the slot
    # rv[2 ch..2 ch + 2] for the first two, else the bytes 42 + 20 ch on of the key's stream. Pins fq, the high half's
    # part of the low nodes' address words, and returns acc with its bits.
    for z in unroll(0, SP_FORS_HALF + 1):
        pin = adrs_words(0, const(hb * 2 ** (SP_FORS_HALF - z)))
        fq[z] = pin
    for z in unroll(SP_FORS_HALF + 1, SP_FORS_HEIGHT + 1):
        a = kp + adrs_words(z, const(ch * 2 ** (SP_FORS_HEIGHT - z) + hb // 2 ** (z - SP_FORS_HALF)))
        bit = const(hb // 2 ** (z - 1 - SP_FORS_HALF) % 2)
        if const(z == SP_FORS_HEIGHT):
            if const(ch // 2 == 0):
                th_node(c0, tf, a, node_tail, cur, sib, rv, z, bit, 2 * ch, 0)
            else:
                th_node(c0, tf, a, node_tail, cur, sib, rgrid, z, bit, (42 + 20 * ch) // 16 - GRID_AT, (42 + 20 * ch) % 16)
        else:
            th_node(c0, tf, a, node_tail, cur, sib, cur, z, bit, 2 * z, 0)
    return sp_md_bits(acc, ch, 1, hb, q)


@inline
def sp_fors_tree(c0, tf, kp, node_tail, fw, rv, rgrid, acc, acc_next, ch: Const):
    # FORS tree ch, its leaf index's two halves dispatched in turn. The leaf's bits are digest cell acc's, the low
    # half's reaching into acc_next's for one tree a cell.
    sec = StackBuf(2)
    hint_witness(sec, "sp_fors")
    sib = StackBuf(2 * SP_FORS_HEIGHT)
    hint_witness(sib, "sp_fors_sibs")
    fq = StackBuf(SP_FORS_HALF + 1)
    hint_witness(fq, "sp_fors_q")
    cur = StackBuf(2 * SP_FORS_HEIGHT)
    if const((SP_FORS_HEIGHT * ch + SP_FORS_HEIGHT - 1) // SP_CELL_BITS == SP_FORS_HEIGHT * ch // SP_CELL_BITS):
        acc = match(log(fw[2 * ch]), range(0, SP_FORS_ARMS), lambda b: sp_fors_low(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, ch, b, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    else:
        acc, acc_next = match(log(fw[2 * ch]), range(0, SP_FORS_ARMS), lambda b: sp_fors_low2(c0, tf, kp, node_tail, sec, cur, sib, fq, acc, acc_next, ch, b, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    acc = match(log(fw[2 * ch + 1]), range(0, SP_FORS_ARMS), lambda hb: sp_fors_high(c0, tf, kp, node_tail, cur, sib, fq, rv, rgrid, acc, ch, hb, SP_FORS_HEIGHT * ch // SP_CELL_BITS))
    return acc, acc_next


@inline
def sp_digit(c0, tc, ja, grid, vals, starts, encoded, i: Const, v: Const):
    # Chain i of the encoding at its digit v. Folds v into `encoded` where the encoding's cell i // 32 holds digit i:
    # byte i // 2, its high nibble for an even i.
    wots_chain(c0, tc, ja, grid, vals, starts, i, v, SP_CHAIN_STEPS)
    return encoded + const(v * 2 ** (8 * (i // 2 % 16) + 4 * (1 - i % 2)))


def sp_layer(c0, t, kp, signed: StackBuf(2), tabs, last_lo, last_w):
    # One layer's key, its hashes' cell 1 t (P's last bytes, the layer, the tree and the key pair's first bytes) and kp
    # (the key pair's last bytes), on the slot `signed` the hash below wrote. The encoding reads it, then the
    # slot of the counter's four hinted bytes and the padding; its digits are dispatched one at a time (`sp_digit`),
    # their sum the target and their nibbles its output's; the key hashes its stream of chain ends, each walked chain's
    # last step writing its end, the stream's last cell from last_lo and last_w. Returns the key, the tree's leaf, a
    # slot.
    ctr = StackBuf(4)
    hint_witness(ctr, "sp_ctr")
    counter = byte_value(tabs, ctr[0]) + byte_value(tabs, ctr[1]) * GEN ** 8
    cs = StackBuf(2)
    cs[0] = counter + byte_value(tabs, ctr[2]) * GEN ** 16 + byte_value(tabs, ctr[3]) * GEN ** 24 + X32
    cs[1] = 0
    enc = StackBuf(2)
    keccak_row([c0, t + SP_ENC_TYPE, kp, 0, 0, 0, 0, 0, CLOSE], enc, x0=signed, x1=cs, val=1, place=0)
    grid = StackBuf(SP_LAST - GRID_AT + 1)
    grid[0] = 0
    hint_witness(grid[1:SP_LAST - GRID_AT], "sp_stream")
    grid[SP_LAST - GRID_AT] = last_lo + Y_TOWER * (last_w + GEN ** 16)
    digits = StackBuf(SP_V)
    hint_witness(digits, "sp_digits")
    starts = StackBuf(2 * SP_V)
    hint_witness(starts, "wots_chain")
    vals = StackBuf(4)
    # Each digit is g^v, its arm's v, so their product is g to their sum.
    digit_product = digits[0]
    for i in unroll(0, SP_V):
        assert log(digits[i]) < SP_CHAIN_LENGTH
        if const(i != 0):
            digit_product = digit_product * digits[i]
    assert digit_product == GEN ** SP_TARGET_SUM
    ja = StackBuf(SP_CHAIN_STEPS)
    step_words(ja, kp, SP_CHAIN_STEPS)
    encoded_lo = 0
    encoded_hi = 0
    for i in unroll(0, 32):
        encoded_lo = match(log(digits[i]), range(0, SP_CHAIN_LENGTH), lambda v: sp_digit(c0, t, ja, grid, vals, starts, encoded_lo, i, v))
    for i in unroll(32, SP_V):
        encoded_hi = match(log(digits[i]), range(0, SP_CHAIN_LENGTH), lambda v: sp_digit(c0, t, ja, grid, vals, starts, encoded_hi, i, v))
    enc[0] = encoded_lo
    enc[1] = encoded_hi
    leaf = StackBuf(2)
    states = StackBuf(KECCAK_STATE * (SP_WOTS_BLOCKS - 1))
    stream_hash(c0, t + SP_PK_TYPE, kp, vals, grid, states, leaf, SP_LAST, SP_WOTS_BLOCKS)
    return leaf


@inline
def sp_low_path(c0, t, node_tail, cur, sib, out, acc, at: Const, b: Const):
    # A lower layer's path, its 5 levels one window: node z's children ordered by bit z - 1 of b, its leaf, digest bit
    # `at` of acc's on; node z's address words (z, leaf >> z) the arm's constants. The root writes the slot out,
    # the next layer's signed value. Returns the leaf and acc with b.
    for z in unroll(1, 6):
        a = adrs_words(z, const(b // 2 ** z))
        if const(z == 5):
            th_node(c0, t, a, node_tail, cur, sib, out, z, b // 2 ** (z - 1) % 2, 0, 0)
        else:
            th_node(c0, t, a, node_tail, cur, sib, cur, z, b // 2 ** (z - 1) % 2, 2 * z, 0)
    return const(b), acc + const(b * 2 ** at)


@inline
def be_tree(v: Const):
    # BE32(v) where cell 1's high limb holds a tree's last four bytes: its bits 8 to 40.
    return const((v // 2 ** 24) % 256 * 2 ** 8 + (v // 2 ** 16) % 256 * 2 ** 16 + (v // 2 ** 8) % 256 * 2 ** 24 + v % 256 * 2 ** 32)


@inline
def top_fold(b: Const, lo: Const, n: Const):
    # The digest bits of the top leaf's bits lo to lo + n - 1, b's: top leaf bit k is the bottom tree's bit k + 5, in
    # digest byte 25 - (k + 5) // 8 at its bit (k + 5) % 8, the second digest cell's bit
    # 8 (9 - (k + 5) // 8) + (k + 5) % 8.
    f = 0
    for r in unroll(0, n):
        f = const(f + b // 2 ** r % 2 * 2 ** (8 * (9 - (lo + r + 5) // 8) + (lo + r + 5) % 8))
    return f


@inline
def sp_top_window(c0, t, node_tail, cur, sib, q, hx, dg, acc, w: Const, b: Const):
    # Window w of the top layer's path, its leaf's bits lo to lo + n - 1 b's: node z = lo + r + 1, its children ordered
    # by bit r of b. Its address words are (z, leaf >> z): the arm's constant plus, below the top window, q's cells of
    # the windows above. The top node writes the root into the digest input's cells 2 and 3. Pins the window's parts of
    # the addresses (hx) and its q cells, its part of the address words of the nodes below it. Returns acc with b.
    lo = const(7 * w)
    n = const(7 - w // 2)
    for r in unroll(0, n):
        z = const(lo + r + 1)
        a = adrs_words(z, const(b // 2 ** (r + 1)))
        for u in unroll(w + 1, SP_TOP_WINDOWS):
            a = a + q[const((u - 1) * 7 + z - 1)]
        if const(z == SP_TOP_HEIGHT):
            th_node(c0, t, a, node_tail, cur, sib, dg, z, b // 2 ** r % 2, 2, 8)
        else:
            th_node(c0, t, a, node_tail, cur, sib, cur, z, b // 2 ** r % 2, 2 * z, 0)
    v = const(b * 2 ** lo)
    pin_bottom = be_tree(const(b * 2 ** (lo + 5)))
    hx[2 + 4 * w] = pin_bottom
    pin_middle = be_tree(const(b * 2 ** lo))
    hx[3 + 4 * w] = pin_middle
    pin_hi = const((v // 2 ** 16) % 256 * 2 ** 56)
    hx[4 + 4 * w] = pin_hi
    pin_lo = const((v // 2 ** 8) % 256 + v % 256 * 2 ** 8)
    hx[5 + 4 * w] = pin_lo
    if const(w != 0):
        for z in unroll(1, lo + 1):
            pin = adrs_words(0, const(b * 2 ** (lo - z)))
            q[const((w - 1) * 7 + z - 1)] = pin
    return acc + top_fold(b, lo, n)


@inline
def verify_lean_sphincs(signer, tabs):
    # `signer` is one entry of the leanSPHINCS coverage table, written from the claim's hint (`claim_cells`).
    h = StackBuf(CLAIM_HINT)
    hint_witness(h, "sp_claim")
    rnd = StackBuf(2)
    hint_witness(rnd, "sp_rand")
    # The digest's bits no window reads: bytes 27 to 30 in K, then in the exponent byte 31, byte 21's low 6 bits, byte
    # 22's high 7 and byte 26's high 3.
    junk = StackBuf(5)
    hint_witness(junk, "sp_junk")
    # The FORS key's stream's last cell: its low limb and the last root's last six bytes; then each layer's key's: its
    # low limb and the last value's last two bytes.
    edges = StackBuf(8)
    hint_witness(edges, "sp_edges")
    # The hint's 32-bit words h[0..6], rnd[1] and junk[0], each the second cell of a slot (`range_row`); the rest in K.
    for k in unroll(3, CLAIM_HINT // 2):
        assert_in_k(h[2 * k], h[2 * k + 1])
    assert_in_k(h[CLAIM_HINT - 1], edges[0])
    for k in unroll(0, 3):
        assert_in_k(edges[2 * k + 1], edges[2 * k + 2])
    assert_in_k(edges[7], edges[7])
    first = [0, h[0]]
    lone = [0, junk[0]]
    # `range_row`, its message cell 5 also zero below byte 82: x^16 edges[1] for edges[1] in K is edges[1] below 2^48.
    spare = StackBuf(2)
    keccak_row([0, 0, Y_TOWER * edges[3], 0, 0, GEN ** 16 * edges[1], 0, 0, 0], spare, x0=h[0:2], x1=h[1:3], val=1, place=0)
    range_row(h, 2, h, 3, Y_TOWER * edges[5])
    range_row(h, 4, first, 0, Y_TOWER * edges[7])
    range_row(rnd, 0, lone, 0, 0)
    assert log(junk[1]) < 256
    assert log(junk[2]) < 64
    assert log(junk[3]) < 128
    assert log(junk[4]) < 8

    dg = StackBuf(KECCAK_STATE)
    dg[4] = SP_FRAME
    dg[8] = CLOSE
    c0 = claim_cells(signer, h, rnd[1], dg, SP_FRAME0, 1)
    # H_msg's 32 bytes, the output's first two cells.
    d = StackBuf(2)
    keccak_row([rnd[0], dg[1], dg[2], dg[3], dg[4], dg[5], dg[6], dg[7], dg[8]], d, two=1)
    node_tail = node_tail_run()

    # The index's parts (`sp_top_window`): the bottom and middle leaves, then per top window its part of the bottom
    # tree's and the middle tree's big-endian bytes and of the top key pair's, pinned by its arm. Its windows in the
    # exponent: the bottom leaf, the middle leaf, then the top leaf's.
    hx = StackBuf(SP_INDEX_PARTS)
    hint_witness(hx, "sp_index")
    wins = StackBuf(5)
    hint_witness(wins, "sp_index_windows")
    assert log(wins[0]) < 32
    assert log(wins[1]) < 32
    assert log(wins[2]) < 128
    assert log(wins[3]) < 128
    assert log(wins[4]) < 64
    # Each layer's hashes' cell 1: P's last bytes, the layer, the tree, a type added per hash, and the key pair's first
    # bytes; and its key pair's last bytes. The bottom tree is the index from bit 5, the middle one the top leaf.
    tree0 = hx[2] + hx[6] + hx[10] + X32 * hx[1]
    t0 = h[4] + Y_TOWER * tree0
    kp0 = GEN ** 8 * hx[0]
    t1 = h[4] + 2 ** 32 + Y_TOWER * (hx[3] + hx[7] + hx[11])
    kp1 = GEN ** 8 * hx[1]
    t2 = h[4] + 2 ** 33 + Y_TOWER * (hx[4] + hx[8] + hx[12])
    kp2 = hx[5] + hx[9] + hx[13]

    # FORS: each tree from its leaf to its root, the roots the FORS key's input, then its three rows.
    fw = StackBuf(2 * SP_FORS_TREES)
    hint_witness(fw, "sp_fors_windows")
    for i in unroll(0, 2 * SP_FORS_TREES):
        assert log(fw[i]) < SP_FORS_ARMS
    rv = StackBuf(4)
    rgrid = StackBuf(SP_ROOTS_LAST - GRID_AT + 1)
    rgrid[0] = 0
    hint_witness(rgrid[1:SP_ROOTS_LAST - GRID_AT], "sp_roots")
    rgrid[SP_ROOTS_LAST - GRID_AT] = edges[0] + Y_TOWER * (edges[1] + GEN ** 48)
    tf = t0 + SP_FORS_TYPE
    acc0 = 0
    acc1 = 0
    for ch in unroll(0, SP_FORS_TREES):
        if const(SP_FORS_HEIGHT * ch // SP_CELL_BITS == 0):
            acc0, acc1 = sp_fors_tree(c0, tf, kp0, node_tail, fw, rv, rgrid, acc0, acc1, ch)
        if const(SP_FORS_HEIGHT * ch // SP_CELL_BITS == 1):
            acc1, none = sp_fors_tree(c0, tf, kp0, node_tail, fw, rv, rgrid, acc1, 0, ch)
    signed0 = StackBuf(2)
    rstates = StackBuf(KECCAK_STATE * 2)
    stream_hash(c0, t0 + SP_ROOTS_TYPE, kp0, rv, rgrid, rstates, signed0, SP_ROOTS_LAST, 3)

    # The hypertree, bottom up: each layer's key signs what the layer below wrote (`sp_layer`), then its path over the
    # hinted siblings, from the key's leaf. The bottom leaf is digest byte 26's low 5 bits, the middle one byte 25's.
    sib0 = StackBuf(10)
    hint_witness(sib0, "sp_sibs")
    cur0 = StackBuf(10)
    leaf0 = sp_layer(c0, t0, kp0, signed0, tabs, edges[2], edges[3])
    cur0[0] = leaf0[0]
    cur0[1] = leaf0[1]
    signed1 = StackBuf(2)
    hx[0], acc1 = match(log(wins[0]), range(0, 32), lambda b: sp_low_path(c0, t0 + SP_TREE_TYPE, node_tail, cur0, sib0, signed1, acc1, 80, b))
    sib1 = StackBuf(10)
    hint_witness(sib1, "sp_sibs")
    cur1 = StackBuf(10)
    leaf1 = sp_layer(c0, t1, kp1, signed1, tabs, edges[4], edges[5])
    cur1[0] = leaf1[0]
    cur1[1] = leaf1[1]
    signed2 = StackBuf(2)
    hx[1], acc1 = match(log(wins[1]), range(0, 32), lambda b: sp_low_path(c0, t1 + SP_TREE_TYPE, node_tail, cur1, sib1, signed2, acc1, 72, b))
    sib2 = StackBuf(2 * SP_TOP_HEIGHT)
    hint_witness(sib2, "sp_sibs")
    cur2 = StackBuf(2 * SP_TOP_HEIGHT)
    leaf2 = sp_layer(c0, t2, kp2, signed2, tabs, edges[6], edges[7])
    cur2[0] = leaf2[0]
    cur2[1] = leaf2[1]
    # The top windows' parts of the address words below them: window u's for nodes 1 to 7 u, from 7 (u - 1). The top
    # tree is 0 and its nodes' key pair 0.
    q = StackBuf(SP_TOP_Q)
    hint_witness(q, "sp_top_q")
    tt2 = h[4] + 2 ** 33 + SP_TREE_TYPE
    acc1 = match(log(wins[2]), range(0, 128), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 0, b))
    acc1 = match(log(wins[3]), range(0, 128), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 1, b))
    acc1 = match(log(wins[4]), range(0, 64), lambda b: sp_top_window(c0, tt2, node_tail, cur2, sib2, q, hx, dg, acc1, 2, b))

    # The digest: what the windows spell, and the bits no window reads.
    d[0] = acc0
    d[1] = acc1 + tabs[junk[2]] * 2 ** 40 + tabs[junk[3]] * 2 ** 49 + Y_TOWER * (tabs[junk[4]] * 2 ** 21 + junk[0] * 2 ** 24 + tabs[junk[1]] * 2 ** 56)
    return


# ========================== statements and the claim lists ==========================


def statement_digest(iv_0, iv_1, xd_0, xd_1, sd_0, sd_1, da_0, da_1, defer):
    # A node's statement, hashed to the two words the VM publishes, over the
    # proving environment's Fiat-Shamir IV (the proof system's version and this
    # bytecode), the leanXMSS and leanSPHINCS claim-list digests, its DA digest (zeros
    # without a root), and the DEFER_STMT_CELLS deferred-claim cells. A
    # parent rebuilds a child's statement with this same call, over list digests it
    # re-absorbed itself, which forces the child to be a proof of THIS bytecode over
    # claims read out of the parent's own tables.
    #
    # The preimage is fixed-length, so a plain hash beats the Fiat-Shamir chain.
    # A header value is a digest half, one cell. A deferred word is a full field element,
    # its 24 bytes: two fill three cells (`pack_pair`).
    cells = StackBuf(STMT_CELLS)
    cells[0] = iv_0  # the STMT_HEADER header cells
    cells[1] = iv_1
    cells[2] = xd_0
    cells[3] = xd_1
    cells[4] = sd_0
    cells[5] = sd_1
    cells[6] = da_0
    cells[7] = da_1
    for p in unroll(0, STMT_PAIRS):
        pack_pair(cells, STMT_DEFER_OFF + 3 * p, defer[GEN ** (2 * p)], defer[GEN ** (2 * p + 1)])
    if const(DEFER_STMT_CELLS % 2 == 1):
        pack_last(cells, STMT_DEFER_OFF + 3 * STMT_PAIRS, defer[GEN ** (DEFER_STMT_CELLS - 1)])
    st = StackBuf(2)
    keccak_cells(cells, st)
    return st[0], st[1]


@inline
def pack_pair(out, at: Const, s, t):
    # Two words as the three cells their 48 bytes fill, (s0, s1) (s2, t0) (t1, t2). s's top
    # limb (as `top_limb` hints it) and t's low one are hinted in K; the first cell is s less its top limb, the last
    # t less its low limb over Y, each a KECCAK cell, whose zero top limb binds the hint.
    s_top = StackBuf(1)
    hint_limbs(s_top, s * Y_TOWER)
    t_lo = StackBuf(1)
    hint_limbs(t_lo, t)
    out[at] = s + Y_SQ * s_top[0]
    out[at + 1] = pack64x2(s_top[0], t_lo[0])
    out[at + 2] = (t + t_lo[0]) * Y_INV
    return


@inline
def pack_last(out, at: Const, s):
    # One word as the two cells its 24 bytes fill, then zeros: (s0, s1) (s2, 0).
    s_top = top_limb(s)
    out[at] = s + Y_SQ * s_top
    out[at + 1] = s_top
    return


# A declared claim list is hashed CLAIM_GROUP claims a loop frame: a claim is 80 bytes
# in five cells, so a group is 85 cells, five block pairs. The sponge state is carried between
# frames through a heap chain, KECCAK_STATE cells a record, from the zero state: record j
# holds the state frame j - 1 left. Only the claims after the last whole group depend on
# the length: a `match` on their count.


@inline
def zero_state(chain):
    for k in unroll(0, KECCAK_STATE):
        chain[GEN ** k] = 0
    return


def list_split(n_g):
    # A list of n claims as (g^bigs, g^groups, g^rest), n = CLAIM_BIG * bigs +
    # CLAIM_GROUP * groups + rest with groups < BIG_GROUPS. The range checks and the
    # product identity leave that split the only solution.
    split = StackBuf(3)
    hint_witness(split, "signers_split")
    bigs = split[0]
    groups = split[1]
    rest = split[2]
    assert log(rest) < CLAIM_GROUP
    assert log(groups) < BIG_GROUPS
    assert_gpow(bigs)
    # Every exponent is small and nonnegative, so this is an identity over the
    # integers: CLAIM_BIG * bigs + CLAIM_GROUP * groups + rest == n.
    assert bigs ** CLAIM_BIG * groups ** CLAIM_GROUP * rest == n_g
    return bigs, groups, rest


def claim_list_digest(entries_ptr, n_g):
    # The hash of one scheme's declared claims, CLAIM_CELLS cells a claim. An empty list
    # hashes the empty string, and the padding binds the length.
    digest = StackBuf(2)
    if n_g == 1:
        keccak([0, 0], [0, 0], digest, len=0)
    else:
        bigs, groups, rest = list_split(n_g)
        d0, d1 = claim_list_chain(entries_ptr, n_g, bigs, groups, rest)
        digest[0] = d0
        digest[1] = d1
    # n_g a g-power below the memory size: the bound of the claims' cells written above. claim_list_chain checks it
    # too, for its own contract; this one bounds this function's, which the core route checks on its body alone.
    assert_gpow(n_g)
    return digest[0], digest[1]


@inline
def claim_frame(blk, n: Const, st):
    # n claims hinted into blk, hashed on from st's record into the next one.
    for j in unroll(0, n):
        hint_witness(blk[CLAIM_CELLS * j:CLAIM_CELLS * j + CLAIM_CELLS], "claims")
    nxt = st * GEN ** KECCAK_STATE
    keccak_cells(blk[0:CLAIM_CELLS * n], nxt[0:KECCAK_STATE], state=st[0:KECCAK_STATE], final=0)
    return


def claim_list_chain(entries_ptr, n_g, bigs, groups, rest):
    # A non-empty list's hash, in a function of its own so that its buffer precedes its first call.
    chain = HeapBuf((bigs * groups * GEN) ** KECCAK_STATE)
    zero_state(chain)
    for xq in mul_range(1, bigs):
        claim_frame(entries_ptr * xq ** (CLAIM_CELLS * CLAIM_BIG), CLAIM_BIG, chain * xq ** KECCAK_STATE)
    mid = chain * bigs ** KECCAK_STATE
    mid_entries = entries_ptr * bigs ** (CLAIM_CELLS * CLAIM_BIG)
    for xq in mul_range(1, groups):
        claim_frame(mid_entries * xq ** (CLAIM_CELLS * CLAIM_GROUP), CLAIM_GROUP, mid * xq ** KECCAK_STATE)
    d0, d1 = claim_list_tail(mid * groups ** KECCAK_STATE, mid_entries * groups ** (CLAIM_CELLS * CLAIM_GROUP), rest)
    # list_split's split checked again here, where the claims' cells are written: bigs, groups and
    # rest g-powers below the memory size, and its identity, so those cells tile [0, n).
    assert_gpow(bigs)
    assert_gpow(groups)
    assert_gpow(rest)
    assert bigs ** CLAIM_BIG * groups ** CLAIM_GROUP * rest == n_g
    # n_g a g-power below the memory size: the bound of the claims' cells written above.
    assert_gpow(n_g)
    return d0, d1


def claim_list_tail(state, blk, rest):
    # The last block's hash: the dispatch on the rest, at the top of a body.
    d0, d1 = match(log(rest), range(0, CLAIM_GROUP), lambda k: claim_list_last(state, blk, k))
    return d0, d1


def claim_list_last(state, blk, k: Const):
    digest = StackBuf(2)
    if const(k == 0):
        keccak_cells([0], digest, state=state[0:KECCAK_STATE], len=0)
    else:
        for j in unroll(0, k):
            hint_witness(blk[CLAIM_CELLS * j:CLAIM_CELLS * j + CLAIM_CELLS], "claims")
        keccak_cells(blk[0:CLAIM_CELLS * k], digest, state=state[0:KECCAK_STATE])
    return digest[0], digest[1]


@inline
def child_claims(entries_ptr, region, marks, last_g, blk, n: Const):
    # n of a child's claims, each read at a hinted index into THIS node's table and
    # marked in the coverage table. The index is an offset into the scheme's region
    # (`region`, the coverage table from the scheme's origin) and bounded by that
    # region's size, last_g * GEN, so a child's claim can only ever land on a slot of
    # its own scheme. The bound so written is its own range-check target, last_g.
    for j in unroll(0, n):
        off_hint = hint_witness("child_claim_index")
        assert log(off_hint) < log(last_g * GEN)  # precondition as in the raw loops
        region[off_hint] = marks * (GEN ** j)
        entry = entries_ptr * (off_hint ** CLAIM_CELLS)
        for c in unroll(0, CLAIM_CELLS):
            blk[CLAIM_CELLS * j + c] = entry[GEN ** c]
    return


def child_claim_list_digest(entries_ptr, region, base, limit_g, n_g):
    # The hash of one of a child's declared claim lists, over the same cells the child
    # hashed (`claim_list_digest`), so the digest it rebuilds is the one the
    # child's statement carries. The coverage marks lie in [base, base + n): the claims'
    # running count, or `base` alone along a strictly increasing gap walk.
    # A list whose slots strictly increase (no duplicate slot among them) takes the
    # cheaper walk; either walk is sound on its own, so the choice is the prover's.
    digest = StackBuf(2)
    if n_g == 1:
        keccak([0, 0], [0, 0], digest, len=0)
    else:
        bigs, groups, rest = list_split(n_g)
        mono = hint_witness("child_mono")
        if mono == GEN:
            d0, d1 = child_claim_list_mono(entries_ptr, region, base, limit_g, bigs, groups, rest)
            digest[0] = d0
            digest[1] = d1
        else:
            d0, d1 = child_claim_list_any(entries_ptr, region, base, limit_g, bigs, groups, rest)
            digest[0] = d0
            digest[1] = d1
    return digest[0], digest[1]


@inline
def any_frame(entries_ptr, region, marks, last_g, blk, n: Const, st):
    # n of a child's claims into blk (`child_claims`), hashed on from st's record into the next one.
    child_claims(entries_ptr, region, marks, last_g, blk, n)
    nxt = st * GEN ** KECCAK_STATE
    keccak_cells(blk, nxt[0:KECCAK_STATE], state=st[0:KECCAK_STATE], final=0)
    return


def child_claim_list_any(entries_ptr, region, base, limit_g, bigs, groups, rest):
    last_g = limit_g / GEN
    chain = HeapBuf((bigs * groups * GEN) ** KECCAK_STATE)
    zero_state(chain)
    for xq in mul_range(1, bigs):
        blk = StackBuf(CLAIM_CELLS * CLAIM_BIG)
        any_frame(entries_ptr, region, base * xq ** CLAIM_BIG, last_g, blk, CLAIM_BIG, chain * xq ** KECCAK_STATE)
    mid = chain * bigs ** KECCAK_STATE
    mid_base = base * bigs ** CLAIM_BIG
    for xq in mul_range(1, groups):
        blk = StackBuf(CLAIM_CELLS * CLAIM_GROUP)
        any_frame(entries_ptr, region, mid_base * xq ** CLAIM_GROUP, last_g, blk, CLAIM_GROUP, mid * xq ** KECCAK_STATE)
    last = mid * groups ** KECCAK_STATE
    d0, d1 = match(log(rest), range(0, CLAIM_GROUP), lambda k: child_claim_list_last(last, entries_ptr, region, mid_base * groups ** CLAIM_GROUP, last_g, k))
    # list_split's bounds on bigs and groups, checked again here, where their exponents are formed.
    assert_gpow(bigs)
    assert_gpow(groups)
    return d0, d1


@inline
def child_claims_mono(cov, ent, mark, blk, out, n: Const):
    # n of a child's claims at strictly increasing offsets into THIS node's table: each
    # hinted gap g^e, e >= 0 by the DEREF through it, moves the offset on by e + 1.
    # cov and ent are the coverage slot and the table entry the next claim takes at
    # gap zero; out receives them for the claim after the last. Every claim of the list
    # writes the same mark, its first count: the walk cannot revisit a slot, and any
    # other writer's value differs, so a slot written twice still conflicts.
    for j in unroll(0, n):
        gap = hint_witness("child_claim_gap")
        assert_gpow(gap)
        cov = cov * gap
        ent = ent * gap ** CLAIM_CELLS
        cov[GEN ** j] = mark
        for c in unroll(0, CLAIM_CELLS):
            blk[CLAIM_CELLS * j + c] = ent[GEN ** (CLAIM_CELLS * j + c)]
    out[0] = cov * GEN ** n
    out[1] = ent * GEN ** (CLAIM_CELLS * n)
    return


@inline
def mono_frame(rec, mark, blk, n: Const):
    # n claims of the walk from rec's slot and entry into blk (`child_claims_mono`), hashed on from rec's state into the
    # next record, which takes the walk's next slot and entry.
    walk = StackBuf(2)
    child_claims_mono(rec[GEN ** KECCAK_STATE], rec[GEN ** (KECCAK_STATE + 1)], mark, blk, walk, n)
    nxt = rec * GEN ** MONO_REC
    nxt[GEN ** KECCAK_STATE] = walk[0]
    nxt[GEN ** (KECCAK_STATE + 1)] = walk[1]
    keccak_cells(blk, nxt[0:KECCAK_STATE], state=rec[0:KECCAK_STATE], final=0)
    return


def child_claim_list_mono(entries_ptr, region, base, limit_g, bigs, groups, rest):
    # The walk of a list at strictly increasing offsets o_j = e_0 + ... + e_j + j, every
    # e_j in [0, 2^h): its first offset is at least zero, and the count of claims, a
    # memory address (`assert_gpow`, below 2^30), keeps the sum below 2^60, short
    # of wrapping, so bounding its last offset below the region's size
    # (child_claim_list_mono_last) bounds them all. A record carries the sponge state,
    # then the walk's coverage slot and table entry.
    chain = HeapBuf((bigs * groups * GEN) ** MONO_REC)
    zero_state(chain)
    chain[GEN ** KECCAK_STATE] = region
    chain[GEN ** (KECCAK_STATE + 1)] = entries_ptr
    for xq in mul_range(1, bigs):
        blk = StackBuf(CLAIM_CELLS * CLAIM_BIG)
        mono_frame(chain * xq ** MONO_REC, base, blk, CLAIM_BIG)
    mid = chain * bigs ** MONO_REC
    for xq in mul_range(1, groups):
        blk = StackBuf(CLAIM_CELLS * CLAIM_GROUP)
        mono_frame(mid * xq ** MONO_REC, base, blk, CLAIM_GROUP)
    last = mid * groups ** MONO_REC
    d0, d1 = match(log(rest), range(0, CLAIM_GROUP), lambda k: child_claim_list_mono_last(last, region, base, limit_g, k))
    # list_split's bounds on bigs and groups, checked again here, where their exponents are formed.
    assert_gpow(bigs)
    assert_gpow(groups)
    return d0, d1


def child_claim_list_mono_last(rec, region, mark, limit_g, k: Const):
    # The claims after the last frame, the walk from rec's slot and entry.
    digest = StackBuf(2)
    if const(k == 0):
        keccak_cells([0], digest, state=rec[0:KECCAK_STATE], len=0)
        cov_end = rec[GEN ** KECCAK_STATE]
    else:
        blk = StackBuf(CLAIM_CELLS * CLAIM_GROUP)
        walk = StackBuf(2)
        child_claims_mono(rec[GEN ** KECCAK_STATE], rec[GEN ** (KECCAK_STATE + 1)], mark, blk, walk, k)
        keccak_cells(blk[0:CLAIM_CELLS * k], digest, state=rec[0:KECCAK_STATE])
        cov_end = walk[0]
    # The offset after the last claim is at most the region's size.
    assert log(cov_end / region) < log(limit_g * GEN)
    return digest[0], digest[1]


def child_claim_list_last(state, entries_ptr, region, marks, last_g, k: Const):
    digest = StackBuf(2)
    if const(k == 0):
        keccak_cells([0], digest, state=state[0:KECCAK_STATE], len=0)
    else:
        blk = StackBuf(CLAIM_CELLS * CLAIM_GROUP)
        child_claims(entries_ptr, region, marks, last_g, blk, k)
        keccak_cells(blk[0:CLAIM_CELLS * k], digest, state=state[0:KECCAK_STATE])
    return digest[0], digest[1]



# ================================ LeanDA ===============================
# Hash the encoded rows and build the membership vector from the challenge, then check
# their inner products. The external verifier derives the challenge from the root;
# recursion preserves both.


def da_verify(tabs):
    # Returns the commitment H(tree root, n), two cells, and the membership challenge, one.
    # The matrix always has DA_MAX_ROWS rows: a padding row's root is a constant, which
    # the gap loop writes without hashing anything.
    n_blob_g = hint_witness("da_n_blobs")
    gap_g = da_padding(n_blob_g)

    # The challenge, hashed below as its three lanes and a zero one.
    z = hint_witness("da_challenge")
    zs, top_leaves, cell_factors, offsets = da_vector(z)

    weights = da_weights(top_leaves, cell_factors, zs, offsets)

    roots = HeapBuf(GEN ** (4 * DA_MAX_ROWS))
    for xi in mul_range(1, n_blob_g):
        b0, b1 = da_verify_blob(weights)
        slot = roots * (xi ** 2)
        slot[1] = b0
        slot[GEN] = b1
    da_pad(roots, n_blob_g, gap_g)
    r0, r1 = da_levels(roots, DA_MAX_ROWS, DA_LOG_MAX_ROWS)
    commitment = StackBuf(2)
    # The count n's bits, the window table's entry: n <= DA_MAX_ROWS (`da_padding`).
    keccak([r0, r1], [tabs[n_blob_g], 0], commitment)
    return commitment[0], commitment[1], z


def da_weights(top_leaves, cell_factors, zs, offsets):
    # Column h's weights, once for every blob: the tree inside a cell expanded from the
    # column's leaf of the tree above, its factors shifted by the column's offsets. Unrolled,
    # so each pointer is into a callee's frame placed by this function.
    weights = HeapBuf(DA_CELLS)
    for h in unroll(0, DA_CELLS):
        weights[GEN ** h] = da_expand(top_leaves[GEN ** h], cell_factors, zs, offsets * GEN ** (LOG_CELL_SYMBOLS * h), LOG_CELL_SYMBOLS - 1, LOG_CELL_SYMBOLS)
    return weights


def da_pad(roots, n_blob_g, gap_g):
    # The padding rows' roots, past the n blobs' own.
    for xd in mul_range(1, gap_g):
        pad = roots * (n_blob_g ** 2) * (xd ** 2)
        pad[1] = DA_PAD_BLOB_0
        pad[GEN] = DA_PAD_BLOB_1
    return


def da_padding(n_blob_g):
    # g^(DA_MAX_ROWS - n) padding rows, for n_blob_g = g^n with 1 <= n <= DA_MAX_ROWS.
    assert n_blob_g != 1
    assert log(n_blob_g) < DA_MAX_ROWS + 1
    return GEN ** DA_MAX_ROWS / n_blob_g


def da_verify_blob(weights):
    # One blob, cell by cell: cell log(xb)'s digest is leaf log(xb) of the blob's tree, and
    # its inner product with the column's weights joins the running sum. Returns the blob's
    # root. Its region: its tree, then its running sum, a fresh write-once cell per column.
    base = HeapBuf(DA_REGION)
    base[GEN ** DA_SUM] = 0
    for xb in mul_range(1, GEN ** DA_CELLS):
        d0, d1, s = da_verify_cell(weights[xb])
        chain = base * xb
        chain[GEN ** (DA_SUM + 1)] = chain[GEN ** DA_SUM] + s
        leaf = base * (xb * xb)
        leaf[1] = d0
        leaf[GEN] = d1
    assert base[GEN ** (DA_SUM + DA_CELLS)] == 0
    b0, b1 = da_levels(base, DA_CELLS, DA_BLOCK_BITS)
    return b0, b1


def da_verify_cell(lvals):
    # A symbol is a word of E whose top limb is zero, 16 bytes, so the hash and the inner product read the hinted cell
    # as is: the hash pins its top limb.
    sym = StackBuf(DA_CELL)
    hint_witness(sym, "da_symbols")
    s = 0
    for e in unroll(0, DA_CELL):
        s = s + lvals[GEN ** e] * sym[e]
    st = StackBuf(2)
    keccak_cells(sym, st)
    return st[0], st[1], s


def da_levels(tree, n: Const, log_n: Const):
    # The internal levels of a Merkle tree whose leaves already sit at level 0 of
    # `tree` (2 cells a node, level lvl at 4n - 4n//2**lvl). Returns the root pair.
    for lvl in unroll(0, log_n):
        for xp in mul_range(1, GEN ** (n // 2 ** (lvl + 1))):
            a = tree * (GEN ** (4 * n - 4 * n // 2 ** lvl)) * (xp ** 4)
            b = tree * (GEN ** (4 * n - 4 * n // 2 ** (lvl + 1))) * (xp * xp)
            keccak(a[0:2], a[2:4], b[0:2])
    return tree[GEN ** (4 * n - 4)], tree[GEN ** (4 * n - 3)]


def da_vector(z):
    # L(x) = prod_(j < LOG_BLOB_SYMBOLS) (1 + z_j Vhat_j(x)), z_j = z^(2^j), as a binary tree over
    # x's bits from the top down: factor j depends only on the bits from j up, so a node
    # is its parent times one factor. The tree over the cell index runs once; each column
    # expands the tree inside a cell from its leaf, its factors shifted by the cell
    # index's part of each Vhat_j (da_column_offsets).
    zs = HeapBuf(DA_LOG_M)
    zj = z
    for j in unroll(0, LOG_BLOB_SYMBOLS):
        zs[GEN ** j] = zj
        zj = zj * zj
    zs[GEN ** LOG_BLOB_SYMBOLS] = 0  # the top bit splits without a factor: the degree bound
    above_top = HeapBuf(DA_LOG_M)  # nothing sits above the tree over the cell index
    for j in unroll(LOG_CELL_SYMBOLS, DA_LOG_M):
        above_top[GEN ** j] = 0
    top_factors = da_factors(zs, LOG_BLOB_SYMBOLS, DA_BLOCK_BITS, 0)
    top_leaves = da_expand(1, top_factors, zs, above_top, LOG_BLOB_SYMBOLS, DA_BLOCK_BITS)
    cell_factors = da_factors(zs, LOG_CELL_SYMBOLS - 1, LOG_CELL_SYMBOLS, DA_CELLS)
    offsets = da_column_offsets(zs)
    return zs, top_leaves, cell_factors, offsets


def da_factors(zs, top: Const, depth: Const, at: Const):
    # 1 + z_j Vhat_j(x) for each parent node n of a product tree over bits top, top - 1, ...,
    # in heap order: j the bit n splits and x the point its path's bits make, DA_VHAT[at + n].
    factors = HeapBuf(DA_CELL)  # the deepest tree's parents, the one inside a cell
    for d in unroll(0, depth):
        z = zs[GEN ** (top - d)]
        for y in unroll(0, 2 ** d):
            factors[GEN ** (2 ** d + y)] = z * DA_VHAT[at + 2 ** d + y] + 1
    return factors


def da_expand(root, factors, zs, shifts, top: Const, depth: Const):
    # The product tree below `root` over bits top, top - 1, ..., in heap order: node n's
    # children 2n and 2n + 1 are n times its factor at the two values of the bit j it
    # splits, factors[n] + shifts[j] and that plus z_j. Returns a pointer to its leaves.
    nodes = StackBuf(2 * DA_CELL)  # the deepest tree's, the one inside a cell
    nodes[1] = root
    for d in unroll(0, depth):
        z = zs[GEN ** (top - d)]
        shift = shifts[GEN ** (top - d)]
        for y in unroll(0, 2 ** d):
            nodes[2 ** (d + 1) + 2 * y] = nodes[2 ** d + y] * (factors[GEN ** (2 ** d + y)] + shift)
            nodes[2 ** (d + 1) + 2 * y + 1] = nodes[2 ** (d + 1) + 2 * y] + nodes[2 ** d + y] * z
    leaves = addr(nodes)
    return leaves * GEN ** (2 ** depth)


def da_column_offsets(zs):
    # offsets[LOG_CELL_SYMBOLS * h + j] = z_j Vhat_j at the cell index h's bits, for each factor
    # j inside a cell: zero at h = 0, then one doubling per bit of h.
    offsets = HeapBuf(LOG_CELL_SYMBOLS * DA_CELLS)
    for j in unroll(0, LOG_CELL_SYMBOLS):
        offsets[GEN ** j] = 0
    for b in unroll(0, DA_BLOCK_BITS):
        steps = HeapBuf(LOG_CELL_SYMBOLS)
        for j in unroll(0, LOG_CELL_SYMBOLS):
            steps[GEN ** j] = zs[GEN ** j] * DA_VHAT_COLUMN[LOG_CELL_SYMBOLS * b + j]
        for xh in mul_range(1, GEN ** (2 ** b)):
            src = offsets * xh ** LOG_CELL_SYMBOLS
            dst = src * GEN ** (LOG_CELL_SYMBOLS * 2 ** b)
            for j in unroll(0, LOG_CELL_SYMBOLS):
                dst[GEN ** j] = src[GEN ** j] + steps[GEN ** j]
    return offsets


