//! The shapes of the prover's data-parallel kernels, run in order on the calling thread.
//!
//! The original leanVM hands these tasks to a pool of threads, through raw pointers into the buffers that they fill.
//! Here a task is an `FnMut` closure, called for `0..n` in turn, so it can borrow what it writes and nothing is unsafe.
//! Every kernel gives each task its own output and combines partial results in any order, so the results are the same.

#![forbid(unsafe_code)]

/// `f(start, end)` over ranges that tile `0..n_tasks`: here, one range.
pub fn for_each_chunk(n_tasks: usize, mut f: impl FnMut(usize, usize)) {
    if n_tasks > 0 {
        f(0, n_tasks);
    }
}

/// `f(i)` for every `i` in `0..n_tasks`.
pub fn for_each(n_tasks: usize, mut f: impl FnMut(usize)) {
    for i in 0..n_tasks {
        f(i);
    }
}

/// `f(i, chunk)` for every chunk `i` of `data`; the last may be shorter.
pub fn chunks_mut<T>(data: &mut [T], chunk: usize, mut f: impl FnMut(usize, &mut [T])) {
    for (i, part) in data.chunks_mut(chunk).enumerate() {
        f(i, part);
    }
}

/// [`map_reduce_with_state`] over the chunks of `N` buffers: task `i` gets chunk `i` of each, so a kernel writing
/// several tables takes its slices of all of them.
///
/// Buffer `k` is cut into chunks of `widths[k]`, the last shorter. There are as many tasks as the buffer with the most
/// chunks has, and a buffer with fewer gives an empty slice to the tasks past its end.
pub fn map_reduce_chunks_mut<T, const N: usize, S, A>(
    bufs: [&mut [T]; N],
    widths: [usize; N],
    init_state: impl FnOnce() -> S,
    init_acc: impl FnOnce() -> A,
    mut fold: impl FnMut(&mut S, &mut A, usize, [&mut [T]; N]),
) -> A {
    let (mut state, mut acc) = (init_state(), init_acc());
    let mut rest = bufs;
    let mut i = 0;
    while rest.iter().any(|buf| !buf.is_empty()) {
        let mut k = 0;
        let chunks = rest.each_mut().map(|buf| {
            let whole = std::mem::take(buf);
            let mid = widths[k].min(whole.len());
            let (chunk, after) = whole.split_at_mut(mid);
            k += 1;
            *buf = after;
            chunk
        });
        fold(&mut state, &mut acc, i, chunks);
        i += 1;
    }
    acc
}

/// `f(i, slot)` for every element of `data`.
pub fn for_each_mut<T>(data: &mut [T], mut f: impl FnMut(usize, &mut T)) {
    for (i, slot) in data.iter_mut().enumerate() {
        f(i, slot);
    }
}

/// `dst[i] = build(i)` for every element of `dst`.
pub fn fill<T>(dst: &mut [T], mut build: impl FnMut(usize) -> T) {
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = build(i);
    }
}

/// `f(i)` for every `i` in `0..n_tasks`, collected.
pub fn map_collect<T>(n_tasks: usize, f: impl FnMut(usize) -> T) -> Vec<T> {
    (0..n_tasks).map(f).collect()
}

/// `map(i)` over `0..n_tasks`, combined by `reduce`, which is associative and commutative with `identity()` neutral.
pub fn map_reduce<T>(
    n_tasks: usize,
    identity: impl FnOnce() -> T,
    mut map: impl FnMut(usize) -> T,
    mut reduce: impl FnMut(T, T) -> T,
) -> T {
    let mut acc = identity();
    for i in 0..n_tasks {
        acc = reduce(acc, map(i));
    }
    acc
}

/// An accumulator built by `init`, into which `fold` takes every index of `0..n_tasks`.
pub fn fold_reduce<A>(n_tasks: usize, init: impl FnOnce() -> A, mut fold: impl FnMut(&mut A, usize)) -> A {
    let mut acc = init();
    for i in 0..n_tasks {
        fold(&mut acc, i);
    }
    acc
}

/// [`fold_reduce`] with scratch space beside the accumulator, which the tasks reuse.
pub fn map_reduce_with_state<S, A>(
    n_tasks: usize,
    init_state: impl FnOnce() -> S,
    init_acc: impl FnOnce() -> A,
    mut fold: impl FnMut(&mut S, &mut A, usize),
) -> A {
    let (mut state, mut acc) = (init_state(), init_acc());
    for i in 0..n_tasks {
        fold(&mut state, &mut acc, i);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Buffers of different lengths and widths: every task gets its chunk of each, short or empty past the end.
    #[test]
    fn chunks_of_several_buffers() {
        let (mut a, mut b) = ([0u32; 10], [0u32; 3]);
        let sizes = map_reduce_chunks_mut(
            [&mut a, &mut b],
            [4, 2],
            || (),
            Vec::new,
            |(), sizes, i, [x, y]| {
                x.fill(i as u32 + 1);
                y.fill(i as u32 + 1);
                sizes.push((x.len(), y.len()));
            },
        );
        assert_eq!(sizes, [(4, 2), (4, 1), (2, 0)]);
        assert_eq!(a, [1, 1, 1, 1, 2, 2, 2, 2, 3, 3]);
        assert_eq!(b, [1, 1, 2]);
    }

    #[test]
    fn reductions() {
        assert_eq!(map_reduce(5, || 0, |i| i, |a, b| a + b), 10);
        assert_eq!(map_reduce(0, || 7, |i| i, |a, b| a + b), 7);
        assert_eq!(fold_reduce(4, Vec::new, |acc, i| acc.push(i)), [0, 1, 2, 3]);
        assert_eq!(map_collect(3, |i| i * i), [0, 1, 4]);
        let mut ranges = Vec::new();
        for_each_chunk(0, |start, end| ranges.push((start, end)));
        for_each_chunk(6, |start, end| ranges.push((start, end)));
        assert_eq!(ranges, [(0, 6)]);
    }
}
