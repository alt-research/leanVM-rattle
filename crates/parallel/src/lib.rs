//! The prover's data-parallel kernels, on threads that live as long as one kernel.
//!
//! The original leanVM has a pool of threads, and hands them raw pointers into the buffers that they fill. Here, each
//! kernel starts its threads with [`std::thread::scope`], and they take the tasks from an iterator behind a lock. The
//! iterator gives each task its own part of the output, such as a chunk of `chunks_mut`, so nothing is unsafe.
//!
//! A kernel's result doesn't depend on the number of threads, or on which of them runs a task: each task writes only
//! its own part, and the sums are over fields, where the order doesn't matter.

#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The number of threads for a kernel, or 0 before it is known.
static THREADS: AtomicUsize = AtomicUsize::new(0);

/// The number of threads that a kernel with enough tasks uses, the caller's included: as many as [`set_num_threads`]
/// says, or else as there are processors for this process.
pub fn num_threads() -> usize {
    let known = THREADS.load(Ordering::Relaxed);
    if known > 0 {
        return known;
    }
    let found = processors();
    set_num_threads(found);
    found
}

/// The processors for this process.
fn processors() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Sets [`num_threads`] for the kernels that start from now on. 0 takes as many as there are processors for this
/// process.
pub fn set_num_threads(threads: usize) {
    THREADS.store(threads, Ordering::Relaxed);
}

/// `f(task)` for each of `tasks`, in any order.
pub fn for_each<T: Send>(tasks: impl ExactSizeIterator<Item = T> + Send, f: impl Fn(T) + Sync) {
    fold(tasks, || (), |(), task| f(task), |(), ()| ());
}

/// Each thread folds the tasks that it takes into an accumulator of its own, which starts as `init()`, and `reduce`
/// puts those together. The result is the same for any split of the tasks if `reduce` is associative and commutative
/// with `init()` neutral, and `f` adds to the accumulator as `reduce` does.
pub fn fold<T: Send, A: Send>(
    tasks: impl ExactSizeIterator<Item = T> + Send,
    init: impl Fn() -> A + Sync,
    f: impl Fn(&mut A, T) + Sync,
    reduce: impl Fn(A, A) -> A,
) -> A {
    let threads = num_threads().min(tasks.len());
    if threads <= 1 {
        let mut acc = init();
        for task in tasks {
            f(&mut acc, task);
        }
        return acc;
    }
    let tasks = Mutex::new(tasks);
    let work = || {
        let mut acc = init();
        loop {
            // The lock is open again at the end of this line.
            let task = tasks.lock().expect("no task panicked").next();
            match task {
                Some(task) => f(&mut acc, task),
                None => return acc,
            }
        }
    };
    std::thread::scope(|scope| {
        let others: Vec<_> = (1..threads).map(|_| scope.spawn(work)).collect();
        let mut acc = work();
        for other in others {
            acc = reduce(acc, other.join().expect("no task panicked"));
        }
        acc
    })
}

/// `f(i)` for every `i` in `0..n`, collected in order. One task has `grain` of them.
pub fn map_collect<T: Send + Clone + Default>(n: usize, grain: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let mut out = vec![T::default(); n];
    for_each(out.chunks_mut(grain).enumerate(), |(c, out)| {
        for (i, out) in out.iter_mut().enumerate() {
            *out = f(c * grain + i);
        }
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same results with any number of threads, also more than there are tasks.
    #[test]
    fn any_number_of_threads() {
        for threads in [1, 2, 3, 8, 0] {
            set_num_threads(threads);
            assert_eq!(num_threads(), if threads > 0 { threads } else { processors() });
            assert_eq!(
                map_collect(1000, 7, |i| i * i),
                (0..1000).map(|i| i * i).collect::<Vec<_>>()
            );
            assert_eq!(map_collect(0, 7, |i| i), []);
            let sum = |n: usize| fold(0..n, || 0, |acc, i| *acc += i, |a, b| a + b);
            assert_eq!((sum(0), sum(1), sum(5), sum(10_000)), (0, 0, 10, 49_995_000));
            let (mut a, mut b) = ([0u32; 10], [0u32; 3]);
            for_each(a.chunks_mut(4).zip(b.chunks_mut(1)).enumerate(), |(i, (a, b))| {
                a.fill(i as u32 + 1);
                b.fill(i as u32 + 1);
            });
            assert_eq!((a, b), ([1, 1, 1, 1, 2, 2, 2, 2, 3, 3], [1, 2, 3]));
        }
    }
}
