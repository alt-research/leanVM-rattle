//! The part of the `tracing` crate that leanVM uses, with no subscriber, so that a span does nothing.

/// A span that nothing records.
pub struct Span;

impl Span {
    /// Runs `f` inside the span.
    pub fn in_scope<T>(&self, f: impl FnOnce() -> T) -> T {
        f()
    }

    /// The span, until it is dropped.
    pub fn entered(self) -> Self {
        self
    }
}

#[macro_export]
macro_rules! info_span {
    ($($field:tt)*) => {
        $crate::Span
    };
}

#[macro_export]
macro_rules! debug {
    ($($field:tt)*) => {
        ()
    };
}
