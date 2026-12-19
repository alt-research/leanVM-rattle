//! Reader for the known-answer files in `vectors/`.
//!
//! A file is a list of records separated by blank lines. Each line of a record is `key = value`, and a line that starts
//! with `#` is a comment. A value is hex, a decimal number or a plain word, and the test decides how to read it.

#![forbid(unsafe_code)]

/// One record: its keys and their values, in the file's order.
#[derive(Default)]
pub struct Record(Vec<(String, String)>);

impl Record {
    pub fn has(&self, key: &str) -> bool {
        self.0.iter().any(|(k, _)| k == key)
    }

    /// The value of `key`.
    ///
    /// # Panics
    /// If the record has no such key.
    pub fn text(&self, key: &str) -> &str {
        for (k, value) in &self.0 {
            if k == key {
                return value;
            }
        }
        panic!("no `{key}` in a record of the vector file")
    }

    /// Whether a value is exactly this word.
    pub fn is(&self, key: &str, word: &str) -> bool {
        self.text(key) == word
    }

    /// A value read as hex.
    pub fn hex(&self, key: &str) -> Vec<u8> {
        let digits = self.text(key).as_bytes();
        assert!(
            digits.len().is_multiple_of(2),
            "`{key}` has an odd number of hex digits"
        );
        digits
            .chunks(2)
            .map(|pair| nibble(pair[0]) << 4 | nibble(pair[1]))
            .collect()
    }

    /// A value read as a decimal number.
    pub fn num(&self, key: &str) -> usize {
        self.text(key).parse().expect("a decimal number")
    }
}

fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("not a lowercase hex digit"),
    }
}

/// The records of a vector file.
pub fn parse(text: &str) -> Vec<Record> {
    let mut records = Vec::new();
    let mut record = Record::default();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !record.0.is_empty() {
                records.push(std::mem::take(&mut record));
            }
            continue;
        }
        let (key, value) = line.split_once(" = ").expect("a line `key = value`");
        record.0.push((key.to_string(), value.to_string()));
    }
    if !record.0.is_empty() {
        records.push(record);
    }
    records
}

/// Reads the file that the first command-line argument names.
pub fn load_from_args() -> Vec<Record> {
    let path = std::env::args().nth(1).expect("usage: <test> <vector file>");
    parse(&std::fs::read_to_string(path).expect("the vector file can be read"))
}

/// Counts passes and failures, and prints a line for each failure.
#[derive(Default)]
pub struct Tally {
    passed: usize,
    failed: usize,
}

impl Tally {
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts the check `what` of record `id`.
    pub fn check(&mut self, what: &str, id: usize, ok: bool) {
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
            println!("FAIL {what} #{id}");
        }
    }

    /// Prints the totals, and exits with 1 if anything failed or nothing ran.
    pub fn finish(&self, name: &str) {
        println!("{name}: {} passed, {} failed", self.passed, self.failed);
        if self.failed > 0 || self.passed == 0 {
            std::process::exit(1);
        }
    }
}
