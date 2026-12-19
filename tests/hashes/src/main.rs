//! Keccak-256, SHAKE256 and their batched forms against the original leanVM's digests.

#![forbid(unsafe_code)]

use katfile::Tally;

/// Byte `i` of every generated message.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i % 256) as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn main() {
    let mut tally = Tally::new();
    for (i, record) in katfile::load_from_args().iter().enumerate() {
        let (len, want) = (record.num("len"), record.hex("digest"));
        if record.is("kind", "keccak256") {
            let message = pattern(len, 7);
            tally.check("keccak256", i, keccak256::hash(&message)[..] == want[..]);
            // The same message a few bytes at a time.
            let mut hasher = keccak256::Hasher::new();
            for part in message.chunks(13) {
                hasher.update(part);
            }
            tally.check("keccak256 in parts", i, hasher.finalize()[..] == want[..]);
        } else if record.is("kind", "shake256") {
            let mut digest = [0; 200];
            keccak256::shake256(&[&pattern(len, 9)], &mut digest);
            tally.check("shake256", i, digest[..] == want[..]);
        } else {
            let count = record.num("count");
            let messages = pattern(len * count, 3);
            let mut digests = vec![0; 32 * count];
            keccak256::hash_many(&messages, len, &mut digests);
            tally.check("hash_many", i, keccak256::hash(&digests)[..] == want[..]);
        }
    }
    tally.finish("hashes");
}
