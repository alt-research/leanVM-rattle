//! Deterministic test signers, each generated once per test run.

use std::collections::BTreeMap;
use std::sync::Mutex;

use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
use lean_xmss::*;
use primitives::rng::StdRng;

/// A cached leanXMSS signer, as the aggregation API takes it: the key, the message it signed, the signature.
pub type LeanXmssSigner = (LeanXmssPublicKey, Message, LeanXmssSignature);

/// A cached leanSPHINCS signer, one key each, with the message it signed.
pub type LeanSphincsSigner = (LeanSphincsPublicKey, lean_sphincs::Message, LeanSphincsSignature);

/// `b` of every cached leanXMSS key: one leaf index per message id.
const PRUNING: u32 = 4;

/// Message ids are below this.
const MESSAGE_IDS: u32 = 1 << PRUNING;

/// The leaf index at which signer `k` signs the message of `message_id`: one of its key's for each message id, and
/// not that of the next `MESSAGE_IDS - 1` signers.
fn leaf_index_of(k: usize, message_id: u32) -> LeafIndex {
    (k as u32 + message_id) % MESSAGE_IDS
}

/// The message [`get_signers`] signs.
pub fn message() -> Message {
    std::array::from_fn(|i| (i * 5 + 1) as u8)
}

/// The message of `message_id`: distinct per id, and exactly [`message`] at 0.
pub(crate) fn message_for(message_id: u32) -> Message {
    let mut msg = message();
    for (byte, delta) in msg.iter_mut().zip(message_id.to_le_bytes()) {
        *byte ^= delta;
    }
    msg
}

/// Signer `k`'s key, pruned at [`PRUNING`]: the full key is too slow to generate.
fn signer_key(k: usize) -> LeanXmssExpandedSecretKey {
    let mut seed = [10; SECRET_KEY_LEN];
    seed[..8].copy_from_slice(&(k as u64).to_le_bytes());
    LeanXmssExpandedSecretKey::pruned(&seed, PRUNING).expect("a pruning up to 32")
}

/// The first `n` cached signers of [`message`].
pub fn get_signers(n: usize) -> Vec<LeanXmssSigner> {
    get_signers_for(n, 0)
}

/// The first `n` signers of `message_id`, each with a key of its own, which signs that message at leaf index
/// [`leaf_index_of`]: the keys are the same across messages.
pub(crate) fn get_signers_for(n: usize, message_id: u32) -> Vec<LeanXmssSigner> {
    static POOLS: Mutex<BTreeMap<u32, Vec<LeanXmssSigner>>> = Mutex::new(BTreeMap::new());
    assert!(
        message_id < MESSAGE_IDS,
        "message id {message_id} is not below {MESSAGE_IDS}"
    );
    let message = message_for(message_id);
    let mut pools = POOLS.lock().unwrap();
    let pool = pools.entry(message_id).or_default();
    for k in pool.len()..n {
        let key = signer_key(k);
        let signature = sign(&key, &message, leaf_index_of(k, message_id));
        pool.push((key.public_key(), message, signature));
    }
    pool[..n].to_vec()
}

/// Signer `index`'s own message, distinct from every other's and from the leanXMSS ones, so a test that mixed them
/// up would fail rather than pass.
fn lean_sphincs_message(index: usize) -> lean_sphincs::Message {
    let mut msg = [0xC5; lean_sphincs::MESSAGE_LEN];
    msg[..8].copy_from_slice(&(index as u64).to_le_bytes());
    msg
}

fn lean_sphincs_signer(index: usize) -> LeanSphincsSigner {
    let secret_key: lean_sphincs::SecretKey = StdRng::seed_from_u64(0x5F1A_C500 ^ index as u64).random();
    let key = lean_sphincs::LeanSphincsExpandedSecretKey::new(&secret_key);
    let message = lean_sphincs_message(index);
    (key.public_key(), message, key.sign(&message))
}

/// The first `n` cached leanSPHINCS signers.
pub fn get_lean_sphincs_signers(n: usize) -> Vec<LeanSphincsSigner> {
    static POOL: Mutex<Vec<LeanSphincsSigner>> = Mutex::new(Vec::new());
    let mut pool = POOL.lock().unwrap();
    for k in pool.len()..n {
        pool.push(lean_sphincs_signer(k));
    }
    pool[..n].to_vec()
}
