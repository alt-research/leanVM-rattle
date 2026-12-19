//! Systematic Reed-Solomon encoding at rate one half, by the additive NTT (Annex D), on the calling thread.

use pcs::ntt::AdditiveNttF64;
use primitives::field::F64;

use crate::{Blob, CODEWORD_SYMBOLS, LOG_BLOB_SYMBOLS, LOG_CODEWORD_SYMBOLS, Symbol};

/// Each blob's codeword, end to end, the blob unchanged in its first half: its novel-basis coefficients, interpolated
/// on the payload's domain, evaluated on the domain twice its size (the coefficients past the blob's are zero). A
/// symbol's two limbs, low first, are the transforms' two lanes.
pub(crate) fn encode_rows(blobs: &[Blob]) -> Vec<Symbol> {
    let interpolation = AdditiveNttF64::standard(LOG_BLOB_SYMBOLS);
    let ntt = AdditiveNttF64::standard(LOG_CODEWORD_SYMBOLS);
    let mut codewords = Vec::with_capacity(blobs.len() * CODEWORD_SYMBOLS);
    for blob in blobs {
        let mut words = limbs(blob);
        interpolation.inverse_transform(&mut words, 2);
        words.resize(2 * CODEWORD_SYMBOLS, F64::ZERO);
        ntt.forward_transform(&mut words, 2);
        codewords.extend(words.chunks_exact(2).map(|limbs| symbol(limbs[0], limbs[1])));
    }
    codewords
}

/// Each symbol's two limbs, low first, end to end.
fn limbs(symbols: &[Symbol]) -> Vec<F64> {
    let mut words = Vec::with_capacity(2 * symbols.len());
    for &symbol in symbols {
        words.push(F64(symbol as u64));
        words.push(F64((symbol >> 64) as u64));
    }
    words
}

/// The symbol of two limbs, low first.
fn symbol(low: F64, high: F64) -> Symbol {
    u128::from(low.0) | u128::from(high.0) << 64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BLOB_SYMBOLS;

    /// The payload is the codeword's first half, and each limb is a codeword of its own: its novel-basis coefficients
    /// vanish from `BLOB_SYMBOLS` on.
    #[test]
    fn encoding_preserves_payload_and_degree_bound() {
        let blob: Blob =
            std::array::from_fn(|i| 0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835u128.wrapping_mul(i as u128 + 1));
        let codeword = encode_rows(&[blob]);
        assert_eq!(codeword[..BLOB_SYMBOLS], blob);
        let mut words = limbs(&codeword);
        AdditiveNttF64::standard(LOG_CODEWORD_SYMBOLS).inverse_transform(&mut words, 2);
        assert!(words[2 * BLOB_SYMBOLS..].iter().all(|&word| word == F64::ZERO));
    }
}
