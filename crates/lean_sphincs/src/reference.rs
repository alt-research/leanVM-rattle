//! The reference implementation's own known answers, <https://github.com/ethereum/lean-sphincs>, in
//! `vectors/reference/*.hex`: each line a name, a verdict, then a public key, a message and a signature in
//! hex, or `@base`, an earlier line, and each field's changed bytes as `offset:hex`. The
//! keys are those of the seeds `[9; 32]` and `[7; 32]`.

use super::*;

struct Case {
    name: String,
    accept: bool,
    fields: [Vec<u8>; 3],
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    // In parts, as Rattle proves nothing about a string of over 65,536 bytes.
    let parts = [
        include_str!("vectors/reference/1.hex"),
        include_str!("vectors/reference/2.hex"),
        include_str!("vectors/reference/3.hex"),
        include_str!("vectors/reference/4.hex"),
        include_str!("vectors/reference/5.hex"),
        include_str!("vectors/reference/6.hex"),
        include_str!("vectors/reference/7.hex"),
        include_str!("vectors/reference/8.hex"),
        include_str!("vectors/reference/9.hex"),
        include_str!("vectors/reference/10.hex"),
    ];
    for line in parts
        .iter()
        .flat_map(|part| part.lines())
        .filter(|l| !l.starts_with('#'))
    {
        let p: Vec<&str> = line.split(' ').collect();
        let fields = match p[2].strip_prefix('@') {
            None => [unhex(p[2]), unhex(p[3]), unhex(p[4])],
            Some(base) => {
                let mut fields = cases.iter().find(|c| c.name == base).unwrap().fields.clone();
                for (field, patch) in fields.iter_mut().zip(&p[3..]).filter(|(_, patch)| **patch != "-") {
                    for run in patch.split(',') {
                        let (offset, hex) = run.split_once(':').unwrap();
                        let offset = usize::from_str_radix(offset, 16).unwrap();
                        field[offset..offset + hex.len() / 2].copy_from_slice(&unhex(hex));
                    }
                }
                fields
            }
        };
        cases.push(Case {
            name: p[0].into(),
            accept: p[1] == "accept",
            fields,
        });
    }
    cases
}

fn parts(c: &Case) -> (LeanSphincsPublicKey, Message, LeanSphincsSignature) {
    let [pk, m, sig] = &c.fields;
    (
        LeanSphincsPublicKey::from_bytes(&pk[..].try_into().unwrap()),
        m[..].try_into().unwrap(),
        LeanSphincsSignature::from_bytes(&sig[..].try_into().unwrap()),
    )
}

/// `verify` gives the reference's verdict on each case: the accepted ones (a second counter, the counter 0xfedcc9c1,
/// the top leaves 0xfffff, 0xaa555, 0x55aaa and 0x80000), and the rejected ones (each layer's digit sum one below or
/// above the target, a root with one bit flipped, in every byte). The bytes round trip.
#[test]
fn reference_verdicts() {
    let cases = cases();
    assert_eq!((cases.len(), cases.iter().filter(|c| c.accept).count()), (37, 10));
    for c in &cases {
        let (pk, message, signature) = parts(c);
        assert_eq!(verify(&pk, &message, &signature), c.accept, "{}", c.name);
        assert_eq!(pk.to_bytes()[..], c.fields[0][..], "{}", c.name);
        assert_eq!(signature.to_bytes()[..], c.fields[2][..], "{}", c.name);
    }
}

/// The seeds `[9; 32]` and `[7; 32]` give the reference's public keys, and their signatures of the reference's
/// messages are its signatures.
#[test]
fn reference_keys_and_signatures() {
    let cases = cases();
    for (seed, names) in [
        ([9; SECRET_KEY_LEN], ["python_key0_0", "python_key0_1"]),
        ([7; SECRET_KEY_LEN], ["python_key1_2", "python_key1_3"]),
    ] {
        let pk = key_gen(&seed);
        for name in names {
            let (reference_pk, message, reference) = parts(cases.iter().find(|c| c.name == name).unwrap());
            assert_eq!(pk, reference_pk, "{name}");
            assert_eq!(sign(&seed, &message).to_bytes()[..], reference.to_bytes()[..], "{name}");
        }
    }
}
