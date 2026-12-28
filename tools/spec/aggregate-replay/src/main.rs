//! `aggregate-replay CASE...`: makes each call of the exporter's `leanvm-aggregate-diff 4` cases with the port, and
//! requires the claims, the proof or the error that the case holds, byte for byte, and the same rejections.

use aggregation::{AggregateClaims, AggregateProof, OutputClaims, aggregate};

struct Reader<'a>(std::str::SplitAsciiWhitespace<'a>);

impl<'a> Reader<'a> {
    fn token(&mut self) -> &'a str {
        self.0.next().expect("a token")
    }
    fn expect(&mut self, tag: &str) {
        assert_eq!(self.token(), tag);
    }
    fn n(&mut self) -> usize {
        self.token().parse().unwrap()
    }
    fn bytes(&mut self) -> Vec<u8> {
        let hex = self.token();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }
    fn claims(&mut self) -> AggregateClaims {
        let bytes = self.bytes();
        let claims = AggregateClaims::from_bytes(&bytes).expect("claims");
        assert_eq!(claims.to_bytes(), bytes);
        claims
    }
    fn proof(&mut self) -> AggregateProof {
        let bytes = self.bytes();
        let proof = AggregateProof::from_bytes(&bytes).expect("a proof");
        assert_eq!(proof.to_bytes(), bytes);
        proof
    }
}

fn array<const N: usize>(bytes: Vec<u8>) -> [u8; N] {
    bytes.try_into().expect("the length")
}

fn main() {
    for path in std::env::args().skip(1) {
        let text = std::fs::read_to_string(&path).unwrap();
        let mut r = Reader(text.split_ascii_whitespace());
        r.expect("leanvm-aggregate-diff");
        r.expect("4");
        r.expect("case");
        let name = r.token();
        r.expect("rate");
        let rate = r.n();
        r.expect("children");
        let children: Vec<_> = (0..r.n()).map(|_| (r.claims(), r.proof())).collect();
        r.expect("raw_xmss");
        let xmss: Vec<_> = (0..r.n())
            .map(|_| {
                (
                    lean_xmss::LeanXmssPublicKey::from_bytes(&array(r.bytes())),
                    array(r.bytes()),
                    lean_xmss::LeanXmssSignature::from_bytes(&array(r.bytes())),
                )
            })
            .collect();
        r.expect("raw_sphincs");
        let sphincs: Vec<_> = (0..r.n())
            .map(|_| {
                (
                    lean_sphincs::LeanSphincsPublicKey::from_bytes(&array(r.bytes())),
                    array(r.bytes()),
                    lean_sphincs::LeanSphincsSignature::from_bytes(&array(r.bytes())),
                )
            })
            .collect();
        r.expect("raw_lean_pcs");
        let openings: Vec<_> = (0..r.n())
            .map(|_| (lean_pcs::LeanPcsClaim::decode(&r.bytes()).expect("a claim"), r.bytes()))
            .collect();
        r.expect("blobs");
        let rows: Vec<Vec<u128>> = (0..r.n())
            .map(|_| {
                r.bytes()
                    .chunks(16)
                    .map(|s| u128::from_le_bytes(s.try_into().unwrap()))
                    .collect()
            })
            .collect();
        // A row is the codeword; its first half is the blob (checked below).
        let blobs: Vec<[u128; lean_da::BLOB_SYMBOLS]> = rows
            .iter()
            .map(|row| row[..lean_da::BLOB_SYMBOLS].try_into().unwrap())
            .collect();
        let matrix = (!blobs.is_empty()).then(|| lean_da::BlobMatrix::build(&blobs).unwrap());
        if let Some(matrix) = &matrix {
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(
                    &matrix.row(i).unwrap()[..],
                    &row[..],
                    "{name}: blob {i} encodes differently"
                );
            }
        }
        r.expect("output");
        let only = match r.token() {
            "all" => None,
            "only" => Some(r.claims()),
            t => panic!("{t}"),
        };
        let (children_n, xmss_n, sphincs_n, openings_n) = (children.len(), xmss.len(), sphincs.len(), openings.len());
        let output = only.as_ref().map_or(OutputClaims::All, OutputClaims::Only);
        let got = aggregate(&children, xmss, sphincs, openings, matrix.as_ref(), output, rate);
        let result = match r.token() {
            "claims" => {
                let claims = r.bytes();
                r.expect("proof");
                let proof = r.bytes();
                let (got_claims, got_proof, ..) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(got_claims.to_bytes() == claims, "{name}: other claims");
                assert!(got_proof.to_bytes() == proof, "{name}: another proof");
                assert!(got_proof.verify(&got_claims), "{name}: the proof does not verify");
                format!("the same proof, {} bytes", proof.len())
            }
            "error" => {
                let error = String::from_utf8(r.bytes()).unwrap();
                assert_eq!(got.expect_err("an error").to_string(), error, "{name}");
                format!("the same error, \"{error}\"")
            }
            t => panic!("{t}"),
        };
        r.expect("rejected");
        let rejected = r.n();
        for _ in 0..rejected {
            let forgery = r.token();
            let (claims, proof) = (r.claims(), r.proof());
            assert!(!proof.verify(&claims), "{name}: accepts {forgery}");
        }
        r.expect("end");
        println!(
            "{name}: {children_n} children, {xmss_n} leanXMSS, {sphincs_n} leanSPHINCS, {openings_n} leanPCS, {} blobs: \
             {result}; \
             {rejected} forgeries rejected",
            blobs.len()
        );
    }
}
