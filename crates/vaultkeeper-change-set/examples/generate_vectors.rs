use base64ct::{Base64UrlUnpadded as B64, Encoding};
use ml_dsa::{MlDsa87, SigningKey};
use pkcs8::{EncodePublicKey, LineEnding};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

struct Key {
    signing: SigningKey<MlDsa87>,
    kid: String,
}

impl Key {
    fn new(seed: u8) -> Self {
        let signing = SigningKey::<MlDsa87>::from_seed(&[seed; 32].into());
        let der = signing.as_ref().to_public_key_der().unwrap();
        let kid = B64::encode_string(&Sha384::digest(der.as_bytes()));
        Self { signing, kid }
    }

    fn pin(&self, role: &str, targets: &[&str]) -> Value {
        json!({
            "kid": self.kid, "suite": "ML-DSA-87", "role": role,
            "publicKey": self.signing.as_ref().to_public_key_pem(LineEnding::LF).unwrap(),
            "scopes": ["user"], "targets": targets,
        })
    }

    fn sign(&self, body: &Value, typ: &str) -> Value {
        let payload = body.to_string();
        let header = json!({
            "alg": "ML-DSA-87", "b64": false, "crit": ["b64"], "kid": self.kid, "typ": typ,
        });
        let protected = B64::encode_string(header.to_string().as_bytes());
        let input = format!("{protected}.{payload}");
        let signature = self
            .signing
            .expanded_key()
            .sign_deterministic(input.as_bytes(), &[])
            .unwrap();
        json!({"payload": payload, "jws": format!("{protected}..{}", B64::encode_string(&signature.encode()))})
    }

    fn revoke(&self, target: &Key, entry: Value) -> Value {
        self.sign(
            &json!({"v": 1, "typ": "vk.revocation", "kid": self.kid, "target": target.kid,
                    "issuedAt": 100, "seq": 1, "revokes": [entry]}),
            "vk.revocation+jws",
        )
    }
}

type Hash = [u8; 48];

fn hash(tag: u8, bytes: &[u8]) -> Hash {
    Sha384::new()
        .chain_update([tag])
        .chain_update(bytes)
        .finalize()
        .into()
}

// RFC 9162 root and audit path, computed independently of the builders.
fn root(leaves: &[Hash]) -> Hash {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let (left, right) = leaves.split_at(leaves.len().next_power_of_two() / 2);
    hash(1, &[root(left), root(right)].concat())
}

fn path(leaves: &[Hash], index: usize) -> Vec<String> {
    if leaves.len() == 1 {
        return vec![];
    }
    let middle = leaves.len().next_power_of_two() / 2;
    let (left, right) = leaves.split_at(middle);
    let (mut siblings, sibling) = if index < middle {
        (path(left, index), root(right))
    } else {
        (path(right, index - middle), root(left))
    };
    siblings.push(B64::encode_string(&sibling));
    siblings
}

fn proof(leaves: &[Hash], index: usize) -> Value {
    json!({"index": index, "size": leaves.len(), "siblings": path(leaves, index)})
}

fn case(name: &str, seal: Value, config: Value, expected: Option<&str>) -> Value {
    json!({"name": name, "seal": seal, "config": config, "expected": expected})
}

fn main() {
    let approve = Key::new(1);
    let other = Key::new(2);
    let revoke = Key::new(3);
    let set_id = B64::encode_string(&[0; 16]);
    let fields = json!({"kid": approve.kid, "scope": "user", "issuedAt": 100, "setId": set_id});
    let subjects: Vec<_> = (0..4097)
        .map(|index| {
            let id = format!("tool-{index:04}");
            json!({"id": id, "digest": B64::encode_string(&Sha384::digest(id.as_bytes()))})
        })
        .collect();
    let leaves: Vec<_> = subjects
        .iter()
        .map(|subject| hash(0, subject.to_string().as_bytes()))
        .collect();
    let statement = |size| {
        let mut body = fields.clone();
        body["v"] = json!(1);
        body["typ"] = json!("vk.change-set");
        body["count"] = json!(size);
        body["root"] = json!(B64::encode_string(&root(&leaves[..size])));
        approve.sign(&body, "vk.change-set+jws")
    };
    let seal = |signed: &Value, size: usize, index: usize| {
        let mut seal = signed.clone();
        seal["subject"] = subjects[index].clone();
        seal["proof"] = proof(&leaves[..size], index);
        seal
    };
    let mut trees = Vec::new();
    let mut cases = Vec::new();
    for size in [1, 2, 5, 8, 9] {
        let signed = statement(size);
        let proofs: Vec<_> = (0..size)
            .map(|index| proof(&leaves[..size], index))
            .collect();
        trees.push(json!({
            "fields": fields, "subjects": subjects[..size], "payload": signed["payload"], "proofs": proofs,
        }));
        let mut indexes = vec![0, size / 2, size - 1];
        indexes.dedup();
        for index in indexes {
            let mut entry = case(
                &format!("tree size {size}, leaf {index}"),
                seal(&signed, size, index),
                json!({}),
                None,
            );
            entry["id"] = subjects[index]["id"].clone();
            entry["digest"] = subjects[index]["digest"].clone();
            cases.push(entry);
        }
    }

    let base = seal(&statement(5), 5, 0);
    let mut short_proof = base["proof"].clone();
    short_proof["siblings"].as_array_mut().unwrap().pop();
    cases.push(case(
        "proof too short",
        json!({"proof": short_proof}),
        json!({}),
        Some("proof-invalid"),
    ));
    let mut oversized = case(
        "signed count above 4096",
        seal(&statement(4097), 4097, 4096),
        json!({}),
        Some("proof-invalid"),
    );
    oversized["id"] = subjects[4096]["id"].clone();
    oversized["digest"] = subjects[4096]["digest"].clone();
    cases.push(oversized);

    let revocations = [
        revoke.revoke(&other, json!({"setId": set_id})),
        revoke.revoke(&approve, json!({"setId": set_id})),
        approve.revoke(&approve, json!({"setId": set_id})),
        revoke.revoke(&approve, json!({"setId": set_id, "id": subjects[1]["id"]})),
    ];
    for (name, index, expected) in [
        ("revocation for a different approve kid", 0, None),
        (
            "revoke key unauthorised for the target",
            1,
            Some("load-error"),
        ),
        (
            "revocation signed by approve-role key",
            2,
            Some("load-error"),
        ),
        ("revocation names a different subject id", 3, None),
    ] {
        let mut config = json!({"revocations": [index]});
        if index == 1 {
            config["pins"] = json!([
                approve.pin("approve", &[&approve.kid]),
                other.pin("approve", &[]),
                revoke.pin("revoke", &[&other.kid])
            ]);
        }
        cases.push(case(name, json!({}), config, expected));
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "seal": base, "trees": trees, "cases": cases, "revocations": revocations,
            "config": {"now": 100, "pins": [
                approve.pin("approve", &[&approve.kid]),
                other.pin("approve", &[]),
                revoke.pin("revoke", &[&approve.kid, &other.kid]),
            ]},
        }))
        .unwrap()
    );
}
