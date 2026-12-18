//! Pure construction and offline verification of change-set statements.
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use ml_dsa::{MlDsa87, Signature, VerifyingKey};
use pkcs8::spki::{DecodePublicKey, EncodePublicKey};
use serde::Deserialize;
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

/// A refusal code from spec 004 section 5.2.
pub type Refusal = &'static str;

// Match the serde_json parser's recursion limit of 127 containers.
const MAX_PAYLOAD_DEPTH: usize = 127;

fn canonical(value: &Value, remaining_depth: usize) -> Option<String> {
    if remaining_depth == 0 && (value.is_object() || value.is_array()) {
        return None;
    }
    Some(match value {
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(|value| canonical(value, remaining_depth - 1))
                .collect::<Option<Vec<_>>>()?
                .join(",")
        ),
        Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let pairs = keys
                .into_iter()
                .map(|key| {
                    Some(format!(
                        "{}:{}",
                        json!(key),
                        canonical(&object[key], remaining_depth - 1)?
                    ))
                })
                .collect::<Option<Vec<_>>>()?;
            format!("{{{}}}", pairs.join(","))
        }
        Value::Number(number) => ryu_js::Buffer::new().format_finite(number.as_f64()?).into(),
        _ => value.to_string(),
    })
}

fn fields(value: &Value, required: &[&str], optional: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        required.iter().all(|key| object.contains_key(*key))
            && object
                .keys()
                .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()))
    })
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    B64::decode_vec(value.as_str()?).ok()
}

type Hash = [u8; 48];

fn hash_bytes(value: &Value) -> Option<Hash> {
    bytes(value)?.try_into().ok()
}

fn integer(value: &Value) -> Option<i64> {
    let value = value.as_i64()?;
    safe_integer(value).then_some(value)
}

fn safe_integer(value: i64) -> bool {
    value.unsigned_abs() <= 9_007_199_254_740_991
}

fn set_id(value: &Value) -> bool {
    bytes(value).is_some_and(|value| value.len() >= 16)
}

fn valid_id(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        (1..=256).contains(&id.len())
            && id.nfc().eq(id.chars())
            && !id.chars().any(|c| {
                matches!(
                    get_general_category(c),
                    GeneralCategory::Control | GeneralCategory::Format
                )
            })
    })
}

fn subject(value: &Value) -> bool {
    fields(value, &["id", "digest"], &[])
        && value["id"].is_string()
        && hash_bytes(&value["digest"]).is_some()
}

fn hash(tag: u8, parts: &[&[u8]]) -> Hash {
    let mut state = Sha384::new();
    state.update([tag]);
    for part in parts {
        state.update(part);
    }
    state.finalize().into()
}

fn leaf(value: &Value) -> Option<Hash> {
    Some(hash(0, &[canonical(value, MAX_PAYLOAD_DEPTH)?.as_bytes()]))
}

fn split(size: usize) -> usize {
    size.next_power_of_two() / 2
}

fn tree(leaves: &[Hash], proofs: &mut [Vec<String>]) -> Hash {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let middle = split(leaves.len());
    let (left_proofs, right_proofs) = proofs.split_at_mut(middle);
    let left = tree(&leaves[..middle], left_proofs);
    let right = tree(&leaves[middle..], right_proofs);
    for proof in left_proofs {
        proof.push(B64::encode_string(&right));
    }
    for proof in right_proofs {
        proof.push(B64::encode_string(&left));
    }
    hash(1, &[&left, &right])
}

const APPROVAL: &[&str] = &["kid", "setId", "scope", "issuedAt"];
const OPTIONAL: &[&str] = &["notAfter", "caller", "assurance"];
const REVOCATION: &[&str] = &["kid", "target", "seq", "issuedAt", "revokes"];

fn approval_fields(body: &Value) -> bool {
    let Some(object) = body.as_object() else {
        return false;
    };
    hash_bytes(&body["kid"]).is_some()
        && set_id(&body["setId"])
        && body["scope"].is_string()
        && integer(&body["issuedAt"]).is_some()
        && object
            .get("notAfter")
            .is_none_or(|value| integer(value).is_some())
        && object.get("caller").is_none_or(Value::is_string)
        && object.get("assurance").is_none_or(Value::is_object)
}

fn revocation_fields(body: &Value) -> bool {
    hash_bytes(&body["kid"]).is_some()
        && hash_bytes(&body["target"]).is_some()
        && integer(&body["issuedAt"]).is_some()
        && integer(&body["seq"]).is_some_and(|seq| seq >= 1)
        && body["revokes"].as_array().is_some_and(|entries| {
            (1..=1024).contains(&entries.len())
                && entries.iter().all(|entry| {
                    (fields(entry, &["digest"], &[]) && hash_bytes(&entry["digest"]).is_some())
                        || (fields(entry, &["setId"], &["id"])
                            && set_id(&entry["setId"])
                            && entry.get("id").is_none_or(valid_id))
                })
        })
}

/// Build a canonical statement and one inclusion proof per subject in UTF-8 byte order.
pub fn build_statement(
    metadata: &Value,
    subjects: &[Value],
) -> Result<(String, Vec<Value>), Refusal> {
    if !fields(metadata, APPROVAL, OPTIONAL)
        || !approval_fields(metadata)
        || metadata["scope"] != "user"
        || !(1..=4096).contains(&subjects.len())
    {
        return Err("seal-malformed");
    }
    let mut sorted: Vec<_> = subjects.iter().collect();
    if sorted
        .iter()
        .any(|value| !subject(value) || !valid_id(&value["id"]))
    {
        return Err("subject-mismatch");
    }
    sorted.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    if sorted.windows(2).any(|pair| pair[0]["id"] == pair[1]["id"]) {
        return Err("subject-mismatch");
    }
    let leaves = sorted
        .into_iter()
        .map(leaf)
        .collect::<Option<Vec<_>>>()
        .ok_or("seal-malformed")?;
    let count = leaves.len();
    let mut proofs = vec![Vec::new(); count];
    let root = tree(&leaves, &mut proofs);
    let mut body = metadata.clone();
    body["v"] = json!(1);
    body["typ"] = json!("vk.change-set");
    body["root"] = json!(B64::encode_string(&root));
    body["count"] = json!(count);
    Ok((
        canonical(&body, MAX_PAYLOAD_DEPTH).ok_or("seal-malformed")?,
        proofs
            .into_iter()
            .enumerate()
            .map(|(index, siblings)| json!({"index": index, "size": count, "siblings": siblings}))
            .collect(),
    ))
}

/// Build the canonical payload for a revocation signature.
pub fn build_revocation(metadata: &Value) -> Result<String, Refusal> {
    if !fields(metadata, REVOCATION, &[]) || !revocation_fields(metadata) {
        return Err("seal-malformed");
    }
    let mut body = metadata.clone();
    body["v"] = json!(1);
    body["typ"] = json!("vk.revocation");
    canonical(&body, MAX_PAYLOAD_DEPTH).ok_or("seal-malformed")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
    b64: bool,
    crit: Vec<String>,
}

struct Parsed<'a> {
    body: Value,
    header: Header,
    input: String,
    signature: Vec<u8>,
    signed: &'a SignedStatement,
}

/// Detached JWS and its unencoded UTF-8 payload.
#[derive(Deserialize, PartialEq, Eq)]
pub struct SignedStatement {
    pub payload: String,
    pub jws: String,
}

/// Data supplied in a seal.
#[derive(Deserialize)]
pub struct Seal {
    #[serde(flatten)]
    pub statement: SignedStatement,
    pub subject: Value,
    pub proof: Value,
}

/// Public key and its authorization.
pub struct Pin {
    pub kid: String,
    pub suite: String,
    pub public_key: String,
    pub role: String,
    pub scopes: Vec<String>,
    pub targets: Vec<String>,
}

#[derive(Deserialize)]
#[serde(remote = "Pin", rename_all = "camelCase", deny_unknown_fields)]
struct PinFields {
    kid: String,
    suite: String,
    public_key: String,
    role: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    targets: Vec<String>,
}

/// Trust configuration, including the caller-supplied clock.
pub struct VerificationConfig {
    pub pins: Vec<Pin>,
    pub now: i64,
    pub max_age: Option<i64>,
    pub caller: Option<String>,
    pub assurance: Option<Value>,
    pub revocations: Vec<SignedStatement>,
    pub minimum_sequences: BTreeMap<String, i64>,
}

#[derive(Deserialize)]
#[serde(
    remote = "VerificationConfig",
    rename_all = "camelCase",
    deny_unknown_fields
)]
struct VerificationConfigFields {
    pins: Vec<Pin>,
    now: i64,
    #[serde(default, deserialize_with = "non_null_option")]
    max_age: Option<i64>,
    #[serde(default, deserialize_with = "non_null_option")]
    caller: Option<String>,
    #[serde(default, deserialize_with = "non_null_option")]
    assurance: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_revocations")]
    revocations: Vec<SignedStatement>,
    #[serde(default, deserialize_with = "deserialize_minimum_sequences")]
    minimum_sequences: BTreeMap<String, i64>,
}

// Feed the original field stream to the derived deserializer while requiring
// map input. Buffering into a JSON object would discard duplicate fields.
macro_rules! deserialize_map {
    ($deserializer:expr, $output:ty, $fields:path) => {{
        struct MapVisitor;

        impl<'de> Visitor<'de> for MapVisitor {
            type Value = $output;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                $fields(MapAccessDeserializer::new(map))
            }
        }

        $deserializer.deserialize_map(MapVisitor)
    }};
}

impl<'de> Deserialize<'de> for Pin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_map!(deserializer, Pin, PinFields::deserialize)
    }
}

fn deserialize_revocations<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SignedStatement>, D::Error> {
    struct Revocation(SignedStatement);

    #[derive(Deserialize)]
    struct RevocationFields {
        payload: String,
        jws: String,
        // Validate ignored JSON values, including strings, during deserialization.
        #[serde(flatten)]
        _extra: serde_json::Map<String, Value>,
    }

    impl<'de> Deserialize<'de> for Revocation {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let fields = deserialize_map!(
                deserializer,
                RevocationFields,
                RevocationFields::deserialize
            )?;
            Ok(Self(SignedStatement {
                payload: fields.payload,
                jws: fields.jws,
            }))
        }
    }

    Vec::<Revocation>::deserialize(deserializer)
        .map(|entries| entries.into_iter().map(|entry| entry.0).collect())
}

fn deserialize_minimum_sequences<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, i64>, D::Error> {
    struct MinimumSequencesVisitor;

    impl<'de> Visitor<'de> for MinimumSequencesVisitor {
        type Value = BTreeMap<String, i64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object with unique minimum sequence targets")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut sequences = BTreeMap::new();
            while let Some((target, minimum)) = map.next_entry()? {
                if sequences.insert(target, minimum).is_some() {
                    return Err(serde::de::Error::custom(
                        "invalid verification config: duplicate minimum sequence target",
                    ));
                }
            }
            Ok(sequences)
        }
    }

    deserializer.deserialize_map(MinimumSequencesVisitor)
}

impl VerificationConfig {
    fn valid_integers(&self) -> bool {
        safe_integer(self.now)
            && self.max_age.is_none_or(safe_integer)
            && self
                .minimum_sequences
                .values()
                .all(|&value| value >= 0 && safe_integer(value))
    }
}

impl<'de> Deserialize<'de> for VerificationConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let config = deserialize_map!(
            deserializer,
            VerificationConfig,
            VerificationConfigFields::deserialize
        )?;
        if !config.valid_integers() {
            return Err(serde::de::Error::custom(
                "invalid verification config integer",
            ));
        }
        Ok(config)
    }
}

fn non_null_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("expected a non-null value"))
}

/// Seal refusal or configuration load failure.
#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    Refused(Refusal),
    InvalidRevocationSet,
    InvalidConfig,
}

impl From<Refusal> for VerificationError {
    fn from(code: Refusal) -> Self {
        Self::Refused(code)
    }
}

fn parse(signed: &SignedStatement, revoke: bool) -> Result<Parsed<'_>, Refusal> {
    const BAD: Refusal = "seal-malformed";
    let (protected, signature) = signed.jws.split_once("..").ok_or(BAD)?;
    let header_bytes = B64::decode_vec(protected).map_err(|_| BAD)?;
    if header_bytes
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        != Some(&b'{')
    {
        return Err(BAD);
    }
    let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| BAD)?;
    let signature = B64::decode_vec(signature).map_err(|_| BAD)?;
    if header.b64 || header.crit != ["b64"] || signature.is_empty() {
        return Err(BAD);
    }
    let body: Value = serde_json::from_str(&signed.payload).map_err(|_| BAD)?;
    if canonical(&body, MAX_PAYLOAD_DEPTH).as_deref() != Some(signed.payload.as_str()) {
        return Err(BAD);
    }
    let valid = if revoke {
        fields(&body, &[&["v", "typ"][..], REVOCATION].concat(), &[]) && revocation_fields(&body)
    } else {
        fields(
            &body,
            &[&["v", "typ", "count", "root"][..], APPROVAL].concat(),
            OPTIONAL,
        ) && approval_fields(&body)
    };
    if !valid {
        return Err(BAD);
    }
    if body["v"] != 1
        || body["typ"]
            != if revoke {
                "vk.revocation"
            } else {
                "vk.change-set"
            }
    {
        return Err("unsupported-version");
    }
    Ok(Parsed {
        body,
        header,
        input: format!("{protected}.{}", signed.payload),
        signature,
        signed,
    })
}

fn authenticate<'a>(parsed: &Parsed<'_>, pins: &'a [Pin], role: &str) -> Result<&'a Pin, Refusal> {
    let mut matching = pins.iter().filter(|pin| pin.kid == parsed.header.kid);
    let pin = matching.next().ok_or("signer-unknown")?;
    if matching.next().is_some() || pin.role != role || parsed.body["kid"] != pin.kid.as_str() {
        return Err("signer-unknown");
    }
    let typ = if role == "approve" {
        "vk.change-set+jws"
    } else {
        "vk.revocation+jws"
    };
    if parsed.header.alg != pin.suite || parsed.header.typ != typ {
        return Err("suite-mismatch");
    }
    const BAD: Refusal = "signature-invalid";
    if pin.suite != "ML-DSA-87" {
        return Err(BAD);
    }
    let key = VerifyingKey::<MlDsa87>::from_public_key_pem(&pin.public_key).map_err(|_| BAD)?;
    let der = key.to_public_key_der().map_err(|_| BAD)?;
    if B64::encode_string(&Sha384::digest(der.as_bytes())) != pin.kid {
        return Err(BAD);
    }
    let signature = Signature::<MlDsa87>::try_from(parsed.signature.as_slice()).map_err(|_| BAD)?;
    if !key.verify_with_context(parsed.input.as_bytes(), &[], &signature) {
        return Err(BAD);
    }
    Ok(pin)
}

fn load_revocations(config: &VerificationConfig) -> Result<Vec<Value>, VerificationError> {
    const BAD: VerificationError = VerificationError::InvalidRevocationSet;
    let mut groups = BTreeMap::<String, BTreeMap<i64, Parsed<'_>>>::new();
    for signed in &config.revocations {
        let parsed = parse(signed, true).map_err(|_| VerificationError::InvalidRevocationSet)?;
        let pin = authenticate(&parsed, &config.pins, "revoke")
            .map_err(|_| VerificationError::InvalidRevocationSet)?;
        let target = parsed.body["target"].as_str().ok_or(BAD)?;
        if !pin.targets.iter().any(|value| value == target) {
            return Err(BAD);
        }
        let entries = groups.entry(target.into()).or_default();
        let seq = integer(&parsed.body["seq"]).ok_or(BAD)?;
        if entries
            .get(&seq)
            .is_some_and(|previous| previous.signed != signed)
        {
            return Err(BAD);
        }
        entries.insert(seq, parsed);
    }
    for (target, minimum) in &config.minimum_sequences {
        if groups.get(target).map_or(0, |entries| entries.len() as i64) < *minimum {
            return Err(BAD);
        }
    }
    let mut revocations = Vec::new();
    for entries in groups.into_values() {
        for (offset, (seq, parsed)) in entries.into_iter().enumerate() {
            if seq != offset as i64 + 1 {
                return Err(BAD);
            }
            revocations.push(parsed.body);
        }
    }
    Ok(revocations)
}

fn proof_root(
    index: usize,
    count: usize,
    leaf: Hash,
    siblings: &mut impl Iterator<Item = Hash>,
) -> Option<Hash> {
    if count == 1 {
        return Some(leaf);
    }
    let middle = split(count);
    let left = index < middle;
    let child = if left {
        proof_root(index, middle, leaf, siblings)?
    } else {
        proof_root(index - middle, count - middle, leaf, siblings)?
    };
    let sibling = siblings.next()?;
    Some(if left {
        hash(1, &[&child, &sibling])
    } else {
        hash(1, &[&sibling, &child])
    })
}

fn verify_proof(seal: &Seal, body: &Value) -> Option<()> {
    let count = usize::try_from(integer(&body["count"])?).ok()?;
    let index = seal.proof["index"].as_f64()?;
    if !(1..=4096).contains(&count)
        || !(0.0..count as f64).contains(&index)
        || index.fract() != 0.0
        || seal.proof["size"].as_f64()? != count as f64
    {
        return None;
    }
    let siblings = seal.proof["siblings"].as_array()?;
    if siblings.len() > 12 {
        return None;
    }
    let mut siblings = siblings
        .iter()
        .map(hash_bytes)
        .collect::<Option<Vec<_>>>()?
        .into_iter();
    let root = proof_root(index as usize, count, leaf(&seal.subject)?, &mut siblings)?;
    (siblings.next().is_none() && hash_bytes(&body["root"])? == root).then_some(())
}

/// Evaluate a seal with in-memory data only.
pub fn verify_seal(
    seal: &Seal,
    id: &str,
    digest: &[u8],
    config: &VerificationConfig,
) -> Result<(), VerificationError> {
    if !config.valid_integers() {
        return Err(VerificationError::InvalidConfig);
    }
    let revocations = load_revocations(config)?;
    if !subject(&seal.subject) || !fields(&seal.proof, &["index", "size", "siblings"], &[]) {
        return Err("seal-malformed".into());
    }
    let parsed = parse(&seal.statement, false)?;
    let pin = authenticate(&parsed, &config.pins, "approve")?;
    let body = &parsed.body;
    if !pin
        .scopes
        .iter()
        .any(|scope| body["scope"] == scope.as_str())
    {
        return Err("scope-not-accepted".into());
    }
    let issued_at = integer(&body["issuedAt"]).ok_or("seal-malformed")?;
    if issued_at.saturating_sub(config.now) > 300
        || integer(&body["notAfter"]).is_some_and(|end| config.now >= end)
        || config
            .max_age
            .is_some_and(|age| age < 0 || config.now.saturating_sub(issued_at) > age)
    {
        return Err("expired".into());
    }
    if !valid_id(&seal.subject["id"]) || seal.subject["id"] != id {
        return Err("subject-mismatch".into());
    }
    verify_proof(seal, body).ok_or("proof-invalid")?;
    if hash_bytes(&seal.subject["digest"])
        .as_ref()
        .is_none_or(|actual| actual.as_slice() != digest)
    {
        return Err("digest-mismatch".into());
    }
    for revocation in revocations {
        if revocation["target"] == body["kid"]
            && revocation["revokes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|entry| {
                    entry["digest"] == seal.subject["digest"]
                        || (entry["setId"] == body["setId"]
                            && (entry.get("id").is_none() || entry["id"] == id))
                })
        {
            return Err("revoked".into());
        }
    }
    if config.caller.is_some() {
        return Err("caller-mismatch".into());
    }
    let assurance = &body["assurance"];
    if config.assurance.is_some()
        || [assurance, &assurance["evidence"]].iter().any(|claim| {
            claim
                .get("testArtifact")
                .is_some_and(|marker| marker != &Value::Bool(false))
        })
    {
        return Err("assurance-insufficient".into());
    }
    Ok(())
}
