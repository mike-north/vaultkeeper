use serde_json::Value;
use vaultkeeper_change_set::build_statement;

#[test]
fn shared_tree() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../packages/change-set/test/tree.json")).unwrap();
    let subjects = vector["subjects"].as_array().unwrap();
    let (payload, proofs) = build_statement(&vector["fields"], subjects).unwrap();
    assert_eq!(payload, vector["payload"].as_str().unwrap());
    assert_eq!(proofs[0], vector["proof"]);
}

#[test]
fn crate_has_no_workspace_dependencies() {
    let root = include_str!("../../../Cargo.toml");
    let manifest = include_str!("../Cargo.toml");
    let workspace_names = root.lines().filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        value.contains("path = \"crates/").then_some(name.trim())
    });
    for name in workspace_names {
        assert!(!manifest.contains(name), "workspace dependency: {name}");
    }
    assert!(!manifest.contains("path ="));
}

#[test]
fn rejects_invalid_subject_lists() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../packages/change-set/test/tree.json")).unwrap();
    let metadata = &vector["fields"];
    let subject = &vector["subjects"][0];
    assert!(build_statement(metadata, &[]).is_err());
    assert!(build_statement(metadata, &[subject.clone(), subject.clone()]).is_err());
    assert!(build_statement(metadata, &vec![subject.clone(); 4097]).is_err());
    assert!(build_statement(metadata, &[serde_json::json!({"id": "a"})]).is_err());
    for id in ["e\u{0301}", "\u{0001}", "\u{200d}"] {
        let mut invalid = subject.clone();
        invalid["id"] = serde_json::json!(id);
        assert!(build_statement(metadata, &[invalid]).is_err());
    }
    let mut reverse = vector["subjects"].as_array().unwrap().clone();
    reverse.reverse();
    let (payload, _) = build_statement(metadata, &reverse).unwrap();
    assert_eq!(payload, vector["payload"].as_str().unwrap());
}

#[test]
fn crate_source_has_no_direct_network_or_filesystem_imports() {
    // Also catches grouped imports such as use std::{fs, net}.
    let source = include_str!("../src/lib.rs");
    for token in
        source.split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
    {
        assert!(!matches!(
            token,
            "net" | "fs" | "include_bytes" | "include_str"
        ));
    }
}
