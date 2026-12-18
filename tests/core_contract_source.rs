use std::path::Path;

use membus_scratchpads::v2_resident::{
    contract_v2_digest, CONTRACT_V2, CONTRACT_V2_SHA256, MAX_BODY_V2, PROTOCOL_V2,
};
use membus_scratchpads::{contract_digest, CONTRACT, CONTRACT_SHA256};

#[test]
fn contract_attribution_and_published_digest_match_the_built_interfaces() {
    let contract: serde_json::Value = serde_json::from_slice(CONTRACT).unwrap();
    let source = contract["source_contract"].as_str().unwrap();
    for built in [
        "src/lib.rs",
        "Core::new",
        "Core::execute",
        "src/main.rs",
        "scratch contract",
    ] {
        assert!(
            source.contains(built),
            "missing built contract attribution: {built}"
        );
    }
    assert!(!source.contains("PLAN"));
    assert_eq!(contract_digest(), CONTRACT_SHA256);
    assert!(include_str!("../README.md").contains(CONTRACT_SHA256));
}

#[test]
fn v2_resident_contract_digest_and_attributed_files_exist() {
    let contract: serde_json::Value = serde_json::from_slice(CONTRACT_V2).unwrap();
    assert_eq!(contract["wire_id"].as_str(), Some(PROTOCOL_V2));
    assert_eq!(contract["body_bytes_max"].as_u64(), Some(MAX_BODY_V2 as u64));
    assert_eq!(contract_v2_digest(), CONTRACT_V2_SHA256);
    assert!(include_str!("../README.md").contains(CONTRACT_V2_SHA256));

    let source = contract["source_contract"].as_str().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0usize;
    for token in source.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':'))
    {
        let trimmed = token.trim_end_matches('.');
        if trimmed.starts_with("src/") || trimmed.starts_with("docs/") {
            assert!(
                root.join(trimmed).is_file(),
                "RESIDENT-CONTRACT attributes missing file: {trimmed}"
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 8,
        "expected RESIDENT-CONTRACT to attribute all built source modules, checked {checked}"
    );
}
