//! Independent test expectations come from issued requests, not returned documents.
use membus_scratchpads::{Action, Pin, Request};
use sha2::{Digest, Sha256};

pub fn expected_pin(request: &Request) -> Pin {
    let holder = match &request.action {
        Action::Create { holder, .. } | Action::Pin { holder, .. } => holder.clone(),
        _ => panic!("pin expectation requires an issued create or pin"),
    };
    Pin {
        holder,
        closure_ref: None,
        op_id: request.op_id.clone(),
        payload_digest: format!("{:x}", Sha256::digest(serde_json::to_vec(request).unwrap())),
    }
}

pub fn associations_match(actual: &[Pin], expected: &[Pin]) -> bool {
    actual.len() == expected.len()
        && actual.iter().enumerate().all(|(i, pin)| {
            !actual[..i].iter().any(|p| p.holder == pin.holder)
                && expected.iter().filter(|p| *p == pin).count() == 1
        })
        && expected.iter().enumerate().all(|(i, pin)| {
            !expected[..i].iter().any(|p| p.holder == pin.holder)
        })
}
