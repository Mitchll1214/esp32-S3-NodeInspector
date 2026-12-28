//! Corpus regression test.
//!
//! `tests/corpus_cases.json` is generated from `tests/corpus/corpus_expected.json`
//! — the same expectations the C host test (`test_corpus.c`) checks. That file is
//! the contract for what this firmware claims to support: every row pins the
//! status, the reason, the endpoint and the mode of one real-world node shape.
//!
//! Two things are being tested at once:
//!
//! * classification — a node this device cannot check must stay `UNSUPPORTED`
//!   (and be reported), never disappear as `CONFIG_ERROR`;
//! * container handling — the whole body must be recognised as TXT with exactly
//!   30 node lines and the two prose lines ignored, which is what keeps a 404
//!   page from being read as an empty `Txt` subscription.

use serde_json::Value;

const CASES: &str = include_str!("corpus_cases.json");

fn s(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

#[test]
fn corpus_classification_matches_expectations() {
    let doc: Value = serde_json::from_str(CASES).expect("corpus_cases.json is generated JSON");
    let entries = doc["entries"].as_array().expect("entries array");
    assert!(!entries.is_empty(), "corpus must not be empty");

    let mut checked = 0usize;
    for (i, case) in entries.iter().enumerate() {
        let line = s(case, "line");
        let want = &case["expect"];
        let want_name = s(want, "name");
        let node = nodeinsp_core::node::parse_line(line.as_bytes());

        assert_eq!(
            node.protocol.name(),
            s(want, "protocol"),
            "#{i} {want_name}: protocol for {line}"
        );
        assert_eq!(
            node.status.name(),
            s(want, "status"),
            "#{i} {want_name}: status for {line} (reason={})",
            node.reason.as_str()
        );

        let want_reason = s(want, "reason");
        if !want_reason.is_empty() {
            assert_eq!(
                node.reason.as_str(),
                want_reason,
                "#{i} {want_name}: reason for {line}"
            );
        }

        let want_server = s(want, "server");
        if !want_server.is_empty() {
            assert_eq!(
                node.server.as_str(),
                want_server,
                "#{i} {want_name}: server for {line}"
            );
        }
        let want_port = want.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
        if want_port != 0 {
            assert_eq!(node.port, want_port, "#{i} {want_name}: port for {line}");
        }

        let want_transport = s(want, "transport");
        if !want_transport.is_empty() {
            assert_eq!(
                node.transport.name(),
                want_transport,
                "#{i} {want_name}: transport for {line}"
            );
        }
        let want_security = s(want, "security");
        if !want_security.is_empty() {
            assert_eq!(
                node.security.name(),
                want_security,
                "#{i} {want_name}: security for {line}"
            );
        }
        let want_path = s(want, "ws_path");
        if !want_path.is_empty() {
            assert_eq!(
                node.ws_path.as_str(),
                want_path,
                "#{i} {want_name}: ws path for {line}"
            );
        }
        let want_sni = s(want, "sni");
        if !want_sni.is_empty() {
            assert_eq!(node.sni.as_str(), want_sni, "#{i} {want_name}: sni for {line}");
        }
        let want_alpn = s(want, "alpn");
        if !want_alpn.is_empty() {
            assert_eq!(
                node.alpn.as_str(),
                want_alpn,
                "#{i} {want_name}: alpn for {line}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, entries.len());
}

#[test]
fn corpus_body_is_one_txt_subscription() {
    // The body the C test walks: nodes.txt with its comment block. The detector
    // must see exactly the 30 node lines and ignore the prose.
    let body = include_str!("../../../tests/corpus/nodes.txt");
    let doc: Value = serde_json::from_str(CASES).unwrap();
    let want = doc["entries"].as_array().unwrap().len() as u32;

    let d = nodeinsp_core::subparse::detect(body.as_bytes(), None).expect("corpus is a TXT body");
    assert_eq!(d.format, nodeinsp_core::subparse::Format::Txt);
    assert_eq!(d.nodes, want, "node line count");
    assert!(d.ignored >= 2, "prose lines must be ignored, got {}", d.ignored);
}
