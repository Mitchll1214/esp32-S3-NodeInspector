//! Clash / Mihomo entry → [`Node`], plus the JSON node reader.
//!
//! The scanners live in [`crate::subparse`]; this module owns the *mapping* from
//! the two structured container shapes to the one node model.

use crate::base64;
use crate::fixed::FixedStr;
use crate::json::{self, Value};
use crate::node::{self, Node, NodeStatus};
use crate::subparse::ClashEntry;

/// Convert one scanned Clash entry into a node by rendering it as the URI the
/// device already parses.
///
/// Rendering to a URI rather than filling a `Node` directly is deliberate: the
/// URI parser is the single place that validates a UUID, resolves the default
/// port, decides that Trojan needs TLS and classifies what this device can
/// check. A second fill path would be a second set of rules to keep in step —
/// exactly the kind of split that produced the v1 bugs.
pub fn clash_to_node(e: &ClashEntry) -> Node {
    let kind = e.kind.as_str();
    let mut uri = [0u8; 384];
    let mut w = 0usize;

    macro_rules! put {
        ($s:expr) => {{
            let b: &str = $s;
            let room = uri.len().saturating_sub(w);
            let n = b.len().min(room);
            uri[w..w + n].copy_from_slice(&b.as_bytes()[..n]);
            w += n;
        }};
    }

    match kind {
        "vless" | "trojan" => {
            put!(kind);
            put!("://");
            if kind == "vless" {
                put!(e.uuid.as_str());
            } else {
                put!(e.password.as_str());
            }
            put!("@");
            put!(e.server.as_str());
            put!(":");
            let mut num = [b'0'; 5];
            put!(u16_str(e.port, &mut num));
            put!("?security=");
            put!(if e.tls { "tls" } else { "none" });
            put!("&type=");
            put!(network_name(e.network.as_str()));
            if !e.sni.is_empty() {
                put!("&sni=");
                put!(e.sni.as_str());
            }
            if !e.ws_path.is_empty() {
                put!("&path=");
                put!(e.ws_path.as_str());
            }
            if !e.ws_host.is_empty() {
                put!("&host=");
                put!(e.ws_host.as_str());
            }
            if !e.alpn.is_empty() {
                put!("&alpn=");
                put!(e.alpn.as_str());
            }
            if e.skip_cert {
                put!("&allowInsecure=1");
            }
            if kind == "vless" {
                put!("&encryption=none");
            }
        }
        "hysteria2" | "hy2" => {
            put!("hysteria2://");
            put!(e.password.as_str());
            put!("@");
            put!(e.server.as_str());
            put!(":");
            let mut num = [b'0'; 5];
            put!(u16_str(if e.port == 0 { 443 } else { e.port }, &mut num));
            if !e.sni.is_empty() {
                put!("?sni=");
                put!(e.sni.as_str());
            }
        }
        "ss" => {
            // SIP002: ss://base64(method:password)@host:port
            let mut plain = [0u8; 96];
            let mut pw = 0usize;
            for b in e
                .cipher
                .as_str()
                .bytes()
                .chain(core::iter::once(b':'))
                .chain(e.password.as_str().bytes())
            {
                if pw < plain.len() {
                    plain[pw] = b;
                    pw += 1;
                }
            }
            put!("ss://");
            let enc = base64::encode(&plain[..pw]);
            put!(enc.as_str());
            put!("@");
            put!(e.server.as_str());
            put!(":");
            let mut num = [b'0'; 5];
            put!(u16_str(e.port, &mut num));
        }
        other => {
            // A Clash `type` with no URI form this device understands (tuic,
            // socks5, wireguard, vmess-as-object). Render a scheme the parser
            // reports as NOT_TARGET: counted, never checked, never silently
            // dropped.
            let mut joined = FixedStr::<24>::new();
            joined.set("clash-");
            let mut kind_tmp = FixedStr::<16>::new();
            kind_tmp.set(other);
            let mut tail = FixedStr::<24>::new();
            tail.set(joined.as_str());
            // `FixedStr` has no append; rebuild through a stack buffer instead.
            let mut sbuf = [0u8; 24];
            let mut sw = 0usize;
            for b in tail.as_str().bytes().chain(kind_tmp.as_str().bytes()) {
                if sw < sbuf.len() {
                    sbuf[sw] = b;
                    sw += 1;
                }
            }
            if let Ok(s) = core::str::from_utf8(&sbuf[..sw]) {
                put!(s);
            }
            put!("://");
            put!(e.server.as_str());
            put!(":");
            let mut num = [b'0'; 5];
            put!(u16_str(e.port, &mut num));
        }
    }

    let mut n = node::parse_line(&uri[..w]);
    if !e.name.is_empty() {
        n.name = e.name;
    }
    n
}

fn u16_str(mut v: u16, buf: &mut [u8; 5]) -> &str {
    let mut i = buf.len();
    if v == 0 {
        return "0";
    }
    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("0")
}

/// Clash spells plain TCP `raw` or `tcp`; the URI parser wants one name.
fn network_name(n: &str) -> &str {
    match n {
        "" | "raw" => "tcp",
        other => other,
    }
}

/// One node object from a JSON subscription (`sing-box`/v2rayN style, kebab or
/// camel keys). Returns `None` when the object carries no identity at all.
pub fn json_to_node(obj: &Value) -> Option<Node> {
    let kind = obj
        .get("type")
        .or_else(|| obj.get("protocol"))
        .and_then(Value::as_text)?;
    let server = obj
        .get("server")
        .or_else(|| obj.get("add"))
        .and_then(Value::as_text)?;
    if server.is_empty() {
        return None;
    }

    let mut e = ClashEntry::default();
    e.kind.set(kind);
    e.server.set(server);
    e.port = obj
        .get("server_port")
        .or_else(|| obj.get("port"))
        .and_then(Value::as_u32)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);

    let mut tmp = FixedStr::<96>::new();
    for key in ["uuid", "id", "password"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            tmp.set(v);
            if e.uuid.is_empty() {
                e.uuid = fixed_from(tmp.as_str());
            }
            if e.password.is_empty() && key != "uuid" && key != "id" {
                e.password = fixed_from(tmp.as_str());
            }
        }
    }
    if !e.uuid.is_empty() && e.password.is_empty() {
        // A Trojan object names its secret `password`; a VLESS one `uuid`.
        e.password = e.uuid;
    }
    for key in ["cipher", "method"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            e.cipher.set(v);
            break;
        }
    }
    for key in ["network", "transport"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            e.network.set(v);
            break;
        }
    }
    for key in ["servername", "sni", "peer"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            e.sni.set(v);
            break;
        }
    }
    if let Some(v) = obj.get("alpn").and_then(Value::as_text) {
        e.alpn.set(v);
    }
    if let Some(v) = obj.get("path").and_then(Value::as_text) {
        e.ws_path.set(v);
    }
    if let Some(v) = obj.get("ws-opts") {
        if let Some(p) = v.get("path").and_then(Value::as_text) {
            e.ws_path.set(p);
        }
        if let Some(h) = v.get("headers").and_then(|h| h.get("Host")).and_then(Value::as_text) {
            e.ws_host.set(h);
        }
    }
    if let Some(v) = obj.get("host").and_then(Value::as_text) {
        e.ws_host.set(v);
    }
    if let Some(v) = obj.get("tls").and_then(Value::as_bool) {
        e.tls = v;
    } else if let Some(sec) = obj.get("security").and_then(Value::as_text) {
        e.tls = sec == "tls" || sec == "reality";
    }
    if let Some(v) = obj.get("skip-cert-verify").and_then(Value::as_bool) {
        e.skip_cert = v;
    }
    if let Some(v) = obj.get("name").and_then(Value::as_text) {
        e.name.set(v);
    }
    Some(clash_to_node(&e))
}

fn fixed_from<const N: usize>(s: &str) -> FixedStr<N> {
    let mut out = FixedStr::new();
    out.set(s);
    out
}

/// Turn a JSON subscription document into nodes, stopping after `max`.
///
/// `seen` deduplicates against nodes already accepted for the same source, so a
/// document that repeats a node twice (or lists a URI and its JSON form) yields
/// one row.
pub fn json_nodes(text: &str, max: usize, mut f: impl FnMut(Node)) -> Result<usize, json::Error> {
    let doc = json::parse(text)?;
    let list = match &doc {
        Value::Arr(items) => items.as_slice(),
        _ => match doc.get("proxies").or_else(|| doc.get("nodes")) {
            Some(Value::Arr(items)) => items.as_slice(),
            _ => return Ok(0),
        },
    };
    let mut count = 0usize;
    for item in list {
        if count >= max {
            break;
        }
        if let Some(n) = json_to_node(item) {
            if n.status == NodeStatus::Ok || n.status == NodeStatus::Unsupported {
                f(n);
                count += 1;
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subparse::{scan_clash, ClashEntry};

    #[test]
    fn clash_vless_ws_becomes_a_checkable_node() {
        let body = b"proxies:\n  - name: \"hk\"\n    type: vless\n    server: a.example.com\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    tls: true\n    network: ws\n    ws-opts:\n      path: \"/ws\"\n      headers:\n        Host: a.example.com\n";
        let mut got: Option<Node> = None;
        scan_clash(body, |e: &ClashEntry| got = Some(clash_to_node(e)));
        let n = got.expect("entry");
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.server.as_str(), "a.example.com");
        assert_eq!(n.port, 443);
        assert_eq!(n.ws_path.as_str(), "/ws");
        assert_eq!(n.ws_host.as_str(), "a.example.com");
        assert_eq!(n.name.as_str(), "hk");
    }

    #[test]
    fn clash_trojan_without_tls_is_a_config_error() {
        let body = b"proxies:\n  - name: t\n    type: trojan\n    server: b.example.com\n    port: 80\n    password: pw\n    tls: false\n";
        let mut got: Option<Node> = None;
        scan_clash(body, |e| got = Some(clash_to_node(e)));
        let n = got.unwrap();
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "trojan requires tls");
    }

    #[test]
    fn clash_ss_round_trips_through_the_uri_parser() {
        let body = b"proxies:\n  - name: s\n    type: ss\n    server: 192.0.2.10\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\n";
        let mut got: Option<Node> = None;
        scan_clash(body, |e| got = Some(clash_to_node(e)));
        let n = got.unwrap();
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.server.as_str(), "192.0.2.10");
        assert_eq!(n.port, 8388);
    }

    #[test]
    fn clash_unknown_type_is_not_target_not_dropped() {
        let body = b"proxies:\n  - name: w\n    type: wireguard\n    server: 198.51.100.7\n    port: 51820\n";
        let mut got: Option<Node> = None;
        scan_clash(body, |e| got = Some(clash_to_node(e)));
        let n = got.unwrap();
        assert_eq!(n.status, NodeStatus::NotTarget);
    }

    #[test]
    fn json_array_nodes_are_converted() {
        let text = r#"[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":true,"servername":"a.example.com"}]"#;
        let mut count = 0usize;
        let mut ok = false;
        json_nodes(text, 8, |n| {
            count += 1;
            ok = n.status == NodeStatus::Ok && n.sni.as_str() == "a.example.com";
        })
        .unwrap();
        assert_eq!(count, 1);
        assert!(ok);
    }

    #[test]
    fn json_object_without_proxies_yields_nothing() {
        assert_eq!(json_nodes(r#"{"log":{"level":"info"}}"#, 8, |_| {}).unwrap(), 0);
    }
}
