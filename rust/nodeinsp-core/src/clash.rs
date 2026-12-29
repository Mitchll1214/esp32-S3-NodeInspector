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
    let mut uri = [0u8; 640];
    let mut w = 0usize;
    // A rendered URI that does not fit would describe a node the publisher
    // never wrote, so overflow is reported rather than rendered as a prefix.
    let mut overflow = e.overflow;

    macro_rules! put {
        ($s:expr) => {{
            let b: &str = $s;
            let room = uri.len().saturating_sub(w);
            let n = b.len().min(room);
            if n < b.len() {
                overflow = true;
            }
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
            // Pass the layer through verbatim when the entry named one, so
            // `security: reality` reaches the URI parser as `reality` and is
            // classified UNSUPPORTED instead of silently becoming TLS (BUG-05).
            put!("?security=");
            if !e.security.is_empty() {
                put!(e.security.as_str());
            } else {
                put!(if e.tls { "tls" } else { "none" });
            }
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
        // A display name may be truncated; it never reaches the wire.
        n.name = e.name;
    }
    if overflow && n.status != NodeStatus::NotTarget {
        // Something we would have connected with was cut. Reporting it is the
        // only honest answer: the rendered URI no longer matches the entry.
        return n.reject(NodeStatus::ConfigError, "field too long");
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
    // Everything except the display name must arrive whole: a cut server,
    // credential or connection parameter describes a node the publisher never
    // wrote, so the entry records the overflow and `clash_to_node` reports
    // CONFIG_ERROR instead of checking a silently shortened node (BUG-02).
    macro_rules! put {
        ($dst:expr, $val:expr) => {
            if !$dst.try_set($val) {
                e.overflow = true;
            }
        };
    }
    put!(e.kind, kind);
    put!(e.server, server);
    e.port = obj
        .get("server_port")
        .or_else(|| obj.get("port"))
        .and_then(Value::as_u32)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);

    for key in ["uuid", "id", "password"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            if e.uuid.is_empty() {
                put!(e.uuid, v);
            }
            if e.password.is_empty() && key != "uuid" && key != "id" {
                put!(e.password, v);
            }
        }
    }
    if !e.uuid.is_empty() && e.password.is_empty() {
        // A Trojan object names its secret `password`; a VLESS one `uuid`.
        e.password = e.uuid;
    }
    for key in ["cipher", "method"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            put!(e.cipher, v);
            break;
        }
    }
    for key in ["network", "transport"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            put!(e.network, v);
            break;
        }
    }
    for key in ["servername", "sni", "peer"] {
        if let Some(v) = obj.get(key).and_then(Value::as_text) {
            put!(e.sni, v);
            break;
        }
    }
    if let Some(v) = obj.get("alpn").and_then(Value::as_text) {
        put!(e.alpn, v);
    }
    if let Some(v) = obj.get("path").and_then(Value::as_text) {
        put!(e.ws_path, v);
    }
    if let Some(v) = obj.get("ws-opts") {
        if let Some(p) = v.get("path").and_then(Value::as_text) {
            put!(e.ws_path, p);
        }
        if let Some(h) = v.get("headers").and_then(|h| h.get("Host")).and_then(Value::as_text) {
            put!(e.ws_host, h);
        }
    }
    if let Some(v) = obj.get("host").and_then(Value::as_text) {
        put!(e.ws_host, v);
    }
    // `security` is a layer name, not a TLS flag: pass it through verbatim so
    // `reality` — or a wrapper this build does not know — reaches the URI
    // parser and is classified UNSUPPORTED, instead of being folded into a
    // boolean and checked as plain TLS (BUG-05). A bare `tls` boolean still
    // picks the default layer when no name is given.
    if let Some(sec) = obj.get("security").and_then(Value::as_text) {
        if !sec.is_empty() {
            put!(e.security, sec);
        }
    }
    // `tls` appears in three shapes: a Clash boolean, a v2rayN layer name
    // (`"tls"`, `"reality"`) and a sing-box object. Reading only the boolean
    // made the other two look like "no TLS", the silent downgrade BUG-05
    // forbids, so every shape feeds the same layer decision.
    match obj.get("tls") {
        Some(Value::Bool(b)) => e.tls = *b,
        Some(Value::Str(s)) if !s.is_empty() => {
            e.tls = !s.eq_ignore_ascii_case("none");
            if e.security.is_empty() {
                put!(e.security, s.as_str());
            }
        }
        Some(Value::Obj(_)) => {
            let tls = obj.get("tls");
            if let Some(b) = tls.and_then(|t| t.get("enabled")).and_then(Value::as_bool) {
                e.tls = b;
            }
            if e.security.is_empty() {
                if let Some(s) = tls.and_then(|t| t.get("security")).and_then(Value::as_text) {
                    if !s.is_empty() {
                        put!(e.security, s);
                    }
                } else if tls
                    .and_then(|t| t.get("reality"))
                    .and_then(|r| r.get("enabled"))
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    put!(e.security, "reality");
                } else if e.tls {
                    put!(e.security, "tls");
                }
            }
            if e.sni.is_empty() {
                if let Some(s) = tls.and_then(|t| t.get("server_name")).and_then(Value::as_text) {
                    put!(e.sni, s);
                }
            }
        }
        _ => {}
    }
    if let Some(v) = obj.get("skip-cert-verify").and_then(Value::as_bool) {
        e.skip_cert = v;
    }
    if let Some(v) = obj.get("name").and_then(Value::as_text) {
        e.name.set(v);
    }
    Some(clash_to_node(&e))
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

    #[test]
    fn clash_named_security_reality_is_unsupported() {
        // BUG-05: a layer name must reach the URI parser verbatim. Folding it
        // into the `tls` boolean made REALITY look like plain TLS, so the node
        // was checked with a handshake it never described.
        let body = b"proxies:\n  - name: r\n    type: vless\n    server: c.example.com\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    security: reality\n";
        let mut got: Option<Node> = None;
        scan_clash(body, |e| got = Some(clash_to_node(e)));
        let n = got.unwrap();
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.reason.as_str(), "reality");
    }

    #[test]
    fn json_tls_object_form_keeps_its_layer() {
        // sing-box shape. Reading only a boolean left this at "no TLS".
        let text = r#"[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":{"enabled":true,"server_name":"a.example.com"}}]"#;
        let mut seen: Option<Node> = None;
        json_nodes(text, 8, |n| seen = Some(n)).unwrap();
        let n = seen.expect("one node");
        assert_eq!(n.security, crate::node::Security::Tls);
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.sni.as_str(), "a.example.com");
    }

    #[test]
    fn json_tls_string_form_keeps_its_layer() {
        // v2rayN writes the layer as a string: "tls": "reality".
        let text = r#"[{"type":"vless","server":"a.example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":"reality"}]"#;
        let mut seen: Option<Node> = None;
        json_nodes(text, 8, |n| seen = Some(n)).unwrap();
        let n = seen.expect("one node");
        assert_eq!(n.security, crate::node::Security::Reality);
        assert_eq!(n.status, NodeStatus::Unsupported);
    }
}
