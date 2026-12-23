//! Per-rule hit counters, read back from the live ruleset.
//!
//! Every rendered rule with an id carries an nft `counter` and a machine
//! tag at the end of its comment (`#r12` filter rule, `#n3` NAT rule, `#n3f`
//! the paired forward accept of a port forward, `#d-input` / `#d-forward`
//! the default policy). [`parse`] turns `nft -j list ruleset` into totals
//! per tag; the web service samples it and keeps the time a counter last
//! moved (`state/fwhits.rs`).

use patronus_core::Result;
use serde_json::Value;
use std::collections::BTreeMap;

/// Packets and bytes of one tag, summed over the rule's lines (an alias rule
/// without a family renders an IPv4 and an IPv6 line).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Count {
    pub packets: u64,
    pub bytes: u64,
}

/// What a rule tag refers to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tag {
    /// A filter rule.
    Rule(u64),
    /// A NAT rule (the NAT statement itself).
    Nat(u64),
    /// The forward accept paired with a port forward.
    NatForward(u64),
    /// The chain's default policy (`input`, `forward`).
    Default(String),
}

impl Tag {
    /// The key used in the API: `12`, `n3`, `n3f`, `default:input`.
    pub fn key(&self) -> String {
        match self {
            Tag::Rule(i) => i.to_string(),
            Tag::Nat(i) => format!("n{i}"),
            Tag::NatForward(i) => format!("n{i}f"),
            Tag::Default(c) => format!("default:{c}"),
        }
    }
}

/// The tag at the end of an nft rule comment, if there is one.
pub fn tag_of(comment: &str) -> Option<Tag> {
    let t = comment.split_whitespace().last()?;
    let t = t.strip_prefix('#')?;
    if let Some(r) = t.strip_prefix("r") {
        return r.parse().ok().map(Tag::Rule);
    }
    if let Some(r) = t.strip_prefix("n") {
        if let Some(id) = r.strip_suffix('f') {
            return id.parse().ok().map(Tag::NatForward);
        }
        return r.parse().ok().map(Tag::Nat);
    }
    t.strip_prefix("d-").map(|c| Tag::Default(c.to_string()))
}

/// Totals per tag in the `inet patronus` table of an `nft -j list ruleset`
/// document. Rules without a counter or without a tag are skipped.
pub fn parse(doc: &Value) -> BTreeMap<Tag, Count> {
    let mut out: BTreeMap<Tag, Count> = BTreeMap::new();
    let Some(items) = doc.get("nftables").and_then(Value::as_array) else {
        return out;
    };
    for it in items {
        let Some(rule) = it.get("rule") else { continue };
        if rule.get("table").and_then(Value::as_str) != Some("patronus") {
            continue;
        }
        let Some(tag) = rule.get("comment").and_then(Value::as_str).and_then(tag_of) else {
            continue;
        };
        let Some(exprs) = rule.get("expr").and_then(Value::as_array) else {
            continue;
        };
        for e in exprs {
            if let Some(c) = e.get("counter") {
                let p = c.get("packets").and_then(Value::as_u64).unwrap_or(0);
                let b = c.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                let t = out.entry(tag.clone()).or_default();
                t.packets += p;
                t.bytes += b;
            }
        }
    }
    out
}

/// The live ruleset as JSON (needs CAP_NET_ADMIN, like every nft call here).
pub fn read_live() -> Result<Value> {
    let text = crate::nftables::execute_nft_command(&["-j", "list", "ruleset"])?;
    serde_json::from_str(&text)
        .map_err(|e| patronus_core::Error::Firewall(format!("nft JSON: {e}")))
}

/// What the API reports for a filter or NAT rule given the totals: a port
/// forward shows the traffic (the forward accept) when it has one, else the
/// NAT statement's own count.
pub fn for_rule(totals: &BTreeMap<Tag, Count>, id: u64, nat: bool) -> Option<Count> {
    if nat {
        totals
            .get(&Tag::NatForward(id))
            .or_else(|| totals.get(&Tag::Nat(id)))
            .copied()
    } else {
        totals.get(&Tag::Rule(id)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tags_parse_from_the_end_of_a_comment() {
        assert_eq!(tag_of("Allow web #r12"), Some(Tag::Rule(12)));
        assert_eq!(tag_of("#r7"), Some(Tag::Rule(7)));
        assert_eq!(tag_of("Web #n3"), Some(Tag::Nat(3)));
        assert_eq!(tag_of("Web #n3f"), Some(Tag::NatForward(3)));
        assert_eq!(tag_of("#d-input"), Some(Tag::Default("input".into())));
        assert_eq!(tag_of("Management network only"), None);
        // a user comment that merely contains a tag-looking word in the middle
        assert_eq!(tag_of("#r5 is mine"), None);
    }

    #[test]
    fn counters_add_up_over_the_lines_of_one_rule() {
        let doc = json!({"nftables": [
            {"rule": {"table": "patronus", "chain": "forward", "comment": "a #r1",
               "expr": [{"match": {}}, {"counter": {"packets": 3, "bytes": 300}}, {"accept": null}]}},
            {"rule": {"table": "patronus", "chain": "forward", "comment": "a #r1",
               "expr": [{"counter": {"packets": 2, "bytes": 20}}, {"accept": null}]}},
            {"rule": {"table": "patronus", "chain": "input", "comment": "no tag",
               "expr": [{"counter": {"packets": 9, "bytes": 9}}]}},
            {"rule": {"table": "other", "chain": "x", "comment": "b #r2",
               "expr": [{"counter": {"packets": 9, "bytes": 9}}]}},
            {"rule": {"table": "patronus", "chain": "forward", "comment": "pf #n4f",
               "expr": [{"counter": {"packets": 50, "bytes": 5000}}]}},
            {"rule": {"table": "patronus", "chain": "prerouting", "comment": "pf #n4",
               "expr": [{"counter": {"packets": 2, "bytes": 120}}]}},
        ]});
        let t = parse(&doc);
        assert_eq!(
            t[&Tag::Rule(1)],
            Count {
                packets: 5,
                bytes: 320
            }
        );
        assert!(!t.contains_key(&Tag::Rule(2)));
        assert_eq!(
            for_rule(&t, 4, true),
            Some(Count {
                packets: 50,
                bytes: 5000
            })
        );
        assert_eq!(for_rule(&t, 1, false).unwrap().packets, 5);
        assert_eq!(for_rule(&t, 9, false), None);
    }
}
