//! A small, safe XML reader for pfSense / OPNsense `config.xml` exports.
//!
//! The file comes from outside, so the parser is deliberately less than XML:
//! - `<!DOCTYPE` and `<!ENTITY` are refused outright: no external entities, no internal entity
//!   expansion (a "billion laughs" file cannot grow), no DTD fetch;
//! - only the five predefined entities and numeric character references are decoded;
//! - hard limits on the file size, the nesting depth and the number of elements;
//! - attributes are checked for well-formedness and dropped (config.xml carries data in elements);
//! - no recursion (an explicit stack), so deep nesting cannot overflow the stack.

use anyhow::{bail, Result};

/// Largest config.xml accepted (a big real one with many certificates is a few MB).
pub const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 48;
const MAX_NODES: usize = 400_000;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Node {
    pub name: String,
    /// Text of the element (CDATA included), trimmed.
    pub text: String,
    pub kids: Vec<Node>,
}

impl Node {
    pub fn kid(&self, name: &str) -> Option<&Node> {
        self.kids.iter().find(|k| k.name == name)
    }

    pub fn kids_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.kids.iter().filter(move |k| k.name == name)
    }

    /// `a/b/c` below this node.
    pub fn at(&self, path: &str) -> Option<&Node> {
        let mut n = self;
        for p in path.split('/') {
            n = n.kid(p)?;
        }
        Some(n)
    }

    /// Trimmed, non-empty text of the element at `path`.
    pub fn t(&self, path: &str) -> Option<&str> {
        self.at(path)
            .map(|n| n.text.as_str())
            .filter(|s| !s.is_empty())
    }

    /// pfSense writes a flag as an empty element (`<enable/>`), OPNsense as `1`/`0`:
    /// present and not `0`/`no`/`false`/`off`.
    pub fn on(&self, name: &str) -> bool {
        self.kid(name).is_some_and(|k| {
            !matches!(
                k.text.to_ascii_lowercase().as_str(),
                "0" | "no" | "false" | "off"
            )
        })
    }

    /// Element count of the subtree (this node included).
    pub fn count(&self) -> usize {
        1 + self.kids.iter().map(Node::count).sum::<usize>()
    }
}

fn decode(s: &str) -> Result<String> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p + 1..];
        let Some(end) = rest.find(';') else {
            bail!("XML: '&' without ';'");
        };
        let ent = &rest[..end];
        match ent {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = ent.strip_prefix('#') {
                    d.parse::<u32>().ok()
                } else {
                    None
                };
                match n.and_then(char::from_u32) {
                    Some(c) if c != '\0' => out.push(c),
                    _ => bail!("XML: entity &{ent}; is not allowed (only the five predefined ones and numeric references)"),
                }
            }
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn check_attrs(a: &str) -> Result<()> {
    // name="value" pairs separated by white space; the values are not used
    let mut s = a.trim();
    while !s.is_empty() {
        let Some(eq) = s.find('=') else {
            bail!("XML: malformed attribute list");
        };
        let name = s[..eq].trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            bail!("XML: malformed attribute name");
        }
        let v = s[eq + 1..].trim_start();
        let Some(q) = v.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            bail!("XML: attribute value without quotes");
        };
        let Some(close) = v[1..].find(q) else {
            bail!("XML: unterminated attribute value");
        };
        s = v[close + 2..].trim_start();
    }
    Ok(())
}

#[allow(clippy::manual_strip)]
pub fn parse_xml(s: &str) -> Result<Node> {
    if s.len() as u64 > MAX_BYTES {
        bail!("config.xml is {} bytes, the limit is {MAX_BYTES}", s.len());
    }
    let b = s.as_bytes();
    let mut i = if s.starts_with('\u{feff}') { 3 } else { 0 };
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut nodes = 0usize;

    fn finish(mut n: Node, stack: &mut [Node], root: &mut Option<Node>) -> Result<()> {
        n.text = n.text.trim().to_string();
        match stack.last_mut() {
            Some(p) => p.kids.push(n),
            None => {
                if root.is_some() {
                    bail!("XML: more than one root element");
                }
                *root = Some(n);
            }
        }
        Ok(())
    }

    while i < b.len() {
        if b[i] != b'<' {
            let end = s[i..].find('<').map(|p| i + p).unwrap_or(b.len());
            let t = &s[i..end];
            match stack.last_mut() {
                Some(top) => top.text.push_str(&decode(t)?),
                None if t.trim().is_empty() => {}
                None => bail!("XML: text outside the root element"),
            }
            i = end;
            continue;
        }
        let rest = &s[i..];
        if rest.starts_with("<!--") {
            let Some(e) = rest[4..].find("-->") else {
                bail!("XML: unterminated comment");
            };
            i += 4 + e + 3;
        } else if rest.starts_with("<![CDATA[") {
            let Some(e) = rest[9..].find("]]>") else {
                bail!("XML: unterminated CDATA");
            };
            let Some(top) = stack.last_mut() else {
                bail!("XML: CDATA outside the root element");
            };
            top.text.push_str(&rest[9..9 + e]);
            i += 9 + e + 3;
        } else if rest.starts_with("<?") {
            let Some(e) = rest.find("?>") else {
                bail!("XML: unterminated processing instruction");
            };
            i += e + 2;
        } else if rest.starts_with("<!") {
            bail!("XML: DOCTYPE / ENTITY declarations are refused (no external entities, no entity expansion)");
        } else if rest.starts_with("</") {
            let Some(e) = rest.find('>') else {
                bail!("XML: unterminated end tag");
            };
            let name = rest[2..e].trim();
            let Some(n) = stack.pop() else {
                bail!("XML: end tag </{name}> without start");
            };
            if n.name != name {
                bail!("XML: <{}> closed by </{name}>", n.name);
            }
            finish(n, &mut stack, &mut root)?;
            i += e + 1;
        } else {
            // start tag: find the closing '>' outside quotes
            let mut q: Option<u8> = None;
            let mut j = 1;
            let rb = rest.as_bytes();
            while j < rb.len() {
                match (q, rb[j]) {
                    (None, b'"') | (None, b'\'') => q = Some(rb[j]),
                    (Some(c), x) if c == x => q = None,
                    (None, b'>') => break,
                    _ => {}
                }
                j += 1;
            }
            if j >= rb.len() {
                bail!("XML: unterminated start tag");
            }
            let mut inner = &rest[1..j];
            let selfclose = inner.ends_with('/');
            if selfclose {
                inner = &inner[..inner.len() - 1];
            }
            let (name, attrs) = match inner.find(char::is_whitespace) {
                Some(p) => (&inner[..p], &inner[p..]),
                None => (inner, ""),
            };
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
            {
                bail!("XML: bad element name {name:?}");
            }
            check_attrs(attrs)?;
            nodes += 1;
            if nodes > MAX_NODES {
                bail!("XML: more than {MAX_NODES} elements");
            }
            let n = Node {
                name: name.to_string(),
                ..Default::default()
            };
            if selfclose {
                finish(n, &mut stack, &mut root)?;
            } else {
                if stack.len() >= MAX_DEPTH {
                    bail!("XML: nesting deeper than {MAX_DEPTH}");
                }
                stack.push(n);
            }
            i += j + 1;
        }
    }
    if let Some(n) = stack.last() {
        bail!("XML: <{}> is never closed", n.name);
    }
    root.ok_or_else(|| anyhow::anyhow!("XML: no root element"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_elements_flags_cdata_and_entities() {
        let n = parse_xml(
            "<?xml version=\"1.0\"?>\n<!-- c --><pfsense a=\"1\">\n <x><enable/><d><![CDATA[a <b> & c]]></d>\
             <e>1 &lt; 2 &#65; &#x42;</e><off>0</off></x></pfsense>",
        )
        .unwrap();
        assert_eq!(n.name, "pfsense");
        let x = n.kid("x").unwrap();
        assert!(x.on("enable") && !x.on("off") && !x.on("missing"));
        assert_eq!(x.t("d"), Some("a <b> & c"));
        assert_eq!(x.t("e"), Some("1 < 2 A B"));
        assert_eq!(n.t("x/e"), Some("1 < 2 A B"));
    }

    #[test]
    fn refuses_doctype_entities_and_bombs() {
        let evil = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><x>&a;</x>";
        assert!(parse_xml(evil).unwrap_err().to_string().contains("DOCTYPE"));
        let lol = "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]><lolz>&lol2;</lolz>";
        assert!(parse_xml(lol).is_err());
        // an entity without a declaration is refused too
        assert!(parse_xml("<x>&custom;</x>").is_err());
        assert!(parse_xml("<x>&#0;</x>").is_err());
    }

    #[test]
    fn limits_and_malformed_input() {
        let deep = "<a>".repeat(60) + &"</a>".repeat(60);
        assert!(parse_xml(&deep)
            .unwrap_err()
            .to_string()
            .contains("nesting"));
        let big = format!("<a>{}</a>", "x".repeat(MAX_BYTES as usize));
        assert!(parse_xml(&big).unwrap_err().to_string().contains("limit"));
        for bad in [
            "<a><b></a>",
            "<a>",
            "",
            "<a/><b/>",
            "text",
            "<a b=c/>",
            "<a b=\"1/>",
            "<a></b>",
        ] {
            assert!(parse_xml(bad).is_err(), "{bad:?} must be refused");
        }
    }
}
