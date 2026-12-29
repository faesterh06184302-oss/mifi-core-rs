use crate::config::{Config, Provider};
use crate::mrs;
use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Rule {
    pub kind: String,
    pub value: String,
    pub policy: String,
    pub no_resolve: bool,
}

#[derive(Debug, Default)]
pub struct RuleSet {
    /// Provider behaviour ("domain" / "ipcidr" / "classical"), kept for the API.
    pub behavior: String,
    pub domains: Vec<String>,
    pub suffixes: Vec<String>,
    pub subonly: Vec<String>,
    pub wildcards: Vec<String>,
    pub keywords: Vec<String>,
    pub cidrs: Vec<(u32, u8)>,
    pub mrs_cidr: Option<mrs::CidrSet>,
    pub mrs_domain: Option<mrs::DomainSet>,
}

impl RuleSet {
    pub fn domain_count(&self) -> usize {
        self.domains.len() + self.suffixes.len() + self.subonly.len() + self.wildcards.len() + self.keywords.len()
    }

    /// Approximate heap bytes owned by this set (strings + vec buffers + mrs structures).
    /// Approximate number of entries for the API /providers/rules display.
    pub fn rule_count(&self) -> usize {
        if let Some(d) = &self.mrs_domain {
            return d.len_entries();
        }
        if let Some(c) = &self.mrs_cidr {
            return c.len();
        }
        self.domain_count() + self.cidrs.len()
    }

    pub fn memory_bytes(&self) -> usize {
        fn sv(v: &Vec<String>) -> usize {
            v.iter().map(|x| x.len()).sum::<usize>() + v.capacity() * std::mem::size_of::<String>()
        }
        let mut n = sv(&self.domains) + sv(&self.suffixes) + sv(&self.subonly) + sv(&self.wildcards) + sv(&self.keywords);
        n += self.cidrs.capacity() * std::mem::size_of::<(u32, u8)>();
        if let Some(d) = &self.mrs_domain {
            let (l, b, s2) = d.parts_bytes();
            if std::env::var_os("MIFI_MEMSTATS").is_some() {
                eprintln!("[memstats]   domain parts: leaves={l} bitmap={b} labels={s2}");
            }
            n += d.memory_bytes();
        }
        if let Some(c) = &self.mrs_cidr {
            n += c.memory_bytes();
        }
        n
    }
}

fn is_cidr_entry(e: &str) -> bool {
    e.contains('/') && e.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) && parse_cidr(e).is_some()
}

/// Adds one entry of a *domain / ipcidr* behaviour provider.
fn add_pattern(set: &mut RuleSet, entry: &str) {
    let e = entry.trim();
    if e.is_empty() || e.starts_with('#') {
        return;
    }
    if is_cidr_entry(e) {
        if let Some(c) = parse_cidr(e) {
            set.cidrs.push(c);
        }
        return;
    }
    let lower = e.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("+.") {
        if !rest.is_empty() {
            set.suffixes.push(rest.to_string());
        }
    } else if let Some(rest) = lower.strip_prefix('.') {
        if !rest.is_empty() {
            set.subonly.push(rest.to_string());
        }
    } else if lower.contains('*') || lower.contains('?') {
        set.wildcards.push(lower);
    } else {
        set.domains.push(lower);
    }
}

fn add_rule_line(set: &mut RuleSet, line: &str) {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return;
    }
    let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
    if parts.len() < 2 {
        // Plain domain/pattern inside a classical set is tolerated.
        add_pattern(set, s);
        return;
    }
    // Rule lines look like "DOMAIN,x[,policy]" — some in-house lists omit the
    // policy; we only use the type + value here.
    let kind = parts[0].to_ascii_uppercase();
    let val = parts[1];
    match kind.as_str() {
        "DOMAIN" => set.domains.push(val.to_ascii_lowercase()),
        "DOMAIN-SUFFIX" => set.suffixes.push(val.to_ascii_lowercase()),
        "DOMAIN-KEYWORD" => set.keywords.push(val.to_ascii_lowercase()),
        "DOMAIN-WILDCARD" => set.wildcards.push(val.to_ascii_lowercase()),
        "IP-CIDR" | "SRC-IP-CIDR" => {
            if let Some(c) = parse_cidr(val) {
                set.cidrs.push(c);
            }
        }
        "IP-CIDR6" | "SRC-IP-CIDR6" => {} // IPv6 is disabled on the device
        _ => add_pattern(set, s),
    }
}

pub fn parse_rule(line: &str) -> Option<Rule> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
    if parts.len() >= 3 {
        Some(Rule {
            kind: parts[0].to_ascii_uppercase(),
            value: parts[1].to_string(),
            policy: parts[2].to_string(),
            no_resolve: parts.iter().any(|p| *p == "no-resolve"),
        })
    } else if parts.len() == 2 {
        // "MATCH,<policy>"
        Some(Rule { kind: parts[0].to_ascii_uppercase(), value: String::new(), policy: parts[1].to_string(), no_resolve: false })
    } else {
        None
    }
}

pub fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().ok()?),
        None => (s, 32u8),
    };
    if bits > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip.parse().ok()?;
    Some((u32::from(ip), bits))
}

pub fn in_cidr(ip: Ipv4Addr, base: u32, bits: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let mask = if bits >= 32 { u32::MAX } else { !((1u32 << (32 - bits)) - 1) };
    (u32::from(ip) & mask) == (base & mask)
}

pub fn load_provider(dir: &Path, name: &str, p: &Provider) -> RuleSet {
    let mut set = RuleSet::default();
    set.behavior = p.behavior.clone();
    let path = dir.join(&p.path);
    let is_mrs = p.format.eq_ignore_ascii_case("mrs") || p.path.to_ascii_lowercase().ends_with(".mrs");
    if is_mrs {
        match mrs::decode_file(&path) {
            Ok(mrs::MrsSet::Domain(ds)) => {
                if p.behavior != "domain" && p.behavior != "classical" {
                    eprintln!("[rules] provider {name}: mrs behavior domain but config says {}", p.behavior);
                }
                set.mrs_domain = Some(ds);
            }
            Ok(mrs::MrsSet::Cidr(cs)) => set.mrs_cidr = Some(cs),
            Err(e) => {
                eprintln!("[rules] provider {name}: mrs decode failed: {e:#}");
            }
        }
        return set;
    }
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[rules] provider {name}: cant read {}: {e}", path.display());
            return set;
        }
    };
    if p.format == "yaml" || content.contains("payload:") {
        if let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(&content) {
            if let Some(list) = v.get("payload").and_then(|x| x.as_sequence()) {
                for it in list {
                    if let Some(s) = it.as_str() {
                        if p.behavior == "classical" {
                            add_rule_line(&mut set, s);
                        } else {
                            add_pattern(&mut set, s);
                        }
                    }
                }
            }
        }
    } else if p.behavior == "classical" {
        for line in content.lines() {
            add_rule_line(&mut set, line);
        }
    } else {
        for line in content.lines() {
            add_pattern(&mut set, line);
        }
    }
    set
}

pub fn load_sets(cfg: &Config, dir: &Path) -> (HashMap<String, RuleSet>, usize, usize) {
    let mut out = HashMap::new();
    let mut ok = 0usize;
    let mut empty = 0usize;
    for (name, p) in &cfg.rule_providers {
        let set = load_provider(dir, name, p);
        let mrs_ok = set.mrs_domain.is_some() || set.mrs_cidr.is_some();
        if mrs_ok || set.domain_count() > 0 || set.cidrs.len() > 0 {
            ok += 1;
        } else {
            empty += 1;
            eprintln!("[rules] provider {name}: loaded EMPTY (missing file or unsupported format)");
        }
        out.insert(name.clone(), set);
    }
    (out, ok, empty)
}

pub fn parse_rules(cfg: &Config) -> Vec<Rule> {
    cfg.rules.iter().filter_map(|l| parse_rule(l)).collect()
}

pub fn wildcard_match(pattern: &str, s: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti, mut star, mut mark) = (0usize, 0usize, usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Domain-pattern wildcard where `*` matches exactly one DNS label (no dots).
pub fn label_wildcard_match(pattern: &str, domain: &str) -> bool {
    let pl: Vec<&str> = pattern.split('.').collect();
    let dl: Vec<&str> = domain.split('.').collect();
    if pl.len() != dl.len() {
        return false;
    }
    pl.iter().zip(dl.iter()).all(|(p, d)| *p == "*" || p == d)
}

pub fn set_matches(set: &RuleSet, domain: Option<&str>, ip: Option<Ipv4Addr>) -> bool {
    if let Some(d) = domain {
        if let Some(ds) = &set.mrs_domain {
            if ds.has(d) {
                return true;
            }
        }
        let d = d.to_ascii_lowercase();
        for x in &set.domains {
            if x == &d {
                return true;
            }
        }
        for x in &set.suffixes {
            if d == *x || d.ends_with(&format!(".{x}")) {
                return true;
            }
        }
        for x in &set.subonly {
            if d.ends_with(&format!(".{x}")) {
                return true;
            }
        }
        for x in &set.wildcards {
            if x.contains('*') || x.contains('?') {
                if label_wildcard_match(x, &d) {
                    return true;
                }
            }
        }
        for x in &set.keywords {
            if d.contains(x.as_str()) {
                return true;
            }
        }
    }
    if let Some(ip) = ip {
        if let Some(cs) = &set.mrs_cidr {
            if cs.contains(u32::from(ip)) {
                return true;
            }
        }
        for (base, bits) in &set.cidrs {
            if in_cidr(ip, *base, *bits) {
                return true;
            }
        }
    }
    false
}

pub fn match_rule(r: &Rule, domain: Option<&str>, ip: Option<Ipv4Addr>, sets: &HashMap<String, RuleSet>) -> bool {
    let v = &r.value;
    match r.kind.as_str() {
        "DOMAIN" => domain.map(|d| d.eq_ignore_ascii_case(v)).unwrap_or(false),
        "DOMAIN-SUFFIX" => domain
            .map(|d| {
                let d = d.to_ascii_lowercase();
                let v = v.to_ascii_lowercase();
                d == v || d.ends_with(&format!(".{v}"))
            })
            .unwrap_or(false),
        "DOMAIN-KEYWORD" => domain.map(|d| d.to_ascii_lowercase().contains(&v.to_ascii_lowercase())).unwrap_or(false),
        "DOMAIN-WILDCARD" => domain.map(|d| label_wildcard_match(&v.to_ascii_lowercase(), &d.to_ascii_lowercase())).unwrap_or(false),
        "IP-CIDR" | "SRC-IP-CIDR" => {
            if let (Some(ip), Some((base, bits))) = (ip, parse_cidr(v)) {
                in_cidr(ip, base, bits)
            } else {
                false
            }
        }
        "RULE-SET" => sets.get(v).map(|s| set_matches(s, domain, ip)).unwrap_or(false),
        "MATCH" => true,
        _ => false,
    }
}

pub fn evaluate(rules: &[Rule], sets: &HashMap<String, RuleSet>, domain: Option<&str>, ip: Option<Ipv4Addr>) -> String {
    for r in rules {
        if match_rule(r, domain, ip, sets) {
            return r.policy.clone();
        }
    }
    "DIRECT".to_string()
}

pub fn load_config(path: &Path) -> Result<Config> {
    let text = fs::read_to_string(path)?;
    let cfg: Config = serde_yaml::from_str(&text)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_parsing_match() {
        let r = parse_rule("MATCH,节点选择").unwrap();
        assert_eq!(r.kind, "MATCH");
        assert_eq!(r.policy, "节点选择");
        assert_eq!(r.value, "");
        let r = parse_rule("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve").unwrap();
        assert!(r.no_resolve);
        assert_eq!(r.policy, "DIRECT");
    }

    #[test]
    fn classical_rule_lines() {
        let mut set = RuleSet::default();
        add_rule_line(&mut set, "DOMAIN,ai-gateway.vercel.sh");
        add_rule_line(&mut set, "DOMAIN-SUFFIX,openai.com");
        add_rule_line(&mut set, "DOMAIN-KEYWORD,claude");
        add_rule_line(&mut set, "IP-CIDR,203.0.113.0/24");
        assert!(set_matches(&set, Some("ai-gateway.vercel.sh"), None));
        assert!(set_matches(&set, Some("api.openai.com"), None));
        assert!(set_matches(&set, Some("my-claude-proxy.example"), None));
        assert!(set_matches(&set, None, Some(Ipv4Addr::new(203, 0, 113, 7))));
        assert!(!set_matches(&set, Some("example.org"), Some(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn suffix_and_wildcard_semantics() {
        let mut set = RuleSet::default();
        add_pattern(&mut set, "+.example.com");
        add_pattern(&mut set, ".onlysub.example.org");
        add_pattern(&mut set, "*.wild.example.net");
        add_pattern(&mut set, "exact.example.io");
        assert!(set_matches(&set, Some("example.com"), None));
        assert!(set_matches(&set, Some("a.b.example.com"), None));
        assert!(!set_matches(&set, Some("badexample.com"), None));
        assert!(set_matches(&set, Some("x.onlysub.example.org"), None));
        assert!(!set_matches(&set, Some("onlysub.example.org"), None));
        assert!(set_matches(&set, Some("a.wild.example.net"), None));
        assert!(!set_matches(&set, Some("a.b.wild.example.net"), None));
        assert!(set_matches(&set, Some("exact.example.io"), None));
        assert!(!set_matches(&set, Some("x.exact.example.io"), None));
    }
}
