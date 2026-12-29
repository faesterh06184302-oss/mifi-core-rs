use crate::config::{Config, Provider};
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

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub domains: Vec<String>,
    pub suffixes: Vec<String>,
    pub keywords: Vec<String>,
    pub cidrs: Vec<(u32, u8)>,
}

pub fn parse_rule(line: &str) -> Option<Rule> {
    let s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
    if parts.len() >= 3 {
        Some(Rule {
            kind: parts[0].to_string(),
            value: parts[1].to_string(),
            policy: parts[2].to_string(),
            no_resolve: parts.iter().any(|p| *p == "no-resolve"),
        })
    } else if parts.len() == 2 {
        Some(Rule { kind: parts[0].to_string(), value: parts[1].to_string(), policy: "MATCH".to_string(), no_resolve: false })
    } else {
        None
    }
}

pub fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().ok()?),
        None => (s, 32u8),
    };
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

fn add_entry(set: &mut RuleSet, entry: &str) {
    let e = entry.trim();
    if e.is_empty() || e.starts_with('#') {
        return;
    }
    if e.contains('/') && e.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        if let Some(c) = parse_cidr(e) {
            set.cidrs.push(c);
            return;
        }
    }
    let e = e.trim_start_matches("+.").trim_start_matches('.');
    if let Some(rest) = e.strip_prefix("*.") {
        set.suffixes.push(rest.to_ascii_lowercase());
    } else if e.contains('*') || e.contains('?') {
        set.domains.push(e.to_ascii_lowercase());
    } else if set.domains.is_empty() && set.suffixes.is_empty() {
        set.suffixes.push(e.to_ascii_lowercase());
    } else {
        set.domains.push(e.to_ascii_lowercase());
    }
}

pub fn load_provider(dir: &Path, name: &str, p: &Provider) -> RuleSet {
    let mut set = RuleSet::default();
    if p.format == "mrs" {
        // mrs (mihomo rule-set binary) is not supported by this minimal rewrite yet.
        eprintln!("[rules] provider {name}: format mrs not supported yet, skipped");
        return set;
    }
    let path = dir.join(&p.path);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[rules] provider {name}: cant read {}: {e}", path.display());
            return set;
        }
    };
    if p.format == "yaml" || p.behavior == "domain" && content.contains("payload:") {
        if let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(&content) {
            if let Some(list) = v.get("payload").and_then(|x| x.as_sequence()) {
                for it in list {
                    if let Some(s) = it.as_str() {
                        add_entry(&mut set, s);
                    }
                }
            }
        }
    } else {
        for line in content.lines() {
            add_entry(&mut set, line);
        }
    }
    set
}

pub fn load_sets(cfg: &Config, dir: &Path) -> HashMap<String, RuleSet> {
    let mut out = HashMap::new();
    for (name, p) in &cfg.rule_providers {
        out.insert(name.clone(), load_provider(dir, name, p));
    }
    out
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

pub fn set_matches(set: &RuleSet, domain: Option<&str>, ip: Option<Ipv4Addr>) -> bool {
    if let Some(d) = domain {
        let d = d.to_ascii_lowercase();
        for x in &set.domains {
            if x.contains('*') || x.contains('?') {
                if wildcard_match(x, &d) {
                    return true;
                }
            } else if x == &d {
                return true;
            }
        }
        for x in &set.suffixes {
            if d == *x || d.ends_with(&format!(".{x}")) {
                return true;
            }
        }
        for x in &set.keywords {
            if d.contains(x) {
                return true;
            }
        }
    }
    if let Some(ip) = ip {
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
        "DOMAIN-WILDCARD" => domain.map(|d| wildcard_match(&v.to_ascii_lowercase(), &d.to_ascii_lowercase())).unwrap_or(false),
        "IP-CIDR" => {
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
