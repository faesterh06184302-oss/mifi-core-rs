use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize, Debug, Clone)]
pub struct Config {
    #[serde(rename = "mixed-port", default)]
    pub mixed_port: Option<u16>,
    #[serde(rename = "redir-port", default)]
    pub redir_port: Option<u16>,
    #[serde(rename = "external-controller", default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(rename = "proxy-groups", default)]
    pub proxy_groups: Vec<Group>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(rename = "rule-providers", default)]
    pub rule_providers: HashMap<String, Provider>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct DnsConfig {
    #[serde(default)]
    pub enable: Option<bool>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(rename = "enhanced-mode", default)]
    pub enhanced_mode: Option<String>,
    #[serde(rename = "fake-ip-range", default)]
    pub fake_ip_range: Option<String>,
    #[serde(default)]
    pub nameserver: Vec<String>,
    #[serde(rename = "default-nameserver", default)]
    pub default_nameserver: Vec<String>,
    #[serde(rename = "proxy-server-nameserver", default)]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(rename = "direct-nameserver", default)]
    pub direct_nameserver: Vec<String>,
    #[serde(rename = "fake-ip-filter", default)]
    pub fake_ip_filter: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Proxy {
    pub name: String,
    #[serde(rename = "type")]
    pub ptype: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Group {
    pub name: String,
    #[serde(rename = "type")]
    pub gtype: String,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Provider {
    #[serde(default)]
    pub behavior: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub interval: Option<u32>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}
