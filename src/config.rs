use crate::auth::AuthEngine;
use crate::rules::{
    AccountFilter, AccountId, Action, CompiledChain, CompiledRule, EndpointFilter, PortFilter,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tracing_subscriber::filter::LevelFilter;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: RawServer,
    #[serde(default)]
    log: RawLog,
    #[serde(default)]
    auth: RawAuth,
    #[serde(default)]
    input: RawChain,
    #[serde(default)]
    output: RawChain,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    listen: SocketAddr,
    #[serde(default = "default_connect_timeout")]
    connect_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    idle_timeout_secs: u64,
    #[serde(default = "default_max_connections")]
    max_connections: usize,
}

fn default_connect_timeout() -> u64 {
    10
}
fn default_idle_timeout() -> u64 {
    300
}
fn default_max_connections() -> usize {
    4096
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLog {
    #[serde(default = "default_log_level")]
    level: String,
}

impl Default for RawLog {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    #[serde(default = "default_true")]
    require_auth: bool,
    #[serde(default)]
    anonymous_allow_ips: Option<String>,
    #[serde(default)]
    accounts: Vec<RawAccount>,
}

impl Default for RawAuth {
    fn default() -> Self {
        Self {
            require_auth: true,
            anonymous_allow_ips: None,
            accounts: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccount {
    username: String,
    password: String,
    #[serde(default)]
    allow_ips: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChain {
    #[serde(default)]
    default_action: Action,
    #[serde(default = "default_true")]
    log_default_drop: bool,
    #[serde(default)]
    rules: Vec<RawRule>,
}

impl Default for RawChain {
    fn default() -> Self {
        Self {
            default_action: Action::Drop,
            log_default_drop: true,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PortSpec {
    Single(u16),
    Expr(String),
}

impl PortSpec {
    fn into_string(self) -> String {
        match self {
            Self::Single(p) => p.to_string(),
            Self::Expr(s) => s,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default)]
    name: Option<String>,
    action: Action,
    #[serde(default)]
    log: bool,
    #[serde(default, alias = "src_ip", alias = "src")]
    srcip: Option<String>,
    #[serde(default, alias = "src_port")]
    srcport: Option<PortSpec>,
    #[serde(default, alias = "dst_ip", alias = "dst")]
    dstip: Option<String>,
    #[serde(default, alias = "dst_port")]
    dstport: Option<PortSpec>,
    #[serde(default)]
    account: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledConfig {
    pub listen: SocketAddr,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub log_level: LevelFilter,
    pub auth: AuthEngine,
    pub input: CompiledChain,
    pub output: CompiledChain,
}

impl CompiledConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(toml_str: &str) -> Result<Self, String> {
        let raw: RawConfig =
            toml::from_str(toml_str).map_err(|e| format!("TOML syntax/schema error: {e}"))?;

        if raw.server.connect_timeout_secs == 0 {
            return Err("server.connect_timeout_secs must be >= 1".into());
        }
        if raw.server.idle_timeout_secs == 0 {
            return Err("server.idle_timeout_secs must be >= 1".into());
        }
        if raw.server.max_connections == 0 {
            return Err("server.max_connections must be >= 1".into());
        }

        let log_level = parse_log_level(&raw.log.level)?;

        let anon_filter = raw
            .auth
            .anonymous_allow_ips
            .as_deref()
            .map(|s| EndpointFilter::parse(s, false))
            .transpose()
            .map_err(|e| format!("auth.anonymous_allow_ips: {e}"))?;

        let mut raw_accounts = Vec::with_capacity(raw.auth.accounts.len());
        for (idx, acc) in raw.auth.accounts.into_iter().enumerate() {
            let allow = acc
                .allow_ips
                .as_deref()
                .map(|s| EndpointFilter::parse(s, false))
                .transpose()
                .map_err(|e| format!("auth.accounts[{idx}] ('{}').allow_ips: {e}", acc.username))?;
            raw_accounts.push((acc.username, acc.password, allow));
        }

        let allow_anonymous = !raw.auth.require_auth;
        let (auth, account_map) =
            AuthEngine::new(raw.auth.require_auth, anon_filter, raw_accounts)?;

        let input = compile_chain("input", raw.input, &account_map, allow_anonymous, false)?;
        let output = compile_chain("output", raw.output, &account_map, allow_anonymous, true)?;

        Ok(Self {
            listen: raw.server.listen,
            connect_timeout: Duration::from_secs(raw.server.connect_timeout_secs),
            idle_timeout: Duration::from_secs(raw.server.idle_timeout_secs),
            max_connections: raw.server.max_connections,
            log_level,
            auth,
            input,
            output,
        })
    }
}

fn parse_log_level(s: &str) -> Result<LevelFilter, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(LevelFilter::OFF),
        "error" => Ok(LevelFilter::ERROR),
        "warn" | "warning" => Ok(LevelFilter::WARN),
        "info" => Ok(LevelFilter::INFO),
        "debug" => Ok(LevelFilter::DEBUG),
        "trace" => Ok(LevelFilter::TRACE),
        other => Err(format!(
            "invalid log.level '{other}' (expected off, error, warn, info, debug, trace)"
        )),
    }
}

fn compile_chain(
    chain_name: &str,
    raw: RawChain,
    account_map: &HashMap<String, AccountId>,
    allow_anonymous: bool,
    allow_dst: bool,
) -> Result<CompiledChain, String> {
    let mut rules = Vec::with_capacity(raw.rules.len());
    for (idx, r) in raw.rules.into_iter().enumerate() {
        let prefix = match &r.name {
            Some(n) => format!("{chain_name}.rules[{idx}] ('{n}')"),
            None => format!("{chain_name}.rules[{idx}]"),
        };

        if !allow_dst && (r.dstip.is_some() || r.dstport.is_some()) {
            return Err(format!(
                "{prefix}: dstip/dstport cannot be used in pre-DNS input chain; place destination filters in [[output.rules]]"
            ));
        }

        let src_ip = r
            .srcip
            .as_deref()
            .map(|s| EndpointFilter::parse(s, true))
            .transpose()
            .map_err(|e| format!("{prefix}.srcip: {e}"))?;

        let src_port = r
            .srcport
            .map(|p| PortFilter::parse(&p.into_string()))
            .transpose()
            .map_err(|e| format!("{prefix}.srcport: {e}"))?;

        let dst_ip = r
            .dstip
            .as_deref()
            .map(|s| EndpointFilter::parse(s, true))
            .transpose()
            .map_err(|e| format!("{prefix}.dstip: {e}"))?;

        let dst_port = r
            .dstport
            .map(|p| PortFilter::parse(&p.into_string()))
            .transpose()
            .map_err(|e| format!("{prefix}.dstport: {e}"))?;

        let account = r
            .account
            .as_deref()
            .map(|s| AccountFilter::parse(s, account_map, allow_anonymous))
            .transpose()
            .map_err(|e| format!("{prefix}.account: {e}"))?;

        rules.push(CompiledRule {
            index: idx,
            name: r.name,
            action: r.action,
            log: r.log,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            account,
        });
    }

    Ok(CompiledChain {
        default_action: raw.default_action,
        log_default_drop: raw.log_default_drop,
        rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_fields_and_bad_refs() {
        let bad_field = r#"
            [server]
            listen = "127.0.0.1:1080"
            [auth]
            require_auth = false
            [[output.rules]]
            action = "accept"
            dst_ips = "1.1.1.1"
        "#;
        assert!(CompiledConfig::from_toml_str(bad_field).is_err());

        let dst_in_input = r#"
            [server]
            listen = "127.0.0.1:1080"
            [auth]
            require_auth = false
            [[input.rules]]
            action = "accept"
            dstip = "!192.168.0.0/16"
        "#;
        assert!(CompiledConfig::from_toml_str(dst_in_input).is_err());

        let bad_account = r#"
            [server]
            listen = "127.0.0.1:1080"
            [[auth.accounts]]
            username = "app1"
            password = "secret"
            [[output.rules]]
            action = "accept"
            account = "typo_user"
        "#;
        assert!(CompiledConfig::from_toml_str(bad_account).is_err());
    }
}
