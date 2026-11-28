use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::RangeInclusive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(pub u16);

impl AccountId {
    pub const ANONYMOUS: Self = Self(0);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    #[default]
    Drop,
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("accept"),
            Self::Drop => f.write_str("drop"),
        }
    }
}

/// Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into `IpAddr::V4` so mapped
/// addresses can never bypass IPv4 ACLs.
#[inline]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn canonical_net(net: IpNet) -> IpNet {
    match net.trunc() {
        IpNet::V4(v4) => IpNet::V4(v4),
        IpNet::V6(v6) => {
            if let Some(v4) = v6.addr().to_ipv4_mapped()
                && v6.prefix_len() >= 96
                && let Ok(mapped) = Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(mapped.trunc());
            }
            IpNet::V6(v6)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct V4Item {
    net: u32,
    mask: u32,
    port_min: u16,
    port_max: u16,
}

impl V4Item {
    #[inline]
    fn matches(self, ip: u32, port: u16) -> bool {
        (ip & self.mask) == self.net && port >= self.port_min && port <= self.port_max
    }
}

#[derive(Debug, Clone, Copy)]
struct V6Item {
    net: u128,
    mask: u128,
    port_min: u16,
    port_max: u16,
}

impl V6Item {
    #[inline]
    fn matches(self, ip: u128, port: u16) -> bool {
        (ip & self.mask) == self.net && port >= self.port_min && port <= self.port_max
    }
}

#[derive(Debug, Clone)]
pub struct EndpointFilter {
    inverted: bool,
    v4: Vec<V4Item>,
    v6: Vec<V6Item>,
}

impl EndpointFilter {
    pub fn parse(raw: &str, allow_port: bool) -> Result<Self, String> {
        let (inverted, items) = split_filter_list(raw)?;
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for item in items {
            let (net, port) = parse_endpoint_item(item, allow_port)?;
            let (port_min, port_max) = match port {
                Some(r) => (*r.start(), *r.end()),
                None => (0, u16::MAX),
            };
            match net {
                IpNet::V4(n) => v4.push(V4Item {
                    net: u32::from(n.network()),
                    mask: u32::from(n.netmask()),
                    port_min,
                    port_max,
                }),
                IpNet::V6(n) => v6.push(V6Item {
                    net: u128::from(n.network()),
                    mask: u128::from(n.netmask()),
                    port_min,
                    port_max,
                }),
            }
        }
        Ok(Self { inverted, v4, v6 })
    }

    #[inline]
    pub fn matches(&self, ip: IpAddr, port: u16) -> bool {
        self.matches_bits(IpBits::from_ip(ip), port)
    }

    #[inline]
    fn matches_bits(&self, ip: IpBits, port: u16) -> bool {
        let hit = match ip {
            IpBits::V4(bits) => self.v4.iter().any(|it| it.matches(bits, port)),
            IpBits::V6(bits) => self.v6.iter().any(|it| it.matches(bits, port)),
        };
        if self.inverted { !hit } else { hit }
    }

    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.matches_bits(IpBits::from_ip(ip), 0)
    }
}

#[derive(Debug, Clone, Copy)]
enum IpBits {
    V4(u32),
    V6(u128),
}

impl IpBits {
    #[inline]
    fn from_ip(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => Self::V4(u32::from(v4)),
            IpAddr::V6(v6) => Self::V6(u128::from(v6)),
        }
    }
}
#[derive(Debug, Clone, Copy)]
struct PortRange {
    min: u16,
    max: u16,
}

#[derive(Debug, Clone)]
pub struct PortFilter {
    inverted: bool,
    ranges: Vec<PortRange>,
}

impl PortFilter {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (inverted, items) = split_filter_list(raw)?;
        let mut ranges = Vec::with_capacity(items.len());
        for item in items {
            let r = parse_port_range(item)?;
            ranges.push(PortRange {
                min: *r.start(),
                max: *r.end(),
            });
        }
        Ok(Self { inverted, ranges })
    }

    #[inline]
    pub fn matches(&self, port: u16) -> bool {
        let hit = self.ranges.iter().any(|r| port >= r.min && port <= r.max);
        if self.inverted { !hit } else { hit }
    }
}

#[derive(Debug, Clone)]
pub struct AccountFilter {
    inverted: bool,
    bits_lo: u64,
    overflow: Vec<AccountId>,
}

impl AccountFilter {
    pub fn parse(
        raw: &str,
        account_map: &HashMap<String, AccountId>,
        allow_anonymous: bool,
    ) -> Result<Self, String> {
        let (inverted, items) = split_filter_list(raw)?;
        let mut bits_lo = 0u64;
        let mut overflow = Vec::new();
        for name in items {
            let id = if name == "anonymous" {
                if !allow_anonymous {
                    return Err(
                        "account 'anonymous' cannot match when auth.require_auth = true".into(),
                    );
                }
                AccountId::ANONYMOUS
            } else if let Some(&id) = account_map.get(name) {
                id
            } else {
                return Err(format!("unknown account '{name}'"));
            };

            if id.0 < 64 {
                bits_lo |= 1u64 << id.0;
            } else if !overflow.contains(&id) {
                overflow.push(id);
            }
        }
        Ok(Self {
            inverted,
            bits_lo,
            overflow,
        })
    }

    #[inline]
    pub fn matches(&self, id: AccountId) -> bool {
        let hit = if id.0 < 64 {
            (self.bits_lo & (1u64 << id.0)) != 0
        } else {
            self.overflow.contains(&id)
        };
        if self.inverted { !hit } else { hit }
    }
}

fn split_filter_list(raw: &str) -> Result<(bool, Vec<&str>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("filter cannot be empty (omit field to match all)".into());
    }
    let (inverted, rest) = match trimmed.strip_prefix('!') {
        Some(r) => (true, r.trim()),
        None => (false, trimmed),
    };
    if rest.is_empty() {
        return Err("filter has '!' without any value".into());
    }
    let mut out = Vec::new();
    for part in rest.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(format!("empty element in filter '{raw}'"));
        }
        if item.starts_with('!') {
            return Err(format!(
                "unexpected '!' on '{item}' in '{raw}'; a single leading '!' negates the entire comma list"
            ));
        }
        out.push(item);
    }
    Ok((inverted, out))
}

fn parse_endpoint_item(
    item: &str,
    allow_port: bool,
) -> Result<(IpNet, Option<RangeInclusive<u16>>), String> {
    let (addr_part, port_part) = if let Some(rest) = item.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in '{item}'"))?;
        let port_str = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err(format!("invalid suffix '{after}' after ']' in '{item}'"));
        };
        (inside, port_str)
    } else if let Ok(net) = parse_ip_or_net(item) {
        return Ok((net, None));
    } else if let Some((left, right)) = item.split_once(':')
        && !right.contains(':')
    {
        (left, Some(right))
    } else {
        return Err(format!("invalid IP/CIDR '{item}'"));
    };

    if port_part.is_some() && !allow_port {
        return Err(format!("port suffix is not allowed in '{item}'"));
    }

    let net = parse_ip_or_net(addr_part)?;
    let port = match port_part {
        Some(p) => Some(parse_port_range(p)?),
        None => None,
    };
    Ok((net, port))
}

fn parse_ip_or_net(s: &str) -> Result<IpNet, String> {
    if s.contains('/') {
        let net: IpNet = s.parse().map_err(|e| format!("invalid CIDR '{s}': {e}"))?;
        Ok(canonical_net(net))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|e| format!("invalid IP address '{s}': {e}"))?;
        let ip = canonical_ip(ip);
        Ok(match ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::from(v4)),
            IpAddr::V6(v6) => IpNet::V6(v6.into()),
        })
    }
}

pub fn parse_port_range(s: &str) -> Result<RangeInclusive<u16>, String> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let start = parse_nonzero_port(a.trim(), s)?;
        let end = parse_nonzero_port(b.trim(), s)?;
        if start > end {
            return Err(format!("invalid port range '{s}': start > end"));
        }
        Ok(start..=end)
    } else {
        let p = parse_nonzero_port(s, s)?;
        Ok(p..=p)
    }
}

fn parse_nonzero_port(part: &str, full: &str) -> Result<u16, String> {
    let p: u16 = part
        .parse()
        .map_err(|_| format!("invalid port '{full}' (expected 1..=65535)"))?;
    if p == 0 {
        return Err(format!("port 0 is not allowed in '{full}'"));
    }
    Ok(p)
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub index: usize,
    pub name: Option<String>,
    pub action: Action,
    pub log: bool,
    pub src_ip: Option<EndpointFilter>,
    pub src_port: Option<PortFilter>,
    pub dst_ip: Option<EndpointFilter>,
    pub dst_port: Option<PortFilter>,
    pub account: Option<AccountFilter>,
}

#[derive(Debug, Clone, Copy)]
pub struct Decision<'a> {
    pub action: Action,
    pub log: bool,
    pub rule_index: Option<usize>,
    pub rule_name: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct CompiledChain {
    pub default_action: Action,
    pub log_default_drop: bool,
    pub rules: Vec<CompiledRule>,
}

impl CompiledChain {
    #[inline]
    pub fn eval_input(&self, src_ip: IpAddr, src_port: u16, account: AccountId) -> Decision<'_> {
        let src_bits = IpBits::from_ip(src_ip);
        for rule in &self.rules {
            if rule.account.as_ref().is_some_and(|f| !f.matches(account)) {
                continue;
            }
            if rule.src_port.as_ref().is_some_and(|f| !f.matches(src_port)) {
                continue;
            }
            if rule
                .src_ip
                .as_ref()
                .is_some_and(|f| !f.matches_bits(src_bits, src_port))
            {
                continue;
            }
            return Decision {
                action: rule.action,
                log: rule.log,
                rule_index: Some(rule.index),
                rule_name: rule.name.as_deref(),
            };
        }
        self.default_decision()
    }

    #[inline]
    pub fn eval_output(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        account: AccountId,
    ) -> Decision<'_> {
        let src_bits = IpBits::from_ip(src_ip);
        let dst_bits = IpBits::from_ip(dst_ip);
        for rule in &self.rules {
            if rule.account.as_ref().is_some_and(|f| !f.matches(account)) {
                continue;
            }
            if rule.dst_port.as_ref().is_some_and(|f| !f.matches(dst_port)) {
                continue;
            }
            if rule.src_port.as_ref().is_some_and(|f| !f.matches(src_port)) {
                continue;
            }
            if rule
                .dst_ip
                .as_ref()
                .is_some_and(|f| !f.matches_bits(dst_bits, dst_port))
            {
                continue;
            }
            if rule
                .src_ip
                .as_ref()
                .is_some_and(|f| !f.matches_bits(src_bits, src_port))
            {
                continue;
            }
            return Decision {
                action: rule.action,
                log: rule.log,
                rule_index: Some(rule.index),
                rule_name: rule.name.as_deref(),
            };
        }
        self.default_decision()
    }

    #[inline]
    fn default_decision(&self) -> Decision<'_> {
        Decision {
            action: self.default_action,
            log: self.default_action == Action::Drop && self.log_default_drop,
            rule_index: None,
            rule_name: None,
        }
    }
}

#[allow(dead_code)]
const _: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negated_comma_cidr_and_ip_port() {
        let f = EndpointFilter::parse("!192.168.0.0/24,192.168.1.0/24", true).unwrap();
        assert!(!f.matches("192.168.0.5".parse().unwrap(), 80));
        assert!(!f.matches("192.168.1.250".parse().unwrap(), 443));
        assert!(f.matches("1.1.1.1".parse().unwrap(), 443));
        assert!(!f.matches("::ffff:192.168.0.5".parse().unwrap(), 80));

        let ep = EndpointFilter::parse("192.168.1.24:33", true).unwrap();
        assert!(ep.matches("192.168.1.24".parse().unwrap(), 33));
        assert!(!ep.matches("192.168.1.24".parse().unwrap(), 34));
        assert!(!ep.matches("192.168.1.25".parse().unwrap(), 33));

        let inv_ep = EndpointFilter::parse("!192.168.1.24:33,[::1]:8080-8090", true).unwrap();
        assert!(!inv_ep.matches("192.168.1.24".parse().unwrap(), 33));
        assert!(inv_ep.matches("192.168.1.24".parse().unwrap(), 443));
        assert!(!inv_ep.matches("::1".parse().unwrap(), 8085));
        assert!(inv_ep.matches("::1".parse().unwrap(), 9000));
    }

    #[test]
    fn rejects_invalid_syntax() {
        assert!(EndpointFilter::parse("", true).is_err());
        assert!(EndpointFilter::parse("!", true).is_err());
        assert!(EndpointFilter::parse("192.168.1.0/33", true).is_err());
        assert!(EndpointFilter::parse("10.0.0.0/8,!10.0.1.0/24", true).is_err());
        assert!(EndpointFilter::parse("192.168.1.24:33", false).is_err());
        assert!(PortFilter::parse("0").is_err());
        assert!(PortFilter::parse("9000-8000").is_err());
        assert!(PortFilter::parse("70000").is_err());
    }
}
