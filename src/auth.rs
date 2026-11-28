use crate::rules::{AccountId, EndpointFilter, canonical_ip};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct CompiledAccount {
    pub id: AccountId,
    pub username: String,
    password: Vec<u8>,
    pub allow_ips: Option<EndpointFilter>,
}

#[derive(Debug, Clone)]
pub struct AuthEngine {
    pub require_auth: bool,
    pub anonymous_allow_ips: Option<EndpointFilter>,
    accounts: Vec<CompiledAccount>,
    by_username: HashMap<String, usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    AuthRequired,
    InvalidCredentials,
    IpNotAllowed,
}

impl AuthEngine {
    pub fn new(
        require_auth: bool,
        anonymous_allow_ips: Option<EndpointFilter>,
        accounts: Vec<(String, String, Option<EndpointFilter>)>,
    ) -> Result<(Self, HashMap<String, AccountId>), String> {
        let mut compiled = Vec::with_capacity(accounts.len());
        let mut by_username = HashMap::with_capacity(accounts.len());
        let mut id_map = HashMap::with_capacity(accounts.len());

        if accounts.len() >= u16::MAX as usize {
            return Err("too many accounts configured (max 65534)".into());
        }

        for (idx, (username, password, allow_ips)) in accounts.into_iter().enumerate() {
            let uname = username.trim();
            if uname.is_empty() {
                return Err(format!("auth.accounts[{idx}]: username cannot be empty"));
            }
            if uname == "anonymous" {
                return Err(format!(
                    "auth.accounts[{idx}]: username 'anonymous' is reserved"
                ));
            }
            if password.is_empty() {
                return Err(format!(
                    "auth.accounts[{idx}] ('{uname}'): password cannot be empty"
                ));
            }
            if by_username.contains_key(uname) {
                return Err(format!("duplicate account username '{uname}'"));
            }

            let id = AccountId((idx + 1) as u16);
            by_username.insert(uname.to_string(), idx);
            id_map.insert(uname.to_string(), id);
            compiled.push(CompiledAccount {
                id,
                username: uname.to_string(),
                password: password.into_bytes(),
                allow_ips,
            });
        }

        if require_auth && compiled.is_empty() {
            return Err(
                "auth.require_auth is true, but no [[auth.accounts]] are configured".into(),
            );
        }

        Ok((
            Self {
                require_auth,
                anonymous_allow_ips,
                accounts: compiled,
                by_username,
            },
            id_map,
        ))
    }

    pub fn account_name(&self, id: AccountId) -> &str {
        if id == AccountId::ANONYMOUS {
            "anonymous"
        } else {
            self.accounts
                .get((id.0 - 1) as usize)
                .map(|a| a.username.as_str())
                .unwrap_or("unknown")
        }
    }

    pub fn verify_anonymous(&self, src_ip: IpAddr) -> Result<AccountId, AuthFailure> {
        if self.require_auth {
            return Err(AuthFailure::AuthRequired);
        }
        let src_ip = canonical_ip(src_ip);
        if let Some(filter) = &self.anonymous_allow_ips
            && !filter.matches_ip(src_ip)
        {
            return Err(AuthFailure::IpNotAllowed);
        }
        Ok(AccountId::ANONYMOUS)
    }

    pub fn verify_credentials(
        &self,
        username: &str,
        password: &[u8],
        src_ip: IpAddr,
    ) -> Result<AccountId, AuthFailure> {
        let src_ip = canonical_ip(src_ip);
        let Some(&idx) = self.by_username.get(username) else {
            // Dummy constant-time compare to avoid fast-fail timing leak on unknown usernames
            let _ = ct_eq(password, b"__sec_tunnel_dummy_secret__");
            return Err(AuthFailure::InvalidCredentials);
        };
        let acc = &self.accounts[idx];
        if !ct_eq(&acc.password, password) {
            return Err(AuthFailure::InvalidCredentials);
        }
        if let Some(filter) = &acc.allow_ips
            && !filter.matches_ip(src_ip)
        {
            return Err(AuthFailure::IpNotAllowed);
        }
        Ok(acc.id)
    }
}

/// Constant-time slice equality.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_and_ip_allowlist() {
        let allow = EndpointFilter::parse("172.20.0.0/16", false).unwrap();
        let (engine, _) = AuthEngine::new(
            true,
            None,
            vec![("worker1".into(), "s3cr3t".into(), Some(allow))],
        )
        .unwrap();

        assert_eq!(
            engine.verify_anonymous("172.20.0.5".parse().unwrap()),
            Err(AuthFailure::AuthRequired)
        );
        assert_eq!(
            engine.verify_credentials("worker1", b"wrong", "172.20.0.5".parse().unwrap()),
            Err(AuthFailure::InvalidCredentials)
        );
        assert_eq!(
            engine.verify_credentials("worker1", b"s3cr3t", "10.0.0.5".parse().unwrap()),
            Err(AuthFailure::IpNotAllowed)
        );
        let id = engine
            .verify_credentials("worker1", b"s3cr3t", "172.20.0.5".parse().unwrap())
            .unwrap();
        assert_eq!(engine.account_name(id), "worker1");
    }
}
