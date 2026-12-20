//! Resolve only the suffix of a forwarding chain vouched for by trusted peers.
use std::net::IpAddr;

#[derive(Clone, Default, Debug)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut networks = Vec::new();
        for entry in entries {
            let invalid = || format!("invalid trusted proxy CIDR: {entry}");
            let (ip, prefix) = entry.split_once('/').ok_or_else(invalid)?;
            let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
            let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
            if prefix > if ip.is_ipv4() { 32 } else { 128 } {
                return Err(invalid());
            }
            networks.push((ip, prefix));
        }
        Ok(Self(networks))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|&(network, prefix)| {
            let common = match (network, ip) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
                (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
                _ => return false,
            };
            common >= u32::from(prefix)
        })
    }

    pub(crate) fn resolve<'a>(
        &self,
        peer: IpAddr,
        headers: impl Iterator<Item = &'a [u8]>,
    ) -> IpAddr {
        let mut current = peer.to_canonical();
        if !self.contains(current) {
            return current;
        }
        let fields: Vec<_> = headers.collect();
        for field in fields.into_iter().rev() {
            for hop in field.rsplit(|&b| b == b',') {
                if !self.contains(current) {
                    return current;
                }
                let Some(addr) = std::str::from_utf8(hop)
                    .ok()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
                else {
                    return current;
                };
                current = addr.to_canonical();
            }
        }
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chain_stops_at_first_untrusted_or_malformed_hop() {
        let proxies = TrustedProxies::parse(&["10.0.0.0/8".into(), "fd00::/8".into()]).unwrap();
        let resolve = |peer: &str, fields: &[&str]| {
            proxies
                .resolve(peer.parse().unwrap(), fields.iter().map(|s| s.as_bytes()))
                .to_string()
        };
        assert_eq!(
            resolve("10.0.0.1", &["1.1.1.1, 192.0.2.3", "fd00::1"]),
            "192.0.2.3"
        );
        assert_eq!(resolve("11.0.0.1", &["192.0.2.1"]), "11.0.0.1");
        assert_eq!(resolve("fd00::2", &["192.0.2.1, bad"]), "fd00::2");
        assert_eq!(resolve("10.0.0.1", &["::ffff:192.0.2.9"]), "192.0.2.9");
        assert!(TrustedProxies::parse(&["::/129".into()]).is_err());
        assert!(TrustedProxies::parse(&["10.0.0.1/33".into()]).is_err());
    }
}
