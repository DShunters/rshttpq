//! Configuration: parsed from environment variables, optionally from a
//! `config.env` file (`KEY=VALUE`). Validation happens at startup; an
//! invalid configuration yields a clear [`Error::Config`] and a non-zero exit.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::Error;

/// A single upstream LLM API endpoint.
#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    /// Host (IP or hostname).
    pub host: String,
    /// Port.
    pub port: u16,
}

impl UpstreamConfig {
    /// `host:port` string used for the `Host` header and socket resolution.
    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Load-balancing algorithm used to choose an upstream for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BalancerAlgo {
    /// Rotate through upstreams in order, skipping those at full load.
    #[default]
    RoundRobin,
    /// Pick the upstream with the fewest in-flight requests.
    LeastConnections,
}

impl BalancerAlgo {
    /// Parse the `BALANCER_ALGO` value (case-insensitive, tolerant of common
    /// aliases).
    pub fn parse(raw: &str) -> Result<Self, Error> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "round-robin" | "roundrobin" | "rr" => Ok(Self::RoundRobin),
            "least-connections" | "least_connections" | "least" => Ok(Self::LeastConnections),
            other => Err(Error::Config(format!(
                "BALANCER_ALGO must be `round-robin` or `least-connections`, got `{other}`"
            ))),
        }
    }

    /// Human-readable name (for startup logging).
    pub fn name(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::LeastConnections => "least-connections",
        }
    }
}

/// Parsed, validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Enable on-disk WAL (persistent mode).
    pub persistent: bool,
    /// Upstream LLM API endpoints.
    pub upstreams: Vec<UpstreamConfig>,
    /// Load-balancing algorithm (round-robin or least-connections).
    pub balancer_algo: BalancerAlgo,
    /// Parallelism threshold: queue when `processing + deferred >= nparallel`.
    pub lcpp_nparallel: u32,
    /// Port the proxy listens on.
    pub proxy_port: u16,
    /// Address the proxy binds to.
    pub proxy_bind: String,
    /// Directory for WAL files.
    pub wal_dir: String,
    /// Hard limit on queued request count.
    pub queue_max_requests: usize,
    /// Hard limit on total queued body bytes.
    pub queue_max_bytes: u64,
    /// Queue time-to-live in seconds (then 504).
    pub queue_ttl_secs: u64,
    /// `/metrics` poll period in milliseconds.
    pub metrics_poll_ms: u64,
    /// Max incoming request body size in bytes.
    pub max_body_bytes: u64,
    /// Client connection idle timeout in seconds.
    pub client_idle_timeout_secs: u64,
    /// Client total wait-for-response timeout in seconds.
    pub client_total_timeout_secs: u64,
    /// Ceiling on simultaneous connections (`DoS` protection).
    pub max_concurrent_connections: usize,
    /// Optional client CIDR allow-list (empty = allow all).
    pub proxy_allowed_cidrs: Vec<Cidr>,
}

impl Config {
    /// Load configuration from the environment and an optional `config.env`
    /// file in the current directory. Environment variables take precedence.
    pub fn load() -> Result<Self, Error> {
        let env: HashMap<String, String> = std::env::vars().collect();
        let file = load_config_env();
        Self::resolve(&env, &file)
    }

    fn resolve(
        env: &HashMap<String, String>,
        file: &HashMap<String, String>,
    ) -> Result<Self, Error> {
        // Required fields.
        let persistent = parse_bool(&lookup(env, file, "PERSISTENT")?, "PERSISTENT")?;
        let upstreams = parse_upstreams(env, file)?;
        let balancer_algo = match opt_lookup(env, file, "BALANCER_ALGO") {
            Some(raw) if !raw.trim().is_empty() => BalancerAlgo::parse(&raw)?,
            _ => BalancerAlgo::default(),
        };
        let lcpp_nparallel = parse_u32(&lookup(env, file, "LCPP_NPARALLEL")?, "LCPP_NPARALLEL")?;
        let proxy_port = parse_u16(&lookup(env, file, "PROXY_PORT")?, "PROXY_PORT")?;

        // Optional fields with defaults.
        let proxy_bind =
            opt_lookup(env, file, "PROXY_BIND").unwrap_or_else(|| "127.0.0.1".to_string());
        let wal_dir = opt_lookup(env, file, "WAL_DIR").unwrap_or_else(|| "./wal".to_string());
        let queue_max_requests = parse_usize(
            opt_lookup(env, file, "QUEUE_MAX_REQUESTS").as_ref(),
            "QUEUE_MAX_REQUESTS",
        )?
        .unwrap_or(1024);
        let queue_max_bytes = parse_u64(
            opt_lookup(env, file, "QUEUE_MAX_BYTES").as_ref(),
            "QUEUE_MAX_BYTES",
        )?
        .unwrap_or(268_435_456);
        let queue_ttl_secs = parse_u64(
            opt_lookup(env, file, "QUEUE_TTL_SECS").as_ref(),
            "QUEUE_TTL_SECS",
        )?
        .unwrap_or(300);
        let metrics_poll_ms = parse_u64(
            opt_lookup(env, file, "METRICS_POLL_MS").as_ref(),
            "METRICS_POLL_MS",
        )?
        .unwrap_or(250);
        let max_body_bytes = parse_u64(
            opt_lookup(env, file, "MAX_BODY_BYTES").as_ref(),
            "MAX_BODY_BYTES",
        )?
        .unwrap_or(16_777_216);
        let client_idle_timeout_secs = parse_u64(
            opt_lookup(env, file, "CLIENT_IDLE_TIMEOUT_SECS").as_ref(),
            "CLIENT_IDLE_TIMEOUT_SECS",
        )?
        .unwrap_or(60);
        let client_total_timeout_secs = parse_u64(
            opt_lookup(env, file, "CLIENT_TOTAL_TIMEOUT_SECS").as_ref(),
            "CLIENT_TOTAL_TIMEOUT_SECS",
        )?
        .unwrap_or(600);
        let max_concurrent_connections = parse_usize(
            opt_lookup(env, file, "MAX_CONCURRENT_CONNECTIONS").as_ref(),
            "MAX_CONCURRENT_CONNECTIONS",
        )?
        .unwrap_or(256);
        let proxy_allowed_cidrs = match opt_lookup(env, file, "PROXY_ALLOWED_CIDRS") {
            Some(raw) if !raw.trim().is_empty() => parse_cidrs(&raw)?,
            _ => Vec::new(),
        };

        let cfg = Config {
            persistent,
            upstreams,
            balancer_algo,
            lcpp_nparallel,
            proxy_port,
            proxy_bind,
            wal_dir,
            queue_max_requests,
            queue_max_bytes,
            queue_ttl_secs,
            metrics_poll_ms,
            max_body_bytes,
            client_idle_timeout_secs,
            client_total_timeout_secs,
            max_concurrent_connections,
            proxy_allowed_cidrs,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.lcpp_nparallel == 0 {
            return Err(Error::Config("LCPP_NPARALLEL must be >= 1".into()));
        }
        if self.queue_max_requests == 0 {
            return Err(Error::Config("QUEUE_MAX_REQUESTS must be >= 1".into()));
        }
        if self.queue_max_bytes == 0 {
            return Err(Error::Config("QUEUE_MAX_BYTES must be >= 1".into()));
        }
        if self.queue_ttl_secs == 0 {
            return Err(Error::Config("QUEUE_TTL_SECS must be >= 1".into()));
        }
        if self.metrics_poll_ms == 0 {
            return Err(Error::Config("METRICS_POLL_MS must be >= 1".into()));
        }
        if self.max_body_bytes == 0 {
            return Err(Error::Config("MAX_BODY_BYTES must be >= 1".into()));
        }
        if self.client_idle_timeout_secs == 0 {
            return Err(Error::Config(
                "CLIENT_IDLE_TIMEOUT_SECS must be >= 1".into(),
            ));
        }
        if self.client_total_timeout_secs == 0 {
            return Err(Error::Config(
                "CLIENT_TOTAL_TIMEOUT_SECS must be >= 1".into(),
            ));
        }
        if self.max_concurrent_connections == 0 {
            return Err(Error::Config(
                "MAX_CONCURRENT_CONNECTIONS must be >= 1".into(),
            ));
        }
        if self.persistent && self.wal_dir.trim().is_empty() {
            return Err(Error::Config(
                "WAL_DIR must be non-empty when PERSISTENT=true".into(),
            ));
        }
        // OWASP A07: a non-loopback bind requires an explicit client allow-list.
        if !is_loopback_bind(&self.proxy_bind) && self.proxy_allowed_cidrs.is_empty() {
            return Err(Error::Config(
                "PROXY_ALLOWED_CIDRS is required when PROXY_BIND is not a loopback address".into(),
            ));
        }
        Ok(())
    }
}

/// True if the bind address is a loopback address (or the literal `localhost`).
fn is_loopback_bind(bind: &str) -> bool {
    let b = bind.trim();
    if b == "localhost" {
        return true;
    }
    match b.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

/// Look up a required key: environment first, then the config file.
fn lookup(
    env: &HashMap<String, String>,
    file: &HashMap<String, String>,
    key: &str,
) -> Result<String, Error> {
    env.get(key)
        .or_else(|| file.get(key))
        .cloned()
        .ok_or_else(|| Error::Config(format!("{key} is required but not set")))
}

/// Look up an optional key: environment first, then the config file.
fn opt_lookup(
    env: &HashMap<String, String>,
    file: &HashMap<String, String>,
    key: &str,
) -> Option<String> {
    env.get(key).or_else(|| file.get(key)).cloned()
}

/// Parse a required boolean (`true`/`false`, case-insensitive).
fn parse_bool(raw: &str, key: &str) -> Result<bool, Error> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(Error::Config(format!(
            "{key} must be true or false, got `{other}`"
        ))),
    }
}

/// Parse the upstream list.
///
/// `LCPP_UPSTREAMS` is a comma-separated list of `port` or `host:port`
/// entries (bare port ⇒ `127.0.0.1`). When it is absent, `LCPP_PORT` provides
/// a single localhost upstream. At least one upstream is required.
fn parse_upstreams(
    env: &HashMap<String, String>,
    file: &HashMap<String, String>,
) -> Result<Vec<UpstreamConfig>, Error> {
    let raw = opt_lookup(env, file, "LCPP_UPSTREAMS")
        .or_else(|| opt_lookup(env, file, "LCPP_PORT"))
        .ok_or_else(|| {
            Error::Config(
                "LCPP_UPSTREAMS (or LCPP_PORT) must be set to at least one endpoint".to_string(),
            )
        })?;

    let mut upstreams = Vec::new();
    for part in raw.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        let (host, port) = match entry.split_once(':') {
            Some((h, p)) => (h.trim().to_string(), p.trim()),
            None => ("127.0.0.1".to_string(), entry),
        };
        if host.is_empty() {
            return Err(Error::Config(format!(
                "LCPP_UPSTREAMS entry `{entry}` has an empty host"
            )));
        }
        let port = parse_u16(port, "LCPP_UPSTREAMS")?;
        upstreams.push(UpstreamConfig { host, port });
    }

    if upstreams.is_empty() {
        return Err(Error::Config(
            "LCPP_UPSTREAMS (or LCPP_PORT) must list at least one endpoint".to_string(),
        ));
    }
    Ok(upstreams)
}

fn parse_u16(raw: &str, key: &str) -> Result<u16, Error> {
    let v: u16 = raw
        .trim()
        .parse()
        .map_err(|_| Error::Config(format!("{key} must be a valid port (1-65535), got `{raw}`")))?;
    if v == 0 {
        return Err(Error::Config(format!("{key} must be >= 1")));
    }
    Ok(v)
}

fn parse_u32(raw: &str, key: &str) -> Result<u32, Error> {
    raw.trim()
        .parse()
        .map_err(|_| Error::Config(format!("{key} must be a positive integer, got `{raw}`")))
}

fn parse_u64(raw: Option<&String>, key: &str) -> Result<Option<u64>, Error> {
    match raw {
        None => Ok(None),
        Some(s) => {
            s.trim().parse().map(Some).map_err(|_| {
                Error::Config(format!("{key} must be a non-negative integer, got `{s}`"))
            })
        }
    }
}

fn parse_usize(raw: Option<&String>, key: &str) -> Result<Option<usize>, Error> {
    match raw {
        None => Ok(None),
        Some(s) => {
            s.trim().parse().map(Some).map_err(|_| {
                Error::Config(format!("{key} must be a non-negative integer, got `{s}`"))
            })
        }
    }
}

/// Parse a comma/space-separated list of CIDR entries (or bare IPs).
fn parse_cidrs(raw: &str) -> Result<Vec<Cidr>, Error> {
    let mut out = Vec::new();
    for part in raw.split([',', ' ', '\t']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(Cidr::from_str(part).map_err(|e| Error::Cidr(e.to_string()))?);
    }
    if out.is_empty() {
        return Err(Error::Cidr("PROXY_ALLOWED_CIDRS is empty".into()));
    }
    Ok(out)
}

/// Read and parse a `config.env` file from the current directory, if present.
fn load_config_env() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string("config.env") else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                map.insert(k.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

/// A CIDR network (or a single IP, treated as `/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix_len: u8,
}

impl Cidr {
    /// Whether `ip` falls within this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(c)) => v4_in(n, c, self.prefix_len),
            (IpAddr::V6(n), IpAddr::V6(c)) => v6_in(n, c, self.prefix_len),
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_part, prefix_part) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let network: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| CidrParseError(format!("invalid IP address `{ip_part}`")))?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = match prefix_part {
            None => max_prefix,
            Some(p) => p
                .trim()
                .parse::<u8>()
                .map_err(|_| CidrParseError(format!("invalid prefix length `{p}`")))?,
        };
        if prefix_len > max_prefix {
            return Err(CidrParseError(format!(
                "prefix length {prefix_len} exceeds {max_prefix} for this address family"
            )));
        }
        Ok(Cidr {
            network,
            prefix_len,
        })
    }
}

/// Error type for CIDR parsing.
#[derive(Debug)]
pub struct CidrParseError(String);

impl fmt::Display for CidrParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CidrParseError {}

fn v4_in(net: std::net::Ipv4Addr, cand: std::net::Ipv4Addr, prefix: u8) -> bool {
    let n = u32::from(net);
    let c = u32::from(cand);
    if prefix >= 32 {
        return n == c;
    }
    let mask = 0xFFFF_FFFFu32 << (32 - prefix);
    (n & mask) == (c & mask)
}

fn v6_in(net: std::net::Ipv6Addr, cand: std::net::Ipv6Addr, prefix: u8) -> bool {
    let n = net.octets();
    let c = cand.octets();
    let full_bytes = usize::from(prefix / 8);
    let rem_bits = u32::from(prefix % 8);
    if !n[..full_bytes]
        .iter()
        .zip(&c[..full_bytes])
        .all(|(a, b)| a == b)
    {
        return false;
    }
    if rem_bits == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - rem_bits);
    n[full_bytes] & mask == c[full_bytes] & mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn env_with(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const REQUIRED: &[(&str, &str)] = &[
        ("PERSISTENT", "false"),
        ("LCPP_PORT", "8080"),
        ("LCPP_NPARALLEL", "4"),
        ("PROXY_PORT", "9090"),
    ];

    #[test]
    fn resolves_required_and_defaults() {
        let env = env_with(REQUIRED);
        let file = HashMap::new();
        let cfg = Config::resolve(&env, &file).unwrap();
        assert!(!cfg.persistent);
        assert_eq!(cfg.upstreams.len(), 1);
        assert_eq!(cfg.upstreams[0].host, "127.0.0.1");
        assert_eq!(cfg.upstreams[0].port, 8080);
        assert_eq!(cfg.balancer_algo, BalancerAlgo::RoundRobin);
        assert_eq!(cfg.lcpp_nparallel, 4);
        assert_eq!(cfg.proxy_port, 9090);
        assert_eq!(cfg.proxy_bind, "127.0.0.1");
        assert_eq!(cfg.queue_max_requests, 1024);
        assert_eq!(cfg.queue_max_bytes, 268_435_456);
        assert_eq!(cfg.queue_ttl_secs, 300);
        assert_eq!(cfg.metrics_poll_ms, 250);
        assert_eq!(cfg.max_body_bytes, 16_777_216);
        assert_eq!(cfg.max_concurrent_connections, 256);
        assert_eq!(cfg.proxy_allowed_cidrs.len(), 0);
    }

    #[test]
    fn parses_upstreams_list() {
        let env = env_with(&[
            ("PERSISTENT", "false"),
            ("LCPP_UPSTREAMS", "8080, 10.0.0.2:9001 , example.com:11434"),
            ("LCPP_NPARALLEL", "4"),
            ("PROXY_PORT", "9090"),
        ]);
        let file = HashMap::new();
        let cfg = Config::resolve(&env, &file).unwrap();
        assert_eq!(cfg.upstreams.len(), 3);
        assert_eq!(cfg.upstreams[0].host, "127.0.0.1");
        assert_eq!(cfg.upstreams[0].port, 8080);
        assert_eq!(cfg.upstreams[1].host, "10.0.0.2");
        assert_eq!(cfg.upstreams[1].port, 9001);
        assert_eq!(cfg.upstreams[2].host, "example.com");
        assert_eq!(cfg.upstreams[2].port, 11434);
    }

    #[test]
    fn upstreams_falls_back_to_lcpp_port() {
        let env = env_with(&[
            ("PERSISTENT", "false"),
            ("LCPP_PORT", "1234"),
            ("LCPP_NPARALLEL", "4"),
            ("PROXY_PORT", "9090"),
        ]);
        let file = HashMap::new();
        let cfg = Config::resolve(&env, &file).unwrap();
        assert_eq!(cfg.upstreams.len(), 1);
        assert_eq!(cfg.upstreams[0].host, "127.0.0.1");
        assert_eq!(cfg.upstreams[0].port, 1234);
    }

    #[test]
    fn empty_upstreams_is_error() {
        let env = env_with(&[
            ("PERSISTENT", "false"),
            ("LCPP_UPSTREAMS", " , "),
            ("LCPP_NPARALLEL", "4"),
            ("PROXY_PORT", "9090"),
        ]);
        let file = HashMap::new();
        assert!(Config::resolve(&env, &file).is_err());
    }

    #[test]
    fn upstream_bad_port_is_error() {
        let env = env_with(&[
            ("PERSISTENT", "false"),
            ("LCPP_UPSTREAMS", "abc:99999"),
            ("LCPP_NPARALLEL", "4"),
            ("PROXY_PORT", "9090"),
        ]);
        let file = HashMap::new();
        assert!(Config::resolve(&env, &file).is_err());
    }

    #[test]
    fn parses_balancer_algo() {
        let mut env = env_with(REQUIRED);
        env.insert("BALANCER_ALGO".into(), "least-connections".into());
        let file = HashMap::new();
        let cfg = Config::resolve(&env, &file).unwrap();
        assert_eq!(cfg.balancer_algo, BalancerAlgo::LeastConnections);
    }

    #[test]
    fn balancer_algo_aliases_and_case() {
        for (raw, want) in [
            ("ROUND-ROBIN", BalancerAlgo::RoundRobin),
            ("rr", BalancerAlgo::RoundRobin),
            ("Least_Connections", BalancerAlgo::LeastConnections),
            ("least", BalancerAlgo::LeastConnections),
        ] {
            assert_eq!(BalancerAlgo::parse(raw).unwrap(), want);
        }
        // Empty / whitespace falls back to the default.
        let mut env = env_with(REQUIRED);
        env.insert("BALANCER_ALGO".into(), "   ".into());
        let cfg = Config::resolve(&env, &HashMap::new()).unwrap();
        assert_eq!(cfg.balancer_algo, BalancerAlgo::RoundRobin);
    }

    #[test]
    fn invalid_balancer_algo_is_error() {
        let mut env = env_with(REQUIRED);
        env.insert("BALANCER_ALGO".into(), "magic".into());
        let file = HashMap::new();
        assert!(matches!(
            Config::resolve(&env, &file),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn missing_required_is_error() {
        let env = env_with(&[("PERSISTENT", "true"), ("PROXY_PORT", "9090")]);
        let file = HashMap::new();
        assert!(matches!(
            Config::resolve(&env, &file),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn env_takes_precedence_over_file() {
        let mut env = env_with(REQUIRED);
        env.insert("LCPP_PORT".into(), "1111".into());
        let mut file = HashMap::new();
        file.insert("LCPP_PORT".into(), "2222".into());
        let cfg = Config::resolve(&env, &file).unwrap();
        assert_eq!(cfg.upstreams[0].port, 1111);
    }

    #[test]
    fn non_loopback_bind_requires_cidrs() {
        let mut env = env_with(REQUIRED);
        env.insert("PROXY_BIND".into(), "0.0.0.0".into());
        let file = HashMap::new();
        assert!(matches!(
            Config::resolve(&env, &file),
            Err(Error::Config(_))
        ));
        env.insert("PROXY_ALLOWED_CIDRS".into(), "10.0.0.0/8".into());
        assert!(Config::resolve(&env, &file).is_ok());
    }

    #[test]
    fn localhost_bind_needs_no_cidrs() {
        let mut env = env_with(REQUIRED);
        env.insert("PROXY_BIND".into(), "localhost".into());
        let file = HashMap::new();
        assert!(Config::resolve(&env, &file).is_ok());
    }

    #[test]
    fn bad_persistent_value_is_error() {
        let mut env = env_with(REQUIRED);
        env.insert("PERSISTENT".into(), "maybe".into());
        let file = HashMap::new();
        assert!(matches!(
            Config::resolve(&env, &file),
            Err(Error::Config(_))
        ));
    }

    #[test]
    fn cidr_v4_matching() {
        let c = Cidr::from_str("192.168.1.0/24").unwrap();
        assert!(c.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55))));
        assert!(!c.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 55))));
        let single = Cidr::from_str("10.0.0.1").unwrap();
        assert!(single.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!single.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    }

    #[test]
    fn cidr_v6_matching() {
        let c = Cidr::from_str("fd00::/8").unwrap();
        assert!(c.contains(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))));
        assert!(!c.contains(IpAddr::V6(Ipv6Addr::new(0xfe00, 0, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn cidr_parse_errors() {
        assert!(Cidr::from_str("10.0.0.0/33").is_err());
        assert!(Cidr::from_str("not-an-ip/8").is_err());
        assert!(Cidr::from_str("10.0.0.0/").is_err());
    }
}
