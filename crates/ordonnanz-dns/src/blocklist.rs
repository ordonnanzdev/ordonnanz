//! Blocklists: compile lists into a native artifact and decide blocked names.
//!
//! The compiler accepts Hosts files, Adblock network rules (`||domain^` and its `@@`
//! exception) and plain domain lists. Entries are normalized (lowercase, no trailing dot),
//! validated, deduplicated, and entries covered by a blocked suffix are dropped. The
//! decision engine applies one fixed precedence ladder: hard deny, exact allow, app-scoped
//! allow, suffix allow, category block, default allow.

use std::collections::BTreeSet;

/// A compiled list: exact and suffix patterns, plus allowlists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeBlocklist {
    /// Exact hostnames.
    pub exact: BTreeSet<String>,
    /// Suffix patterns that also match every child label.
    pub suffix: BTreeSet<String>,
    /// Exact allow entries.
    pub allow_exact: BTreeSet<String>,
    /// Suffix allow entries.
    pub allow_suffix: BTreeSet<String>,
}

impl NativeBlocklist {
    /// Merge another list into this one.
    pub fn merge(&mut self, other: &Self) {
        self.exact.extend(other.exact.iter().cloned());
        self.suffix.extend(other.suffix.iter().cloned());
        self.allow_exact.extend(other.allow_exact.iter().cloned());
        self.allow_suffix.extend(other.allow_suffix.iter().cloned());
    }

    /// Whether a normalized name is blocked by an exact or suffix entry; returns the entry.
    pub fn matching_block(&self, name: &str) -> Option<String> {
        if self.exact.contains(name) {
            return Some(name.to_string());
        }
        matching_suffix(&self.suffix, name)
    }

    /// Whether a normalized name is explicitly allowed.
    pub fn matching_allow(&self, name: &str) -> Option<String> {
        if self.allow_exact.contains(name) {
            return Some(name.to_string());
        }
        matching_suffix(&self.allow_suffix, name)
    }

    /// Render the stable native text artifact.
    pub fn render_native(&self) -> String {
        let mut output = String::from("# ordonnanz blocklist native v1\n");
        for domain in &self.exact {
            output.push_str(&format!("exact {domain}\n"));
        }
        for domain in &self.suffix {
            output.push_str(&format!("suffix {domain}\n"));
        }
        for domain in &self.allow_exact {
            output.push_str(&format!("allow-exact {domain}\n"));
        }
        for domain in &self.allow_suffix {
            output.push_str(&format!("allow-suffix {domain}\n"));
        }
        output
    }

    /// Parse a native artifact back into a list.
    ///
    /// # Errors
    ///
    /// Returns a message when the header is missing or a line is malformed.
    pub fn parse_native(text: &str) -> Result<Self, String> {
        let mut list = Self::default();
        let mut lines = text.lines();
        if lines.next() != Some("# ordonnanz blocklist native v1") {
            return Err("missing native blocklist header".to_string());
        }
        for (index, line) in lines.enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((kind, domain)) = line.split_once(' ') else {
                return Err(format!("line {}: expected `<kind> <domain>`", index + 2));
            };
            let normalized = normalize_block_domain(domain)
                .ok_or_else(|| format!("line {}: invalid domain `{domain}`", index + 2))?;
            let target = match kind {
                "exact" => &mut list.exact,
                "suffix" => &mut list.suffix,
                "allow-exact" => &mut list.allow_exact,
                "allow-suffix" => &mut list.allow_suffix,
                other => return Err(format!("line {}: unknown kind `{other}`", index + 2)),
            };
            target.insert(normalized);
        }
        Ok(list)
    }
}

fn matching_suffix(suffixes: &BTreeSet<String>, name: &str) -> Option<String> {
    let mut current = name;
    loop {
        if suffixes.contains(current) {
            return Some(current.to_string());
        }
        match current.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => current = rest,
            _ => return None,
        }
    }
}

/// One skipped input entry with enough context to fix the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEntry {
    /// 1-based source line.
    pub line: usize,
    /// The trimmed input line.
    pub text: String,
    /// Why it was not compiled.
    pub reason: String,
}

/// What a compile produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileReport {
    /// The compiled list.
    pub list: NativeBlocklist,
    /// Entries accepted before dedupe and suffix subsumption.
    pub accepted: usize,
    /// Input lines that were refused, in source order.
    pub skipped: Vec<SkippedEntry>,
}

/// Compile a mixed Hosts, Adblock and domain-list source into a native list.
pub fn compile(source: &str) -> CompileReport {
    let mut exact = BTreeSet::new();
    let mut suffix = BTreeSet::new();
    let allow_exact = BTreeSet::new();
    let mut allow_suffix = BTreeSet::new();
    let mut skipped = Vec::new();
    let mut accepted = 0_usize;

    for (index, raw_line) in source.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        let line = line.split(" #").next().unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            // `[Adblock Plus 2.0]` style header.
            continue;
        }
        let mut skip = |reason: &str| {
            skipped.push(SkippedEntry {
                line: line_number,
                text: line.to_string(),
                reason: reason.to_string(),
            });
        };

        if let Some(rest) = line.strip_prefix("@@||") {
            match parse_adblock_domain(rest) {
                Ok(domain) => match normalize_block_domain(&domain) {
                    Some(domain) => {
                        allow_suffix.insert(domain);
                        accepted += 1;
                    }
                    None => skip("invalid domain"),
                },
                Err(reason) => skip(reason),
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            match parse_adblock_domain(rest) {
                Ok(domain) => match normalize_block_domain(&domain) {
                    Some(domain) => {
                        suffix.insert(domain);
                        accepted += 1;
                    }
                    None => skip("invalid domain"),
                },
                Err(reason) => skip(reason),
            }
            continue;
        }
        if line.starts_with('|')
            || line.contains("##")
            || line.contains("#@#")
            || line.contains('$')
            || line.starts_with("@@")
        {
            skip("unsupported filter syntax");
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 2 && tokens[0].parse::<std::net::IpAddr>().is_ok() {
            for host in &tokens[1..] {
                if is_hosts_boilerplate(host) {
                    continue;
                }
                let (target_suffix, domain) = host
                    .strip_prefix("*.")
                    .map_or((false, *host), |domain| (true, domain));
                match normalize_block_domain(domain) {
                    Some(domain) => {
                        if target_suffix {
                            suffix.insert(domain);
                        } else {
                            exact.insert(domain);
                        }
                        accepted += 1;
                    }
                    None => skip("invalid domain"),
                }
            }
            continue;
        }
        if tokens.len() == 1 && tokens[0].parse::<std::net::IpAddr>().is_ok() {
            skip("hosts line has no hostname");
            continue;
        }
        if tokens.len() != 1 {
            skip("unexpected tokens");
            continue;
        }
        let token = tokens[0];
        let domain = token
            .strip_prefix("*.")
            .or_else(|| token.strip_prefix('.'))
            .unwrap_or(token);
        match normalize_block_domain(domain) {
            Some(domain) => {
                suffix.insert(domain);
                accepted += 1;
            }
            None => skip("invalid domain"),
        }
    }

    // Drop exact entries covered by a suffix and suffix entries covered by a broader suffix.
    let kept_suffixes = remove_subsumed(suffix);
    let kept_exact: BTreeSet<String> = exact
        .into_iter()
        .filter(|domain| matching_suffix(&kept_suffixes, domain).is_none())
        .collect();

    CompileReport {
        list: NativeBlocklist {
            exact: kept_exact,
            suffix: kept_suffixes,
            allow_exact,
            allow_suffix,
        },
        accepted,
        skipped,
    }
}

fn parse_adblock_domain(rest: &str) -> Result<String, &'static str> {
    if rest.contains('$') {
        return Err("adblock modifiers are not supported");
    }
    let end = rest.find(['^', '/', '*']).unwrap_or(rest.len());
    let domain = &rest[..end];
    if domain.is_empty() {
        return Err("missing domain");
    }
    Ok(domain.to_string())
}

fn is_hosts_boilerplate(host: &str) -> bool {
    matches!(
        host.trim_end_matches('.').to_ascii_lowercase().as_str(),
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    )
}

fn normalize_block_domain(raw: &str) -> Option<String> {
    crate::normalize_name(raw)
}

fn remove_subsumed(suffixes: BTreeSet<String>) -> BTreeSet<String> {
    // A shorter suffix covers a longer one when it is a label-boundary parent.
    let mut ordered: Vec<String> = suffixes.into_iter().collect();
    ordered.sort_by_key(|domain| (domain.split('.').count(), domain.clone()));
    let mut kept = BTreeSet::new();
    for domain in ordered {
        if matching_suffix(&kept, &domain).is_none() {
            kept.insert(domain);
        }
    }
    kept
}

/// The answer shape a block produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    /// Cacheable NXDOMAIN (the default).
    Nxdomain,
    /// Visible policy refusal.
    Refused,
    /// Synthetic `0.0.0.0` / `::` answer.
    NullIp,
}

impl BlockKind {
    /// The name used in diagnostics and fixtures.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nxdomain => "nxdomain",
            Self::Refused => "refused",
            Self::NullIp => "null_ip",
        }
    }
}

/// One category list in the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockCategory {
    /// Category name, attributed in the decision and counter.
    pub name: String,
    /// The compiled list.
    pub list: NativeBlocklist,
}

/// One application-scoped allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppException {
    /// Application name the exception applies to.
    pub app: String,
    /// Allowed exact names and suffixes for that application.
    pub list: NativeBlocklist,
}

/// The blocking policy decided before resolver selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPolicy {
    /// Profile-scoped hard deny, checked before every allow.
    pub hard_deny: Option<NativeBlocklist>,
    /// User allowlist (exact checked before app allow, suffix after app allow).
    pub allow: NativeBlocklist,
    /// Per-application allowlists.
    pub app_exceptions: Vec<AppException>,
    /// Selected category lists in evaluation order.
    pub categories: Vec<BlockCategory>,
    /// Answer shape for category blocks.
    pub action: BlockKind,
}

impl Default for BlockPolicy {
    fn default() -> Self {
        Self {
            hard_deny: None,
            allow: NativeBlocklist::default(),
            app_exceptions: Vec::new(),
            categories: Vec::new(),
            action: BlockKind::Nxdomain,
        }
    }
}

/// One query to the block decision.
#[derive(Debug, Clone, Copy)]
pub struct BlockQuery<'a> {
    /// Queried name (normalized internally).
    pub name: &'a str,
    /// Application name, when attributable.
    pub app: Option<&'a str>,
}

/// What the policy decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockDecision {
    /// Let the query continue to resolution.
    Allow,
    /// Block the query with the given answer shape and attribution.
    Block {
        /// Answer shape.
        kind: BlockKind,
        /// Category or `hard_deny`.
        category: String,
        /// Pattern or name that matched.
        matched: String,
    },
}

impl BlockPolicy {
    /// Apply the precedence ladder to one query.
    pub fn decide(&self, query: &BlockQuery<'_>) -> BlockDecision {
        let Some(name) = normalize_block_domain(query.name) else {
            return BlockDecision::Allow;
        };

        // 1. hard_deny: an allow must not unlock what the profile exists to stop.
        if let Some(hard) = &self.hard_deny {
            if let Some(matched) = hard.matching_block(&name) {
                return BlockDecision::Block {
                    kind: self.action,
                    category: "hard_deny".to_string(),
                    matched,
                };
            }
        }
        // 2. exact allow.
        if self.allow.allow_exact.contains(&name) {
            return BlockDecision::Allow;
        }
        // 3. app-scoped allow.
        if let Some(app) = query.app {
            for exception in &self.app_exceptions {
                if exception.app == app && exception.list.matching_allow(&name).is_some() {
                    return BlockDecision::Allow;
                }
            }
        }
        // 4. suffix allow.
        if matching_suffix(&self.allow.allow_suffix, &name).is_some() {
            return BlockDecision::Allow;
        }
        // 5. category block.
        for category in &self.categories {
            if let Some(matched) = category.list.matching_block(&name) {
                return BlockDecision::Block {
                    kind: self.action,
                    category: category.name.clone(),
                    matched,
                };
            }
        }
        // 6. default allow.
        BlockDecision::Allow
    }
}
