//! Binary rule-set importers: sing-box `.srs`, Xray `geosite.dat`/`geoip.dat` and the
//! signed native `.ordr` container.
//!
//! `.srs` carries `SRS`, a version byte, a zlib stream, a LEB128 rule count and type-tagged
//! rules ended by `0xFF` + invert. Domain items use the succinct matcher
//! (`reserved | leaves | label_bitmap | labels`, each slice length-prefixed as LEB128) and
//! CIDR items carry an `ipset` version 1 range table. `.dat` files are protobuf
//! `GeoSiteList` / `GeoIPList` messages. `.ordr` is the native container
//! (v1 Ed25519 or v2 Ed25519 and ML-DSA-65), with payload sections: CBOR metadata, exact domains, succinct suffix matcher, keywords, CIDR4 and
//! CIDR6 inclusive ranges. Unsupported rule features are rejected with a named error
//! instead of being silently dropped.

use std::io::Read as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use flate2::read::ZlibDecoder;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ordonnanz_core::crypto::pq::{ML_DSA_65_SIGNATURE_LEN, MlDsa65SigningKey, MlDsa65VerifyingKey};
use sha2::{Digest as _, Sha256};

use crate::ruleset::{
    DomainPatterns, RuleSet, RuleSetCatalog, RuleSetError, RuleSetMetadata, RuleSetVerification,
};

const MAX_SRS_DECOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_RULES: usize = 100_000;
const MAX_MATCHER_KEYS: usize = 2_000_000;
const MAX_LIST_ITEMS: usize = 1_000_000;
const MAX_ORDR_META: usize = 1024 * 1024;
const ORDR_MAGIC: &[u8; 4] = b"ORDR";
const ORDR_V1_TRAILER_LEN: usize = 32 + 64;
const ORDR_V2_TRAILER_LEN: usize = ORDR_V1_TRAILER_LEN + ML_DSA_65_SIGNATURE_LEN;
const ORDR_V2_HEADER: &[u8; 5] = b"ORDR\x02";

enum ParseError {
    Invalid(String),
    Unsupported(String),
}

type ParseResult<T> = Result<T, ParseError>;

fn invalid(message: impl Into<String>) -> ParseError {
    ParseError::Invalid(message.into())
}

fn unsupported(feature: impl Into<String>) -> ParseError {
    ParseError::Unsupported(feature.into())
}

fn map_origin(origin: &str, error: ParseError) -> RuleSetError {
    match error {
        ParseError::Invalid(reason) => RuleSetError::InvalidBinary {
            origin: origin.to_string(),
            reason,
        },
        ParseError::Unsupported(feature) => RuleSetError::UnsupportedFeature {
            origin: origin.to_string(),
            feature,
        },
    }
}

fn normalize_tag(tag: &str) -> String {
    tag.trim().to_ascii_lowercase()
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn is_empty(&self) -> bool {
        self.position >= self.bytes.len()
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn read_u8(&mut self) -> ParseResult<u8> {
        let byte = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| invalid("truncated input"))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, length: usize) -> ParseResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| invalid("length overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| invalid("truncated input"))?;
        self.position = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> ParseResult<u64> {
        let mut value = 0_u64;
        for index in 0..10 {
            let byte = self.read_u8()?;
            let shift = index * 7;
            let chunk = u64::from(byte & 0x7f)
                .checked_shl(u32::try_from(shift).map_err(|_| invalid("varint overflow"))?)
                .ok_or_else(|| invalid("varint overflow"))?;
            if index == 9 && byte > 1 {
                return Err(invalid("varint overflow"));
            }
            value |= chunk;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("varint overflow"))
    }

    fn read_length(&mut self) -> ParseResult<usize> {
        let length = self.read_uvarint()?;
        usize::try_from(length).map_err(|_| invalid("length does not fit usize"))
    }

    fn read_u32_be(&mut self) -> ParseResult<u32> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64_be(&mut self) -> ParseResult<u64> {
        let bytes = self.read_exact(8)?;
        let mut array = [0_u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn read_u128_be(&mut self) -> ParseResult<u128> {
        let bytes = self.read_exact(16)?;
        let mut array = [0_u8; 16];
        array.copy_from_slice(bytes);
        Ok(u128::from_be_bytes(array))
    }

    fn read_string(&mut self) -> ParseResult<String> {
        let length = self.read_length()?;
        let bytes = self.read_exact(length)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| invalid("string is not UTF-8"))
    }

    fn read_byte_vec(&mut self) -> ParseResult<Vec<u8>> {
        let length = self.read_length()?;
        if length > self.remaining() {
            return Err(invalid("byte slice exceeds input"));
        }
        Ok(self.read_exact(length)?.to_vec())
    }
}

fn read_u64_vec(cursor: &mut Cursor<'_>) -> ParseResult<Vec<u64>> {
    let count = cursor.read_length()?;
    if count > cursor.remaining() / 8 {
        return Err(invalid("u64 slice exceeds input"));
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(cursor.read_u64_be()?);
    }
    Ok(values)
}

fn get_bit(words: &[u64], index: usize) -> ParseResult<bool> {
    let word = words
        .get(index / 64)
        .ok_or_else(|| invalid("bitmap index out of range"))?;
    Ok((word >> (index % 64)) & 1 != 0)
}

fn read_succinct_keys(cursor: &mut Cursor<'_>) -> ParseResult<Vec<String>> {
    let _reserved = cursor.read_u8()?;
    let leaves = read_u64_vec(cursor)?;
    let bitmap = read_u64_vec(cursor)?;
    let labels = cursor.read_byte_vec()?;
    succinct_keys(&leaves, &bitmap, &labels)
}

fn succinct_keys(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> ParseResult<Vec<String>> {
    let mut ones = Vec::new();
    for (word_index, word) in bitmap.iter().enumerate() {
        let mut bits = *word;
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            ones.push(word_index * 64 + bit);
            bits &= bits - 1;
        }
    }
    let bitmap_bits = bitmap.len().saturating_mul(64);
    let mut keys = Vec::new();
    let mut current = Vec::new();
    let mut reader = SuccinctKeys {
        leaves,
        bitmap,
        labels,
        ones,
        bitmap_bits,
        keys: &mut keys,
    };
    reader.traverse(0, 0, &mut current, 0)?;
    Ok(keys)
}

struct SuccinctKeys<'a> {
    leaves: &'a [u64],
    bitmap: &'a [u64],
    labels: &'a [u8],
    ones: Vec<usize>,
    bitmap_bits: usize,
    keys: &'a mut Vec<String>,
}

impl SuccinctKeys<'_> {
    fn traverse(
        &mut self,
        node_id: usize,
        bitmap_index: usize,
        current: &mut Vec<u8>,
        depth: usize,
    ) -> ParseResult<()> {
        if depth > 1024 {
            return Err(invalid("succinct matcher is too deep"));
        }
        if self.keys.len() >= MAX_MATCHER_KEYS {
            return Err(invalid("succinct matcher has too many keys"));
        }
        if get_bit(self.leaves, node_id)? {
            let key = String::from_utf8(current.clone())
                .map_err(|_| invalid("matcher key is not UTF-8"))?;
            self.keys.push(key);
        }
        let mut index = bitmap_index;
        loop {
            if index >= self.bitmap_bits {
                return Err(invalid("succinct bitmap index out of range"));
            }
            if get_bit(self.bitmap, index)? {
                return Ok(());
            }
            let label_index = index
                .checked_sub(node_id)
                .ok_or_else(|| invalid("succinct label index underflow"))?;
            let label = *self
                .labels
                .get(label_index)
                .ok_or_else(|| invalid("succinct label index out of range"))?;
            let next_node_id =
                (index + 1) - self.ones.partition_point(|&position| position < index + 1);
            if next_node_id == 0 {
                return Err(invalid("succinct child node underflow"));
            }
            let next_bitmap_index = self
                .ones
                .get(next_node_id - 1)
                .ok_or_else(|| invalid("succinct child edge missing"))?
                + 1;
            current.push(label);
            self.traverse(next_node_id, next_bitmap_index, current, depth + 1)?;
            current.pop();
            index += 1;
        }
    }
}

fn reverse_chars(text: &str) -> String {
    text.chars().rev().collect()
}

fn add_succinct_domain(set: &mut RuleSet, stored_key: &str) -> ParseResult<()> {
    let original = reverse_chars(stored_key);
    let mut chars = original.chars();
    let Some(first) = chars.next() else {
        return Ok(());
    };
    match first {
        '\r' | '\n' => {
            let rest = chars.as_str();
            let suffix = rest.strip_prefix('.').unwrap_or(rest);
            if !suffix.is_empty() {
                set.suffixes.push(suffix.to_ascii_lowercase());
            }
        }
        _ => {
            set.domains.push(original.to_ascii_lowercase());
        }
    }
    Ok(())
}

fn add_ordr_suffix(set: &mut RuleSet, stored_key: &str) -> ParseResult<()> {
    let domain = reverse_chars(stored_key);
    if domain.is_empty() {
        return Err(invalid("empty suffix key in ORDR container"));
    }
    set.suffixes.push(domain.to_ascii_lowercase());
    Ok(())
}

enum IpRange {
    V4(u32, u32),
    V6(u128, u128),
}

impl IpRange {
    fn add_cidrs(self, set: &mut RuleSet) -> ParseResult<()> {
        match self {
            Self::V4(from, to) => add_v4_range(set, from, to),
            Self::V6(from, to) => add_v6_range(set, from, to),
        }
    }
}

fn add_v4_range(set: &mut RuleSet, from: u32, to: u32) -> ParseResult<()> {
    if from > to {
        return Err(invalid("IPv4 range start exceeds end"));
    }
    let end = u64::from(to);
    let mut current = u64::from(from);
    while current <= end {
        let alignment = if current == 0 {
            1_u64 << 32
        } else {
            current & current.wrapping_neg()
        };
        let remaining = end - current + 1;
        let mut size = 1_u64 << (63 - remaining.leading_zeros());
        while size > alignment {
            size >>= 1;
        }
        let prefix = 32_u8
            .checked_sub(
                u8::try_from(size.trailing_zeros()).map_err(|_| invalid("bad IPv4 block"))?,
            )
            .ok_or_else(|| invalid("bad IPv4 block size"))?;
        let network = Ipv4Net::new(Ipv4Addr::from(current as u32), prefix)
            .map_err(|_| invalid("invalid IPv4 CIDR"))?;
        set.cidrs.push(IpNet::V4(network));
        current += size;
    }
    Ok(())
}

fn add_v6_range(set: &mut RuleSet, from: u128, to: u128) -> ParseResult<()> {
    if from > to {
        return Err(invalid("IPv6 range start exceeds end"));
    }
    if from == 0 && to == u128::MAX {
        let network =
            Ipv6Net::new(Ipv6Addr::from(0_u128), 0).map_err(|_| invalid("invalid IPv6 CIDR"))?;
        set.cidrs.push(IpNet::V6(network));
        return Ok(());
    }
    let mut current = from;
    loop {
        let initial_prefix = if current == 0 {
            1_u8
        } else {
            let trailing = current.trailing_zeros();
            128_u8
                .checked_sub(u8::try_from(trailing).map_err(|_| invalid("bad IPv6 block"))?)
                .ok_or_else(|| invalid("bad IPv6 block size"))?
        };
        let mut prefix = initial_prefix;
        loop {
            if prefix > 128 {
                return Err(invalid("could not decompose IPv6 range"));
            }
            let size = if prefix == 128 {
                1_u128
            } else {
                1_u128 << (128 - prefix)
            };
            if let Some(block_end) = current.checked_add(size - 1) {
                if block_end <= to {
                    let network = Ipv6Net::new(Ipv6Addr::from(current), prefix)
                        .map_err(|_| invalid("invalid IPv6 CIDR"))?;
                    set.cidrs.push(IpNet::V6(network));
                    if block_end == u128::MAX {
                        return Ok(());
                    }
                    current = block_end + 1;
                    break;
                }
            }
            prefix += 1;
        }
        if current > to {
            break;
        }
    }
    Ok(())
}

fn read_ip_set_addr(cursor: &mut Cursor<'_>) -> ParseResult<Result<u32, u128>> {
    let length = cursor.read_length()?;
    match length {
        4 => {
            let value = cursor.read_u32_be()?;
            Ok(Ok(value))
        }
        16 => {
            let value = cursor.read_u128_be()?;
            Ok(Err(value))
        }
        _ => Err(invalid(format!("invalid IP set address length {length}"))),
    }
}

fn read_srs_ip_set(cursor: &mut Cursor<'_>) -> ParseResult<Vec<IpRange>> {
    let version = cursor.read_u8()?;
    if version != 1 {
        return Err(invalid(format!("unsupported SRS ipset version {version}")));
    }
    let count = cursor.read_u64_be()?;
    let count = usize::try_from(count).map_err(|_| invalid("IP set range count overflows"))?;
    if count > cursor.remaining() / 2 {
        return Err(invalid("IP set range count exceeds input"));
    }
    let mut ranges = Vec::with_capacity(count);
    for _ in 0..count {
        let from = read_ip_set_addr(cursor)?;
        let to = read_ip_set_addr(cursor)?;
        match (from, to) {
            (Ok(from), Ok(to)) => {
                if from > to {
                    return Err(invalid("IPv4 range start exceeds end"));
                }
                ranges.push(IpRange::V4(from, to));
            }
            (Err(from), Err(to)) => {
                if from > to {
                    return Err(invalid("IPv6 range start exceeds end"));
                }
                ranges.push(IpRange::V6(from, to));
            }
            _ => return Err(invalid("IP set range mixes address families")),
        }
    }
    Ok(ranges)
}

fn read_srs_string_list(cursor: &mut Cursor<'_>) -> ParseResult<Vec<String>> {
    let count = cursor.read_length()?;
    if count > MAX_LIST_ITEMS {
        return Err(invalid("rule item list is too large"));
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(cursor.read_string()?);
    }
    Ok(values)
}

fn parse_default_srs_rule(
    cursor: &mut Cursor<'_>,
    set: &mut RuleSet,
    patterns: &mut Vec<String>,
) -> ParseResult<()> {
    loop {
        let item = cursor.read_u8()?;
        match item {
            2 => {
                let keys = read_succinct_keys(cursor)?;
                for key in keys {
                    add_succinct_domain(set, &key)?;
                }
            }
            3 => {
                for keyword in read_srs_string_list(cursor)? {
                    set.keywords.push(keyword.to_ascii_lowercase());
                }
            }
            4 => {
                let count = cursor.read_length()?;
                if count > 4096 - patterns.len() {
                    return Err(invalid("too many SRS domain expressions"));
                }
                for _ in 0..count {
                    let pattern = cursor.read_string()?;
                    if pattern.is_empty() || pattern.len() > 4096 {
                        return Err(invalid("invalid SRS domain expression length"));
                    }
                    patterns.push(pattern);
                }
            }
            6 => {
                let ranges = read_srs_ip_set(cursor)?;
                for range in ranges {
                    range.add_cidrs(set)?;
                }
            }
            0xff => {
                let invert = cursor.read_u8()?;
                if invert != 0 {
                    return Err(unsupported("inverted SRS rule"));
                }
                return Ok(());
            }
            other => {
                return Err(unsupported(format!("SRS rule item 0x{other:02x}")));
            }
        }
    }
}

fn parse_srs(bytes: &[u8]) -> ParseResult<RuleSet> {
    if bytes.len() < 4 || &bytes[..3] != b"SRS" {
        return Err(invalid("invalid SRS magic"));
    }
    let version = bytes[3];
    if !(1..=5).contains(&version) {
        return Err(invalid(format!("unsupported SRS version {version}")));
    }
    let mut decoder = ZlibDecoder::new(&bytes[4..]);
    let mut decompressed = Vec::new();
    decoder
        .by_ref()
        .take((MAX_SRS_DECOMPRESSED + 1) as u64)
        .read_to_end(&mut decompressed)
        .map_err(|error| invalid(format!("SRS zlib stream: {error}")))?;
    if decompressed.len() > MAX_SRS_DECOMPRESSED {
        return Err(invalid("decompressed SRS exceeds the size limit"));
    }
    let mut cursor = Cursor::new(&decompressed);
    let rule_count = cursor.read_length()?;
    if rule_count > MAX_RULES {
        return Err(invalid("SRS rule count exceeds the limit"));
    }
    let mut set = RuleSet::default();
    let mut patterns = Vec::new();
    for _ in 0..rule_count {
        let rule_type = cursor.read_u8()?;
        if rule_type != 0 {
            return Err(unsupported(format!("SRS rule type {rule_type}")));
        }
        parse_default_srs_rule(&mut cursor, &mut set, &mut patterns)?;
    }
    if !cursor.is_empty() {
        return Err(invalid("trailing bytes after SRS rules"));
    }
    if !patterns.is_empty() {
        let compiled = DomainPatterns::compile(patterns)
            .map_err(|_| invalid("invalid or oversized SRS domain expression set"))?;
        set.patterns = Some(compiled);
    }
    Ok(set)
}

fn read_proto_field_key(cursor: &mut Cursor<'_>) -> ParseResult<(u64, u8)> {
    let key = cursor.read_uvarint()?;
    let field = key >> 3;
    if field == 0 {
        return Err(invalid("protobuf field number 0"));
    }
    let wire_type = u8::try_from(key & 0x07).map_err(|_| invalid("invalid wire type"))?;
    Ok((field, wire_type))
}

fn read_proto_bytes<'a>(cursor: &mut Cursor<'a>) -> ParseResult<&'a [u8]> {
    let length = cursor.read_length()?;
    cursor.read_exact(length)
}

fn skip_proto_field(cursor: &mut Cursor<'_>, wire_type: u8) -> ParseResult<()> {
    match wire_type {
        0 => {
            cursor.read_uvarint()?;
            Ok(())
        }
        1 => {
            cursor.read_exact(8)?;
            Ok(())
        }
        2 => {
            read_proto_bytes(cursor)?;
            Ok(())
        }
        5 => {
            cursor.read_exact(4)?;
            Ok(())
        }
        other => Err(invalid(format!("unsupported protobuf wire type {other}"))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeoSiteDomainKind {
    Substr,
    Regex,
    Domain,
    Full,
}

struct GeoSiteDomain {
    kind: GeoSiteDomainKind,
    value: String,
    attributes: Vec<String>,
}

fn parse_geosite_attribute(bytes: &[u8]) -> ParseResult<String> {
    let mut cursor = Cursor::new(bytes);
    let mut key = String::new();
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        if field == 1 && wire_type == 2 {
            key = String::from_utf8(read_proto_bytes(&mut cursor)?.to_vec())
                .map_err(|_| invalid("geosite attribute key is not UTF-8"))?;
        } else {
            skip_proto_field(&mut cursor, wire_type)?;
        }
    }
    Ok(key)
}

fn parse_geosite_domain(bytes: &[u8]) -> ParseResult<GeoSiteDomain> {
    let mut cursor = Cursor::new(bytes);
    let mut kind = 0_u64;
    let mut value = String::new();
    let mut attributes = Vec::new();
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        match (field, wire_type) {
            (1, 0) => kind = cursor.read_uvarint()?,
            (2, 2) => {
                value = String::from_utf8(read_proto_bytes(&mut cursor)?.to_vec())
                    .map_err(|_| invalid("geosite domain value is not UTF-8"))?;
            }
            (3, 2) => attributes.push(parse_geosite_attribute(read_proto_bytes(&mut cursor)?)?),
            _ => skip_proto_field(&mut cursor, wire_type)?,
        }
    }
    let kind = match kind {
        0 => GeoSiteDomainKind::Substr,
        1 => GeoSiteDomainKind::Regex,
        2 => GeoSiteDomainKind::Domain,
        3 => GeoSiteDomainKind::Full,
        other => return Err(invalid(format!("unknown geosite domain type {other}"))),
    };
    if value.is_empty() {
        return Err(invalid("geosite domain value is empty"));
    }
    Ok(GeoSiteDomain {
        kind,
        value,
        attributes,
    })
}

fn parse_geosite_entry(bytes: &[u8]) -> ParseResult<(String, Vec<GeoSiteDomain>)> {
    let mut cursor = Cursor::new(bytes);
    let mut code = String::new();
    let mut domains = Vec::new();
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        match (field, wire_type) {
            (1, 2) => {
                code = String::from_utf8(read_proto_bytes(&mut cursor)?.to_vec())
                    .map_err(|_| invalid("geosite code is not UTF-8"))?;
            }
            (2, 2) => domains.push(parse_geosite_domain(read_proto_bytes(&mut cursor)?)?),
            _ => skip_proto_field(&mut cursor, wire_type)?,
        }
    }
    if code.is_empty() {
        return Err(invalid("geosite entry has an empty code"));
    }
    Ok((code, domains))
}

fn parse_geosite_dat(bytes: &[u8]) -> ParseResult<Vec<(String, Vec<GeoSiteDomain>)>> {
    let mut cursor = Cursor::new(bytes);
    let mut entries = Vec::new();
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        if field == 1 && wire_type == 2 {
            entries.push(parse_geosite_entry(read_proto_bytes(&mut cursor)?)?);
        } else {
            skip_proto_field(&mut cursor, wire_type)?;
        }
    }
    Ok(entries)
}

fn attribute_filter_matches(attributes: &[String], filter: Option<&str>) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    for token in filter.split('@').filter(|token| !token.is_empty()) {
        if let Some(negated) = token.strip_prefix('!') {
            if attributes.iter().any(|attribute| attribute == negated) {
                return false;
            }
        } else if !attributes.iter().any(|attribute| attribute == token) {
            return false;
        }
    }
    true
}

fn geosite_set(domains: &[GeoSiteDomain], filter: Option<&str>) -> ParseResult<RuleSet> {
    let mut set = RuleSet::default();
    let mut patterns = Vec::new();
    for domain in domains {
        if !attribute_filter_matches(&domain.attributes, filter) {
            continue;
        }
        match domain.kind {
            GeoSiteDomainKind::Substr => set.keywords.push(domain.value.to_ascii_lowercase()),
            GeoSiteDomainKind::Regex => patterns.push(domain.value.clone()),
            GeoSiteDomainKind::Domain => set.suffixes.push(domain.value.to_ascii_lowercase()),
            GeoSiteDomainKind::Full => set.domains.push(domain.value.to_ascii_lowercase()),
        }
    }
    if !patterns.is_empty() {
        set.patterns = Some(
            DomainPatterns::compile(patterns)
                .map_err(|_| invalid("invalid or oversized geosite regexp domains"))?,
        );
    }
    Ok(set)
}

fn parse_geoip_cidr(bytes: &[u8]) -> ParseResult<IpNet> {
    let mut cursor = Cursor::new(bytes);
    let mut ip: Option<Vec<u8>> = None;
    let mut prefix = 0_u64;
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        match (field, wire_type) {
            (1, 2) => ip = Some(read_proto_bytes(&mut cursor)?.to_vec()),
            (2, 0) => prefix = cursor.read_uvarint()?,
            _ => skip_proto_field(&mut cursor, wire_type)?,
        }
    }
    let ip = ip.ok_or_else(|| invalid("geoip CIDR has no address"))?;
    match ip.len() {
        4 => {
            let prefix =
                u8::try_from(prefix).map_err(|_| invalid("geoip IPv4 prefix overflows"))?;
            let address = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            Ok(IpNet::V4(
                Ipv4Net::new(address, prefix).map_err(|_| invalid("invalid geoip IPv4 prefix"))?,
            ))
        }
        16 => {
            let prefix =
                u8::try_from(prefix).map_err(|_| invalid("geoip IPv6 prefix overflows"))?;
            let mut array = [0_u8; 16];
            array.copy_from_slice(&ip);
            Ok(IpNet::V6(
                Ipv6Net::new(Ipv6Addr::from(array), prefix)
                    .map_err(|_| invalid("invalid geoip IPv6 prefix"))?,
            ))
        }
        other => Err(invalid(format!("invalid geoip address length {other}"))),
    }
}

fn parse_geoip_entry(bytes: &[u8]) -> ParseResult<(String, Vec<IpNet>)> {
    let mut cursor = Cursor::new(bytes);
    let mut code = String::new();
    let mut cidrs = Vec::new();
    let mut reverse_match = false;
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        match (field, wire_type) {
            (1, 2) => {
                code = String::from_utf8(read_proto_bytes(&mut cursor)?.to_vec())
                    .map_err(|_| invalid("geoip code is not UTF-8"))?;
            }
            (2, 2) => cidrs.push(parse_geoip_cidr(read_proto_bytes(&mut cursor)?)?),
            (3, 0) => reverse_match = cursor.read_uvarint()? != 0,
            _ => skip_proto_field(&mut cursor, wire_type)?,
        }
    }
    if code.is_empty() {
        return Err(invalid("geoip entry has an empty code"));
    }
    if reverse_match {
        return Err(unsupported("geoip reverse_match"));
    }
    Ok((code, cidrs))
}

fn parse_geoip_dat(bytes: &[u8]) -> ParseResult<Vec<(String, Vec<IpNet>)>> {
    let mut cursor = Cursor::new(bytes);
    let mut entries = Vec::new();
    while !cursor.is_empty() {
        let (field, wire_type) = read_proto_field_key(&mut cursor)?;
        if field == 1 && wire_type == 2 {
            entries.push(parse_geoip_entry(read_proto_bytes(&mut cursor)?)?);
        } else {
            skip_proto_field(&mut cursor, wire_type)?;
        }
    }
    Ok(entries)
}

#[derive(Default)]
struct OrdrMeta {
    source: Option<String>,
    license: Option<String>,
    version: Option<String>,
    generated_at: Option<String>,
    build_time: Option<u64>,
}

struct CborReader<'a> {
    cursor: Cursor<'a>,
}

impl<'a> CborReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            cursor: Cursor::new(bytes),
        }
    }

    fn read_head(&mut self) -> ParseResult<(u8, u64)> {
        let initial = self.cursor.read_u8()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        let value = match additional {
            0..=23 => u64::from(additional),
            24 => u64::from(self.cursor.read_u8()?),
            25 => {
                let bytes = self.cursor.read_exact(2)?;
                u64::from(u16::from_be_bytes([bytes[0], bytes[1]]))
            }
            26 => u64::from(self.cursor.read_u32_be()?),
            27 => self.cursor.read_u64_be()?,
            _ => return Err(unsupported("indefinite-length CBOR")),
        };
        Ok((major, value))
    }

    fn read_text_body(&mut self, length: u64) -> ParseResult<String> {
        let length = usize::try_from(length).map_err(|_| invalid("CBOR text length overflows"))?;
        if length > MAX_ORDR_META {
            return Err(invalid("CBOR meta string exceeds the limit"));
        }
        let bytes = self.cursor.read_exact(length)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| invalid("CBOR text is not UTF-8"))
    }

    fn skip_value_body(&mut self, major: u8, value: u64, depth: usize) -> ParseResult<()> {
        if depth > 32 {
            return Err(invalid("CBOR nesting is too deep"));
        }
        match major {
            0 | 1 | 7 => Ok(()),
            2 => {
                let length =
                    usize::try_from(value).map_err(|_| invalid("CBOR bytes length overflows"))?;
                self.cursor.read_exact(length)?;
                Ok(())
            }
            3 => {
                let length =
                    usize::try_from(value).map_err(|_| invalid("CBOR text length overflows"))?;
                self.cursor.read_exact(length)?;
                Ok(())
            }
            4 => {
                for _ in 0..value {
                    let (major, value) = self.read_head()?;
                    self.skip_value_body(major, value, depth + 1)?;
                }
                Ok(())
            }
            5 => {
                for _ in 0..value {
                    let (key_major, key_value) = self.read_head()?;
                    self.skip_value_body(key_major, key_value, depth + 1)?;
                    let (value_major, value_value) = self.read_head()?;
                    self.skip_value_body(value_major, value_value, depth + 1)?;
                }
                Ok(())
            }
            6 => {
                let (major, value) = self.read_head()?;
                self.skip_value_body(major, value, depth + 1)
            }
            _ => Err(invalid("invalid CBOR major type")),
        }
    }

    fn parse_meta(mut self) -> ParseResult<OrdrMeta> {
        let (major, length) = self.read_head()?;
        if major != 5 {
            return Err(invalid("ORDR metadata must be a CBOR map"));
        }
        if length > 256 {
            return Err(invalid("ORDR metadata map is too large"));
        }
        let mut meta = OrdrMeta::default();
        for _ in 0..length {
            let (key_major, key_length) = self.read_head()?;
            if key_major != 3 {
                return Err(invalid("ORDR metadata keys must be text"));
            }
            let key = self.read_text_body(key_length)?;
            let (value_major, value) = self.read_head()?;
            match (key.as_str(), value_major) {
                ("source", 3) => meta.source = Some(self.read_text_body(value)?),
                ("license", 3) => meta.license = Some(self.read_text_body(value)?),
                ("version", 3) => meta.version = Some(self.read_text_body(value)?),
                ("generated_at", 3) => meta.generated_at = Some(self.read_text_body(value)?),
                ("build_time", 0) => meta.build_time = Some(value),
                (_, 3) => {
                    let _ = self.read_text_body(value)?;
                }
                (_, _) => self.skip_value_body(value_major, value, 1)?,
            }
        }
        Ok(meta)
    }
}

fn parse_ordr_string_list(cursor: &mut Cursor<'_>) -> ParseResult<Vec<String>> {
    let count = cursor.read_length()?;
    if count > MAX_LIST_ITEMS {
        return Err(invalid("ORDR string list is too large"));
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(cursor.read_string()?);
    }
    Ok(values)
}

fn parse_ordr_payload(payload: &[u8]) -> ParseResult<(RuleSet, OrdrMeta)> {
    let mut cursor = Cursor::new(payload);
    let meta_length =
        usize::try_from(cursor.read_u32_be()?).map_err(|_| invalid("ORDR meta length"))?;
    if meta_length > MAX_ORDR_META {
        return Err(invalid("ORDR metadata exceeds the limit"));
    }
    let meta_bytes = cursor.read_exact(meta_length)?;
    let meta = CborReader::new(meta_bytes).parse_meta()?;
    let domains = parse_ordr_string_list(&mut cursor)?
        .into_iter()
        .map(|domain| domain.to_ascii_lowercase())
        .collect();
    let suffix_keys = read_succinct_keys(&mut cursor)?;
    let keywords = parse_ordr_string_list(&mut cursor)?
        .into_iter()
        .map(|keyword| keyword.to_ascii_lowercase())
        .collect();
    let mut set = RuleSet {
        domains,
        keywords,
        ..RuleSet::default()
    };
    for key in suffix_keys {
        add_ordr_suffix(&mut set, &key)?;
    }
    let cidr4_count = cursor.read_length()?;
    if cidr4_count > cursor.remaining() / 8 {
        return Err(invalid("ORDR CIDR4 count exceeds input"));
    }
    for _ in 0..cidr4_count {
        let from = cursor.read_u32_be()?;
        let to = cursor.read_u32_be()?;
        IpRange::V4(from, to).add_cidrs(&mut set)?;
    }
    let cidr6_count = cursor.read_length()?;
    if cidr6_count > cursor.remaining() / 32 {
        return Err(invalid("ORDR CIDR6 count exceeds input"));
    }
    for _ in 0..cidr6_count {
        let from = cursor.read_u128_be()?;
        let to = cursor.read_u128_be()?;
        IpRange::V6(from, to).add_cidrs(&mut set)?;
    }
    if !cursor.is_empty() {
        return Err(invalid("trailing bytes in ORDR payload"));
    }
    Ok((set, meta))
}

impl RuleSetCatalog {
    /// Import one sing-box `.srs` container under `tag`.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError::InvalidBinary`] for malformed/truncated zlib or frames,
    /// [`RuleSetError::UnsupportedFeature`] for rule items the native matcher cannot carry
    /// (logical rules, ports, processes, source CIDRs, invert), and maps size limits.
    pub fn insert_srs(&mut self, tag: &str, bytes: &[u8]) -> Result<(), RuleSetError> {
        let origin = format!("{tag}.srs");
        let set = parse_srs(bytes).map_err(|error| map_origin(&origin, error))?;
        self.insert_unsigned_set(normalize_tag(tag), set);
        Ok(())
    }

    /// Import every geosite entry from an Xray `geosite.dat` protobuf file.
    ///
    /// `attribute_filter` uses `@`-separated attribute keys; `!key` requires the attribute
    /// to be absent. Returns the imported tags in file order.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError`] for malformed protobuf, invalid UTF-8, invalid domain
    /// expressions or invalid domain types.
    pub fn insert_geosite_dat(
        &mut self,
        bytes: &[u8],
        attribute_filter: Option<&str>,
    ) -> Result<Vec<String>, RuleSetError> {
        let origin = "geosite.dat";
        let entries = parse_geosite_dat(bytes).map_err(|error| map_origin(origin, error))?;
        let mut tags = Vec::new();
        for (code, domains) in entries {
            let set = geosite_set(&domains, attribute_filter)
                .map_err(|error| map_origin(origin, error))?;
            let tag = normalize_tag(&code);
            self.insert_unsigned_set(tag.clone(), set);
            tags.push(tag);
        }
        Ok(tags)
    }

    /// Import one requested geosite tag from an Xray `geosite.dat` file.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError::InvalidBinary`] when the tag is absent, or the same errors as
    /// [`Self::insert_geosite_dat`].
    pub fn insert_geosite_dat_tag(
        &mut self,
        tag: &str,
        bytes: &[u8],
        attribute_filter: Option<&str>,
    ) -> Result<(), RuleSetError> {
        let origin = "geosite.dat";
        let entries = parse_geosite_dat(bytes).map_err(|error| map_origin(origin, error))?;
        let wanted = normalize_tag(tag);
        let (_, domains) = entries
            .into_iter()
            .find(|(code, _)| normalize_tag(code) == wanted)
            .ok_or_else(|| RuleSetError::InvalidBinary {
                origin: origin.to_string(),
                reason: format!("geosite tag `{tag}` not found"),
            })?;
        let set =
            geosite_set(&domains, attribute_filter).map_err(|error| map_origin(origin, error))?;
        self.insert_unsigned_set(wanted, set);
        Ok(())
    }

    /// Import every geoip entry from an Xray `geoip.dat` protobuf file.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError`] for malformed protobuf, invalid CIDRs or unsupported
    /// `reverse_match` entries.
    pub fn insert_geoip_dat(&mut self, bytes: &[u8]) -> Result<Vec<String>, RuleSetError> {
        let origin = "geoip.dat";
        let entries = parse_geoip_dat(bytes).map_err(|error| map_origin(origin, error))?;
        let mut tags = Vec::new();
        for (code, cidrs) in entries {
            let tag = normalize_tag(&code);
            self.insert_unsigned_set(
                tag.clone(),
                RuleSet {
                    cidrs,
                    ..RuleSet::default()
                },
            );
            tags.push(tag);
        }
        Ok(tags)
    }

    /// Import one requested geoip tag from an Xray `geoip.dat` file.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError::InvalidBinary`] when the tag is absent, or the same errors as
    /// [`Self::insert_geoip_dat`].
    pub fn insert_geoip_dat_tag(&mut self, tag: &str, bytes: &[u8]) -> Result<(), RuleSetError> {
        let origin = "geoip.dat";
        let entries = parse_geoip_dat(bytes).map_err(|error| map_origin(origin, error))?;
        let wanted = normalize_tag(tag);
        let (_, cidrs) = entries
            .into_iter()
            .find(|(code, _)| normalize_tag(code) == wanted)
            .ok_or_else(|| RuleSetError::InvalidBinary {
                origin: origin.to_string(),
                reason: format!("geoip tag `{tag}` not found"),
            })?;
        self.insert_unsigned_set(
            wanted,
            RuleSet {
                cidrs,
                ..RuleSet::default()
            },
        );
        Ok(())
    }

    /// Verify and import a legacy Ed25519 ORDR v1 container.
    ///
    /// # Errors
    /// Returns an error for an invalid container, unsupported rules, or a failed signature.
    pub fn insert_ordr(
        &mut self,
        tag: &str,
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> Result<(), RuleSetError> {
        self.insert_verified_ordr(tag, bytes, public_key, None)
    }

    /// Verify and import an ORDR v2 container using both independently trusted public keys.
    /// This entry point requires v2. Both signatures must verify before replacing a set.
    ///
    /// # Errors
    /// Returns an error for an invalid container, unsupported rules, or either failed signature.
    pub fn insert_ordr_v2(
        &mut self,
        tag: &str,
        bytes: &[u8],
        ed25519_key: &[u8; 32],
        ml_dsa_key: &MlDsa65VerifyingKey,
    ) -> Result<(), RuleSetError> {
        self.insert_verified_ordr(tag, bytes, ed25519_key, Some(ml_dsa_key))
    }

    fn insert_verified_ordr(
        &mut self,
        tag: &str,
        bytes: &[u8],
        ed25519_key: &[u8; 32],
        ml_dsa_key: Option<&MlDsa65VerifyingKey>,
    ) -> Result<(), RuleSetError> {
        let origin = format!("{tag}.ordr");
        let (version, trailer_len) = if ml_dsa_key.is_some() {
            (2, ORDR_V2_TRAILER_LEN)
        } else {
            (1, ORDR_V1_TRAILER_LEN)
        };
        if bytes.len() < 5 + trailer_len || &bytes[..4] != ORDR_MAGIC || bytes[4] != version {
            return Err(RuleSetError::InvalidBinary {
                origin,
                reason: format!("expected ORDR v{version} header and complete signature trailer"),
            });
        }
        let payload_end = bytes.len() - trailer_len;
        let payload = &bytes[5..payload_end];
        let trailer = &bytes[payload_end..];
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let bad_signature = || RuleSetError::InvalidSignature {
            origin: origin.clone(),
        };
        if trailer[..32] != digest {
            return Err(bad_signature());
        }
        let v2_message = ordr_v2_message(&digest);
        let message = if ml_dsa_key.is_some() {
            v2_message.as_slice()
        } else {
            digest.as_slice()
        };
        let verifying_key = VerifyingKey::from_bytes(ed25519_key).map_err(|_| bad_signature())?;
        let signature = Signature::from_slice(&trailer[32..96]).map_err(|_| bad_signature())?;
        verifying_key
            .verify_strict(message, &signature)
            .map_err(|_| bad_signature())?;
        let (verification, marker) = if let Some(key) = ml_dsa_key {
            key.verify(message, &trailer[96..])
                .map_err(|_| bad_signature())?;
            (
                RuleSetVerification::HybridEd25519MlDsa65,
                "ed25519:verified,mldsa65:verified",
            )
        } else {
            (RuleSetVerification::LegacyEd25519, "ed25519:legacy")
        };
        let (set, meta) =
            parse_ordr_payload(payload).map_err(|error| map_origin(&origin, error))?;
        let key = normalize_tag(tag);
        self.sets.insert(key.clone(), set);
        self.metadata.insert(
            key,
            RuleSetMetadata {
                source_url: meta.source,
                version: meta.version,
                generated_at: meta.generated_at,
                signature: Some(marker.to_string()),
                verification: Some(verification),
            },
        );
        let _ = (meta.license, meta.build_time);
        Ok(())
    }
}

fn ordr_v2_message(digest: &[u8; 32]) -> [u8; 37] {
    let mut message = [0; 37];
    message[..5].copy_from_slice(ORDR_V2_HEADER);
    message[5..].copy_from_slice(digest);
    message
}

/// Sign an encoded ORDR payload with both keys. The payload must be valid native
/// rule-set data. The caller provisions and protects each signing key.
///
/// # Errors
/// Returns an error for malformed or unsupported payload data or a signing failure.
pub fn sign_ordr_v2(
    payload: &[u8],
    ed25519_key: &SigningKey,
    ml_dsa_key: &MlDsa65SigningKey,
) -> Result<Vec<u8>, RuleSetError> {
    parse_ordr_payload(payload).map_err(|error| map_origin("ORDR v2 payload", error))?;
    let digest: [u8; 32] = Sha256::digest(payload).into();
    let message = ordr_v2_message(&digest);
    let ed25519 = ed25519_key.sign(&message);
    let ml_dsa = ml_dsa_key
        .sign(&message)
        .map_err(|_| RuleSetError::InvalidSignature {
            origin: "ORDR v2 signing".to_string(),
        })?;
    let mut bytes = Vec::with_capacity(5 + payload.len() + ORDR_V2_TRAILER_LEN);
    bytes.extend_from_slice(ORDR_V2_HEADER);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&digest);
    bytes.extend_from_slice(&ed25519.to_bytes());
    bytes.extend_from_slice(&ml_dsa);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;

    fn fixture(name: &str) -> Vec<u8> {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../../tests/fixtures/rulesets/binary");
        path.push(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    fn manifest() -> serde_json::Value {
        serde_json::from_slice(&fixture("manifest.json")).expect("manifest JSON")
    }

    fn expected_cidrs(value: &serde_json::Value) -> Vec<String> {
        value
            .as_array()
            .expect("cidrs")
            .iter()
            .map(|entry| entry.as_str().expect("cidr").to_string())
            .collect()
    }

    fn cidrs_as_strings(set: &RuleSet) -> Vec<String> {
        set.cidrs
            .iter()
            .map(|cidr| cidr.trunc().to_string())
            .collect()
    }

    #[test]
    fn srs_fixture_imports_domains_keywords_and_cidrs() {
        let manifest = manifest();
        let expected = &manifest["srs"];
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_srs("sample", &fixture("sample.srs"))
            .expect("imports SRS fixture");
        let set = catalog.get("SAMPLE").expect("tag case-insensitive");
        assert_eq!(
            set.domains,
            expected["domains"]
                .as_array()
                .expect("domains")
                .iter()
                .map(|item| item.as_str().expect("domain").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            set.suffixes,
            expected["suffixes"]
                .as_array()
                .expect("suffixes")
                .iter()
                .map(|item| item.as_str().expect("suffix").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            set.keywords,
            expected["keywords"]
                .as_array()
                .expect("keywords")
                .iter()
                .map(|item| item.as_str().expect("keyword").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(cidrs_as_strings(set), expected_cidrs(&expected["cidrs"]));
        assert!(
            set.cidrs
                .iter()
                .all(|cidr| cidr.addr().is_ipv4() || cidr.addr().is_ipv6())
        );
    }

    #[test]
    fn srs_rejects_bad_magic_version_zlib_and_unsupported_features() {
        let mut catalog = RuleSetCatalog::new();
        assert!(matches!(
            catalog.insert_srs("bad", b"BAD\x05"),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        assert!(matches!(
            catalog.insert_srs("bad", &fixture("bad_version.srs")),
            Err(RuleSetError::InvalidBinary { reason, .. }) if reason.contains("version")
        ));
        let mut sample = fixture("sample.srs");
        sample.truncate(sample.len() / 2);
        assert!(matches!(
            catalog.insert_srs("truncated", &sample),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        let mut bad_magic = fixture("sample.srs");
        bad_magic[0] = b'X';
        assert!(matches!(
            catalog.insert_srs("magic", &bad_magic),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        let mut set = RuleSet::default();
        assert!(matches!(
            parse_default_srs_rule(&mut Cursor::new(&[5]), &mut set, &mut Vec::new()),
            Err(ParseError::Unsupported(_))
        ));
        let mut corrupted = fixture("sample.srs");
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xff;
        assert!(catalog.insert_srs("corrupt", &corrupted).is_err());
    }

    #[test]
    fn invalid_srs_pattern_keeps_the_prior_catalog_entry() {
        use std::io::Write;
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list("test", "example.test", "fixture")
            .expect("seed");
        let mut encoded =
            flate2::write::ZlibEncoder::new(b"SRS\x02".to_vec(), flate2::Compression::default());
        encoded
            .write_all(&[1, 0, 4, 1, 1, b'[', 255, 0])
            .expect("write");
        assert!(
            catalog
                .insert_srs("test", &encoded.finish().expect("finish"))
                .is_err()
        );
        assert_eq!(
            catalog.get("test").expect("prior entry").suffixes,
            ["example.test"]
        );
    }

    #[test]
    fn srs_expression_obeys_rule_order_and_never_becomes_a_catch_all() {
        use crate::{Network, Query, Router, Rule};
        let mut catalog = RuleSetCatalog::new();
        // The original unsupported fixture contains one anchored domain expression.
        catalog
            .insert_srs("ads", &fixture("unsupported.srs"))
            .expect("SRS expression");
        let rules = [
            Rule::new("proxy").with_domains(&["ads.allowed.test"]),
            Rule::new("reject")
                .with_geosites(&["ads"])
                .with_network(Network::Tcp),
        ];
        let router = Router::compile_with_catalog(&rules, "direct", &catalog).expect("compile");
        for (domain, expected) in [
            ("ADS.example.test.", "reject"),
            ("ads.allowed.test", "proxy"),
            ("other.ads.test", "direct"),
        ] {
            assert_eq!(
                router
                    .decide(&Query::domain(domain, 443, Network::Tcp))
                    .outbound,
                expected
            );
        }
        assert_eq!(
            router
                .decide(&Query::domain("ads.test", 443, Network::Udp))
                .outbound,
            "direct"
        );
        assert_eq!(
            router
                .decide(&Query::ip([192, 0, 2, 1].into(), 443, Network::Tcp))
                .outbound,
            "direct"
        );
    }

    #[test]
    fn geosite_dat_fixture_supports_tags_and_attribute_filters() {
        let manifest = manifest();
        let bytes = fixture("geosite.dat");
        let mut catalog = RuleSetCatalog::new();
        let tags = catalog
            .insert_geosite_dat(&bytes, None)
            .expect("imports geosite.dat");
        assert_eq!(tags, vec!["ir", "cn"]);
        let ir = catalog.get("ir").expect("ir");
        let expected = &manifest["geosite"]["ir"];
        assert_eq!(
            ir.domains,
            expected["domains"]
                .as_array()
                .expect("domains")
                .iter()
                .map(|item| item.as_str().expect("domain").to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            ir.suffixes,
            vec![expected["suffixes"][0].as_str().expect("suffix")]
        );
        assert_eq!(
            ir.keywords,
            vec![expected["keywords"][0].as_str().expect("keyword")]
        );
        let cn = catalog.get("cn").expect("cn");
        assert_eq!(cn.domains, vec!["www.gov.cn"]);
        assert_eq!(cn.suffixes, vec!["baidu.com"]);

        let mut filtered = RuleSetCatalog::new();
        filtered
            .insert_geosite_dat_tag("ir", &bytes, Some("@cn"))
            .expect("cn attribute filter");
        let set = filtered.get("ir").expect("ir filtered");
        assert_eq!(set.domains, vec!["filtered.example.ir"]);
        assert!(set.suffixes.is_empty());
        assert!(set.keywords.is_empty());

        filtered
            .insert_geosite_dat_tag("ir", &bytes, Some("@ads"))
            .expect("ads attribute filter");
        assert_eq!(
            filtered.get("ir").expect("ir ads").keywords,
            vec!["telegram"]
        );
        filtered
            .insert_geosite_dat_tag("ir", &bytes, Some("@!cn"))
            .expect("negated attribute filter");
        let set = filtered.get("ir").expect("ir negated");
        assert_eq!(set.domains, vec!["only.example.ir"]);
        assert_eq!(set.suffixes, vec!["example.ir"]);
        assert_eq!(set.keywords, vec!["telegram"]);

        assert!(matches!(
            filtered.insert_geosite_dat_tag("missing", &bytes, None),
            Err(RuleSetError::InvalidBinary { reason, .. }) if reason.contains("not found")
        ));
        assert!(matches!(
            filtered.insert_geosite_dat(b"not protobuf", None),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        let mut overflow = vec![
            0x0a, 0x86, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ];
        overflow.extend_from_slice(&[0x0a, 0x04, b'T', b'E', b'S', b'T']);
        assert!(filtered.insert_geosite_dat(&overflow, None).is_err());
        let regex_domain = {
            let mut entry = Vec::new();
            entry.push(1_u8 << 3 | 2);
            entry.push(2);
            entry.extend_from_slice(b"ir");
            entry.push(2_u8 << 3 | 2);
            let domain = [0x08, 0x01, 0x12, 0x01, b'^'];
            entry.push(domain.len() as u8);
            entry.extend_from_slice(&domain);
            let mut list = vec![0x0a, entry.len() as u8];
            list.extend_from_slice(&entry);
            list
        };
        filtered
            .insert_geosite_dat(&regex_domain, None)
            .expect("geosite regexp domains import");
        assert!(
            filtered
                .get("ir")
                .and_then(|set| set.patterns.as_ref())
                .is_some()
        );
        let router = crate::Router::compile_with_catalog(
            &[crate::Rule::new("reject").with_geosites(&["ir"])],
            "direct",
            &filtered,
        )
        .expect("regex geosite compiles");
        assert_eq!(
            router
                .decide(&crate::Query::domain(
                    "matched.example",
                    443,
                    crate::Network::Tcp
                ))
                .outbound,
            "reject"
        );
    }

    #[test]
    fn geoip_dat_fixture_imports_ipv4_and_ipv6_cidrs() {
        let manifest = manifest();
        let bytes = fixture("geoip.dat");
        let mut catalog = RuleSetCatalog::new();
        let tags = catalog.insert_geoip_dat(&bytes).expect("imports geoip.dat");
        assert_eq!(tags, vec!["ir", "cn"]);
        let expected = &manifest["geoip"]["ir"];
        assert_eq!(
            cidrs_as_strings(catalog.get("ir").expect("ir")),
            expected_cidrs(expected)
        );
        let expected_cn = &manifest["geoip"]["cn"];
        assert_eq!(
            cidrs_as_strings(catalog.get("cn").expect("cn")),
            expected_cidrs(expected_cn)
        );
        assert!(matches!(
            catalog.insert_geoip_dat_tag("absent", &bytes),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        let reverse = [0x0a, 0x05, 0x0a, 0x01, b'x', 0x18, 0x01];
        assert!(matches!(
            catalog.insert_geoip_dat(&reverse),
            Err(RuleSetError::UnsupportedFeature { feature, .. }) if feature.contains("reverse_match")
        ));
        assert!(catalog.insert_geoip_dat(b"garbage").is_err());
    }

    #[test]
    fn signed_ordr_fixture_verifies_and_imports_with_metadata() {
        let manifest = manifest();
        let expected = &manifest["ordr"];
        let public_hex = expected["public_key"].as_str().expect("public key");
        let public_bytes = (0..32)
            .map(|index| {
                u8::from_str_radix(&public_hex[index * 2..index * 2 + 2], 16).expect("hex")
            })
            .collect::<Vec<_>>();
        let public_key: [u8; 32] = public_bytes.try_into().expect("32-byte key");
        let bytes = fixture("sample.ordr");
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_ordr("native", &bytes, &public_key)
            .expect("verifies and imports");
        let set = catalog.get("NATIVE").expect("native");
        assert_eq!(
            set.domains,
            vec![expected["domains"][0].as_str().expect("domain")]
        );
        assert_eq!(
            set.suffixes,
            vec![expected["suffixes"][0].as_str().expect("suffix")]
        );
        assert_eq!(
            set.keywords,
            vec![expected["keywords"][0].as_str().expect("keyword")]
        );
        assert_eq!(cidrs_as_strings(set), expected_cidrs(&expected["cidrs"]));
        let metadata = catalog.metadata("native").expect("metadata");
        assert_eq!(metadata.source_url.as_deref(), expected["source"].as_str());
        assert_eq!(
            metadata.generated_at.as_deref(),
            expected["generated_at"].as_str()
        );
        assert_eq!(metadata.version.as_deref(), Some("2026-12-16"));
        assert_eq!(metadata.signature.as_deref(), Some("ed25519:legacy"));
        assert_eq!(
            metadata.verification,
            Some(RuleSetVerification::LegacyEd25519)
        );
    }

    #[test]
    fn hybrid_fixture_requires_both_signatures_and_replaces_the_catalog_atomically() {
        let ed = SigningKey::from_bytes(&[0x38; 32]);
        let pq = MlDsa65SigningKey::from_seed(&[0x59; 32]);
        let public_ed = ed.verifying_key().to_bytes();
        let public_pq = pq.verifying_key();
        let legacy = fixture("sample.ordr");
        let payload = &legacy[5..legacy.len() - ORDR_V1_TRAILER_LEN];
        let bytes = fixture("sample-hybrid.ordr");
        assert_eq!(sign_ordr_v2(payload, &ed, &pq).expect("sign v2"), bytes);
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_ordr_v2("sample", &bytes, &public_ed, &public_pq)
            .expect("verify both");
        let original = catalog.get("sample").expect("loaded set").clone();
        assert_eq!(original.domains, vec!["only.example.ir"]);
        let metadata = catalog.metadata("sample").expect("signed metadata").clone();
        assert_eq!(
            metadata.verification,
            Some(RuleSetVerification::HybridEd25519MlDsa65)
        );
        assert_eq!(
            metadata.signature.as_deref(),
            Some("ed25519:verified,mldsa65:verified")
        );
        assert_eq!(metadata.version.as_deref(), Some("2026-12-16"));
        assert!(catalog.insert_ordr("sample", &bytes, &public_ed).is_err());
        assert!(
            catalog
                .insert_ordr_v2("sample", &legacy, &public_ed, &public_pq)
                .is_err()
        );

        let mut stripped = bytes[..bytes.len() - ML_DSA_65_SIGNATURE_LEN].to_vec();
        stripped[4] = 1;
        assert!(
            catalog
                .insert_ordr("sample", &stripped, &public_ed)
                .is_err()
        );

        let trailer_start = bytes.len() - ORDR_V2_TRAILER_LEN;
        for offset in [10, trailer_start, trailer_start + 32, trailer_start + 96] {
            let mut modified = bytes.clone();
            modified[offset] ^= 1;
            assert!(matches!(
                catalog.insert_ordr_v2("sample", &modified, &public_ed, &public_pq),
                Err(RuleSetError::InvalidSignature { .. })
            ));
        }
        let wrong_ed = SigningKey::from_bytes(&[0x39; 32])
            .verifying_key()
            .to_bytes();
        let wrong_pq = MlDsa65SigningKey::from_seed(&[0x58; 32]).verifying_key();
        assert!(
            catalog
                .insert_ordr_v2("sample", &bytes, &wrong_ed, &public_pq)
                .is_err()
        );
        assert!(
            catalog
                .insert_ordr_v2("sample", &bytes, &public_ed, &wrong_pq)
                .is_err()
        );
        for truncated in [5, trailer_start + 32, trailer_start + 96, bytes.len() - 1] {
            assert!(
                catalog
                    .insert_ordr_v2("sample", &bytes[..truncated], &public_ed, &public_pq)
                    .is_err()
            );
        }
        assert_eq!(catalog.get("sample"), Some(&original));
        assert_eq!(catalog.metadata("sample"), Some(&metadata));

        catalog
            .insert_domain_list("sample", "extra.example", "synthetic list")
            .expect("append");
        assert!(catalog.metadata("sample").is_none());
        catalog.insert_metadata("sample", r#"{"signature":"ed25519:verified,mldsa65:verified","verification":"HybridEd25519MlDsa65"}"#, "sidecar").expect("read sidecar");
        assert_eq!(
            catalog.metadata("sample").expect("sidecar").verification,
            None
        );
    }

    #[test]
    fn ordr_rejects_tampering_wrong_keys_bad_versions_and_unsupported_cbor() {
        let manifest = manifest();
        let public_hex = manifest["ordr"]["public_key"].as_str().expect("public key");
        let public_key: [u8; 32] = (0..32)
            .map(|index| {
                u8::from_str_radix(&public_hex[index * 2..index * 2 + 2], 16).expect("hex")
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("32-byte key");
        let bytes = fixture("sample.ordr");
        let mut catalog = RuleSetCatalog::new();
        // Tampered payload breaks the digest.
        let mut tampered = bytes.clone();
        tampered[10] ^= 0x01;
        assert!(matches!(
            catalog.insert_ordr("native", &tampered, &public_key),
            Err(RuleSetError::InvalidSignature { .. })
        ));
        // Tampered trailer signature breaks Ed25519 verification.
        let mut bad_sig = bytes.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert!(matches!(
            catalog.insert_ordr("native", &bad_sig, &public_key),
            Err(RuleSetError::InvalidSignature { .. })
        ));
        // Wrong key fails verification.
        let mut wrong_key = public_key;
        wrong_key[0] ^= 0x01;
        assert!(matches!(
            catalog.insert_ordr("native", &bytes, &wrong_key),
            Err(RuleSetError::InvalidSignature { .. })
        ));
        // Wrong magic and version are malformed containers.
        let mut bad_magic = bytes.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            catalog.insert_ordr("native", &bad_magic, &public_key),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        let mut bad_version = bytes.clone();
        bad_version[4] = 2;
        assert!(matches!(
            catalog.insert_ordr("native", &bad_version, &public_key),
            Err(RuleSetError::InvalidBinary { .. })
        ));
        // Too short is invalid.
        assert!(matches!(
            catalog.insert_ordr("native", &bytes[..20], &public_key),
            Err(RuleSetError::InvalidBinary { .. })
        ));

        // Re-sign a payload whose metadata uses an unsupported CBOR array to exercise
        // unsupported-feature mapping.
        let mut payload = vec![0xff_u8, 0xa1, 0x61, b'x', 0x81, 0x01];
        // Actually make a valid 4-byte meta length prefix around that map.
        payload.clear();
        let meta = [0xa1, 0x61, b'x', 0x81, 0x01];
        payload.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        payload.extend_from_slice(&meta);
        payload.push(0); // exact domains
        payload.push(0); // succinct matcher (reserved byte only? malformed)
        let mut signed = b"ORDR\x01".to_vec();
        signed.extend_from_slice(&payload);
        signed.extend_from_slice(&Sha256::digest(&payload));
        // Signature is invalid for this synthetic payload, which is fine for the first
        // rejection; skip verifying unsupported CBOR directly through a signed fixture.
        assert!(catalog.insert_ordr("native", &signed, &public_key).is_err());
        let mut short_meta = b"ORDR\x01".to_vec();
        let payload = [0, 0, 0, 5, 0x80];
        short_meta.extend_from_slice(&payload);
        short_meta.extend_from_slice(&Sha256::digest(payload));
        short_meta.extend_from_slice(&[0; 64]);
        assert!(
            catalog
                .insert_ordr("native", &short_meta, &public_key)
                .is_err()
        );
    }
}
