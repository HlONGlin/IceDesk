//! Native matcher for V2Ray and MetaCubeX GeoSite and GeoIP datasets.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::error::{CoreError, Result};

mod proto;
use proto::{Fields, Value};

/// Matcher types present in the GeoSite wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoDomainKind {
    Plain,
    Regex,
    Domain,
    Full,
}

#[derive(Default)]
struct DomainSet {
    full: HashSet<String>,
    suffix: HashSet<String>,
    plain: Vec<String>,
    regex: Vec<regex_lite::Regex>,
}

impl DomainSet {
    fn shrink_to_fit(&mut self) {
        self.full.shrink_to_fit();
        self.suffix.shrink_to_fit();
        self.plain.shrink_to_fit();
        self.regex.shrink_to_fit();
    }

    fn add(&mut self, kind: GeoDomainKind, value: &str) -> bool {
        if kind == GeoDomainKind::Regex {
            return regex_lite::RegexBuilder::new(value)
                .case_insensitive(true)
                .build()
                .map(|regex| self.regex.push(regex))
                .is_ok();
        }
        let value = value.trim_end_matches('.');
        let value = if kind == GeoDomainKind::Domain {
            value.trim_start_matches('.')
        } else {
            value
        };
        if value.is_empty() {
            return false;
        }
        let value = value.to_ascii_lowercase();
        match kind {
            GeoDomainKind::Plain => self.plain.push(value),
            GeoDomainKind::Domain => {
                self.suffix.insert(value);
            }
            GeoDomainKind::Full => {
                self.full.insert(value);
            }
            GeoDomainKind::Regex => unreachable!(),
        }
        true
    }

    fn matches(&self, domain: &str) -> bool {
        self.full.contains(domain)
            || (!self.suffix.is_empty()
                && std::iter::once(domain)
                    .chain(
                        domain
                            .match_indices('.')
                            .map(|(index, _)| &domain[index + 1..]),
                    )
                    .any(|suffix| self.suffix.contains(suffix)))
            || self.plain.iter().any(|part| domain.contains(part))
            || self.regex.iter().any(|regex| regex.is_match(domain))
    }
}

#[derive(Default)]
struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    reverse: bool,
}

impl IpSet {
    fn push(&mut self, ip: IpAddr, prefix: u32) -> Result<()> {
        match ip {
            IpAddr::V4(ip) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                let first = u32::from(ip) & mask;
                self.v4.push((first, first | !mask));
            }
            IpAddr::V6(ip) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
                let first = u128::from(ip) & mask;
                self.v6.push((first, first | !mask));
            }
            _ => return Err(invalid("CIDR prefix exceeds its address width")),
        }
        Ok(())
    }

    fn compact(&mut self) {
        merge_ranges(&mut self.v4);
        merge_ranges(&mut self.v6);
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let contains = match ip {
            IpAddr::V4(ip) => range_contains(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => range_contains(&self.v6, u128::from(ip)),
        };
        contains ^ self.reverse
    }
}

fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    let mut count = 0;
    for index in 0..ranges.len() {
        let (first, last) = ranges[index];
        if count > 0 && first <= ranges[count - 1].1 {
            ranges[count - 1].1 = ranges[count - 1].1.max(last);
        } else {
            ranges[count] = (first, last);
            count += 1;
        }
    }
    ranges.truncate(count);
}

fn range_contains<T: Ord>(ranges: &[(T, T)], ip: T) -> bool {
    let index = ranges.partition_point(|(first, _)| first <= &ip);
    index != 0 && ranges[index - 1].1 >= ip
}

#[derive(Default)]
pub struct GeoMatcher {
    sites: HashMap<String, DomainSet>,
    ips: HashMap<String, IpSet>,
}

impl GeoMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads GeoSite tags, replacing existing entries with the same tag.
    /// Invalid regular expressions are skipped.
    pub fn load_geosite_bytes(&mut self, bytes: &[u8]) -> Result<usize> {
        self.load_geosite(bytes, None)
    }

    /// Loads selected lowercase tags, including explicit attribute variants such as
    /// `category@cn` and `category@!cn`. Attributes match by key presence.
    pub fn load_geosite_tags(&mut self, bytes: &[u8], tags: &HashSet<String>) -> Result<usize> {
        self.load_geosite(bytes, Some(tags))
    }

    fn load_geosite(&mut self, bytes: &[u8], tags: Option<&HashSet<String>>) -> Result<usize> {
        let mut loaded: HashMap<String, DomainSet> = HashMap::new();
        for entry in list_entries(bytes) {
            let entry = entry?;
            let (tag, _) = entry_header(entry)?;
            let selections: Vec<(&str, Option<&str>)> = match tags {
                None => vec![(&tag, None)],
                Some(tags) => tags
                    .iter()
                    .filter_map(|selection| {
                        let (base, attribute) = selection
                            .split_once('@')
                            .map_or((selection.as_str(), None), |(base, attribute)| {
                                (base, Some(attribute))
                            });
                        (base == tag).then_some((selection.as_str(), attribute))
                    })
                    .collect(),
            };
            if selections.is_empty() {
                continue;
            }
            for &(tag, _) in &selections {
                loaded.entry(tag.to_owned()).or_default();
            }
            for record in entry_records(entry) {
                let record = record?;
                if let Some((kind, value)) = parse_domain(record)? {
                    for &(tag, attribute) in &selections {
                        if attribute
                            .map(|attribute| matches_attribute(record, attribute))
                            .transpose()?
                            .unwrap_or(true)
                        {
                            loaded.get_mut(tag).expect("selected tag").add(kind, value);
                        }
                    }
                }
            }
        }
        for sites in loaded.values_mut() {
            sites.shrink_to_fit();
        }
        let count = loaded.len();
        self.sites.extend(loaded);
        self.sites.shrink_to_fit();
        Ok(count)
    }

    /// Loads GeoIP tags, replacing existing entries with the same tag.
    pub fn load_geoip_bytes(&mut self, bytes: &[u8]) -> Result<usize> {
        self.load_geoip(bytes, None)
    }

    /// Loads selected lowercase GeoIP tags.
    pub fn load_geoip_tags(&mut self, bytes: &[u8], tags: &HashSet<String>) -> Result<usize> {
        self.load_geoip(bytes, Some(tags))
    }

    fn load_geoip(&mut self, bytes: &[u8], tags: Option<&HashSet<String>>) -> Result<usize> {
        let mut loaded: HashMap<String, IpSet> = HashMap::new();
        for entry in list_entries(bytes) {
            let entry = entry?;
            let (tag, reverse) = entry_header(entry)?;
            if tags.is_some_and(|tags| !tags.contains(&tag)) {
                continue;
            }
            let set = loaded.entry(tag).or_insert_with(|| IpSet {
                reverse,
                ..IpSet::default()
            });
            if set.reverse != reverse {
                return Err(invalid("conflicting reverse flags for GeoIP tag"));
            }
            for record in entry_records(entry) {
                let (ip, prefix) = parse_cidr(record?)?;
                set.push(ip, prefix)?;
            }
        }
        for set in loaded.values_mut() {
            set.compact();
            set.v4.shrink_to_fit();
            set.v6.shrink_to_fit();
        }
        let count = loaded.len();
        self.ips.extend(loaded);
        self.ips.shrink_to_fit();
        Ok(count)
    }

    /// Validates the GeoSite wire format and returns the number of distinct tags.
    pub fn validate_geosite_bytes(bytes: &[u8]) -> Result<usize> {
        validate(bytes, false)
    }

    /// Validates the GeoIP wire format and returns the number of distinct tags.
    pub fn validate_geoip_bytes(bytes: &[u8]) -> Result<usize> {
        validate(bytes, true)
    }

    pub fn add_geosite_domain(&mut self, tag: &str, kind: GeoDomainKind, domain: &str) -> bool {
        let tag = tag.trim();
        if tag.is_empty() {
            return false;
        }
        self.sites
            .entry(tag.to_ascii_lowercase())
            .or_default()
            .add(kind, domain)
    }

    pub fn add_geoip_cidr(&mut self, tag: &str, ip: IpAddr, prefix: u32) -> Result<()> {
        let tag = tag.trim();
        if tag.is_empty() {
            return Err(invalid("empty GeoIP tag"));
        }
        // Validate before inserting a new tag.
        let mut addition = IpSet::default();
        addition.push(ip, prefix)?;
        let set = self.ips.entry(tag.to_ascii_lowercase()).or_default();
        set.v4.append(&mut addition.v4);
        set.v6.append(&mut addition.v6);
        set.compact();
        Ok(())
    }

    pub fn match_geosite(&self, tag: &str, domain: &str) -> bool {
        self.sites.get(lowercase(tag).as_ref()).is_some_and(|set| {
            let domain = lowercase(domain.trim_end_matches('.'));
            !domain.is_empty() && set.matches(domain.as_ref())
        })
    }

    pub fn match_geoip(&self, tag: &str, ip: IpAddr) -> bool {
        self.ips
            .get(lowercase(tag).as_ref())
            .is_some_and(|set| set.contains(ip))
    }
}

fn lowercase(value: &str) -> Cow<'_, str> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

fn list_entries(bytes: &[u8]) -> impl Iterator<Item = Result<&[u8]>> {
    Fields::new(bytes).filter_map(|field| match field {
        Ok((1, value)) => Some(value.bytes()),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    })
}

fn entry_header(bytes: &[u8]) -> Result<(String, bool)> {
    let mut tag = "";
    let mut reverse = false;
    for field in Fields::new(bytes) {
        match field? {
            (1, value) => tag = value.string()?,
            (3, Value::Varint(value)) => reverse = value != 0,
            _ => {}
        }
    }
    if tag.trim().is_empty() {
        return Err(invalid("missing geodata tag"));
    }
    Ok((tag.to_ascii_lowercase(), reverse))
}

fn entry_records(bytes: &[u8]) -> impl Iterator<Item = Result<&[u8]>> {
    Fields::new(bytes).filter_map(|field| match field {
        Ok((2, value)) => Some(value.bytes()),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    })
}

fn matches_attribute(record: &[u8], attribute: &str) -> Result<bool> {
    let (key, inverse) = attribute
        .strip_prefix('!')
        .map_or((attribute, false), |key| (key, true));
    for field in Fields::new(record) {
        if let (3, value) = field? {
            for field in Fields::new(value.bytes()?) {
                if let (1, value) = field? {
                    if value.string()?.eq_ignore_ascii_case(key) {
                        return Ok(!inverse);
                    }
                }
            }
        }
    }
    Ok(inverse)
}

fn validate(bytes: &[u8], ip: bool) -> Result<usize> {
    let mut tags = HashMap::new();
    for entry in list_entries(bytes) {
        let entry = entry?;
        let (tag, reverse) = entry_header(entry)?;
        if tags
            .insert(tag, reverse)
            .is_some_and(|previous| ip && previous != reverse)
        {
            return Err(invalid("conflicting reverse flags for GeoIP tag"));
        }
        for record in entry_records(entry) {
            if ip {
                parse_cidr(record?)?;
            } else {
                parse_domain(record?)?;
            }
        }
    }
    if tags.is_empty() {
        return Err(invalid("dataset contains no tags"));
    }
    Ok(tags.len())
}

fn parse_domain(bytes: &[u8]) -> Result<Option<(GeoDomainKind, &str)>> {
    let mut kind = 0;
    let mut domain = "";
    for field in Fields::new(bytes) {
        match field? {
            (1, value) => kind = value.varint()?,
            (2, value) => domain = value.string()?,
            _ => {}
        }
    }
    let kind = match kind {
        0 => GeoDomainKind::Plain,
        1 => GeoDomainKind::Regex,
        2 => GeoDomainKind::Domain,
        3 => GeoDomainKind::Full,
        _ => return Ok(None),
    };
    Ok(Some((kind, domain)))
}

fn parse_cidr(bytes: &[u8]) -> Result<(IpAddr, u32)> {
    let mut ip: &[u8] = &[];
    let mut prefix = 0;
    for field in Fields::new(bytes) {
        match field? {
            (1, value) => ip = value.bytes()?,
            (2, value) => {
                prefix =
                    u32::try_from(value.varint()?).map_err(|_| invalid("invalid CIDR prefix"))?
            }
            _ => {}
        }
    }
    let ip = match ip {
        &[a, b, c, d] => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        ip if ip.len() == 16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(ip).unwrap())),
        _ => return Err(invalid("invalid CIDR address length")),
    };
    if prefix > if ip.is_ipv4() { 32 } else { 128 } {
        return Err(invalid("CIDR prefix exceeds its address width"));
    }
    Ok((ip, prefix))
}

fn invalid(message: &str) -> CoreError {
    CoreError::InvalidConfig(format!("geodata: {message}"))
}

#[cfg(test)]
mod tests;
