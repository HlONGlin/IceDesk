use super::*;

fn varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 128 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn field_bytes(number: u8, bytes: &[u8], output: &mut Vec<u8>) {
    varint(u64::from(number) << 3 | 2, output);
    varint(bytes.len() as u64, output);
    output.extend_from_slice(bytes);
}

fn field_varint(number: u8, value: u64, output: &mut Vec<u8>) {
    varint(u64::from(number) << 3, output);
    varint(value, output);
}

fn domain_record(kind: Option<u64>, value: &str) -> Vec<u8> {
    let mut domain = Vec::new();
    if let Some(kind) = kind {
        field_varint(1, kind, &mut domain);
    }
    field_bytes(2, value.as_bytes(), &mut domain);
    field_bytes(3, b"\x0a\x04test\x10\x01", &mut domain);
    domain
}

fn cidr_record(address: &[u8], prefix: Option<u64>) -> Vec<u8> {
    let mut cidr = Vec::new();
    field_bytes(1, address, &mut cidr);
    if let Some(prefix) = prefix {
        field_varint(2, prefix, &mut cidr);
    }
    cidr
}

fn entry(tag: &str, records: &[Vec<u8>], reverse: bool, output: &mut Vec<u8>) {
    let mut entry = Vec::new();
    for record in records {
        field_bytes(2, record, &mut entry);
    }
    if reverse {
        field_varint(3, 1, &mut entry);
    }
    field_bytes(1, tag.as_bytes(), &mut entry);
    field_bytes(1, &entry, output);
}

#[test]
fn geosite_decodes_standard_wire_data_and_matches_domain_kinds() {
    let mut bytes = Vec::new();
    entry(
        "EXAMPLE",
        &[
            domain_record(Some(3), "exact.test"),
            domain_record(Some(2), "suffix.test"),
            domain_record(None, "needle"),
            domain_record(Some(1), r"^regex-[0-9]+\.test$"),
            domain_record(Some(1), "["),
        ],
        false,
        &mut bytes,
    );
    entry(
        "example",
        &[domain_record(Some(3), "extra.test")],
        false,
        &mut bytes,
    );
    entry(
        "OTHER",
        &[domain_record(Some(3), "other.test")],
        false,
        &mut bytes,
    );
    // An unknown fixed-width field must be skipped.
    bytes.extend_from_slice(&[0x1d, 0, 1, 2, 3]);
    let mut matcher = GeoMatcher::new();
    assert_eq!(matcher.load_geosite_bytes(&bytes).unwrap(), 2);
    let site = &matcher.sites["example"];
    assert_eq!(site.plain.capacity(), site.plain.len());
    assert_eq!(site.regex.capacity(), site.regex.len());
    for domain in [
        "exact.test",
        "SUFFIX.TEST.",
        "api.suffix.test",
        "present-needle.test",
        "extra.test",
        "REGEX-42.TEST.",
    ] {
        assert!(matcher.match_geosite("eXaMpLe", domain), "{domain}");
    }
    for domain in [
        "api.exact.test",
        "badsuffix.test",
        "suffix.test.other",
        "arbitrary.test",
        "other.test",
    ] {
        assert!(!matcher.match_geosite("EXAMPLE", domain), "{domain}");
    }
    assert!(matcher.match_geosite("other", "other.test"));
    assert!(!matcher.match_geosite("unknown", "other.test"));

    assert!(matcher.add_geosite_domain("manual", GeoDomainKind::Domain, "Somewhere.Test"));
    assert!(matcher.match_geosite("MANUAL", "api.somewhere.test"));
}

#[test]
fn geoip_decodes_ipv4_ipv6_reverse_and_zero_width_masks() {
    let mut bytes = Vec::new();
    let ipv6 = "2001:db8:abcd::".parse::<Ipv6Addr>().unwrap().octets();
    entry(
        "TEST",
        &[
            cidr_record(&[192, 0, 2, 7], Some(24)),
            cidr_record(&[192, 0, 2, 128], Some(25)),
            cidr_record(&[198, 51, 100, 20], Some(32)),
            cidr_record(&ipv6, Some(48)),
        ],
        false,
        &mut bytes,
    );
    entry(
        "EXCLUDE",
        &[cidr_record(&[127, 0, 0, 0], Some(8))],
        true,
        &mut bytes,
    );
    entry("ALL-V4", &[cidr_record(&[0; 4], None)], false, &mut bytes);
    let mut matcher = GeoMatcher::new();
    assert_eq!(matcher.load_geoip_bytes(&bytes).unwrap(), 3);
    let set = &matcher.ips["test"];
    assert_eq!(set.v4.len(), 2);
    assert_eq!(set.v4.capacity(), set.v4.len());
    assert_eq!(set.v6.capacity(), set.v6.len());
    for ip in [
        "192.0.2.0",
        "192.0.2.255",
        "198.51.100.20",
        "2001:db8:abcd:ffff::1",
    ] {
        assert!(matcher.match_geoip("test", ip.parse().unwrap()), "{ip}");
    }
    for ip in ["192.0.3.0", "198.51.100.21", "2001:db8:abce::"] {
        assert!(!matcher.match_geoip("test", ip.parse().unwrap()), "{ip}");
    }
    assert!(matcher.match_geoip("EXCLUDE", "192.0.2.0".parse().unwrap()));
    assert!(!matcher.match_geoip("exclude", "127.1.2.3".parse().unwrap()));
    assert!(matcher.match_geoip("all-v4", "255.255.255.255".parse().unwrap()));
    assert!(!matcher.match_geoip("ALL-V4", "::1".parse().unwrap()));
    matcher
        .add_geoip_cidr("manual", "2001:db8::1".parse().unwrap(), 128)
        .unwrap();
    assert!(matcher.match_geoip("MANUAL", "2001:db8::1".parse().unwrap()));
    assert!(matcher
        .add_geoip_cidr("manual", "::1".parse().unwrap(), 129)
        .is_err());
}

#[test]
fn malformed_geodata_preserves_previous_matchers() {
    let mut matcher = GeoMatcher::new();
    matcher.add_geosite_domain("test", GeoDomainKind::Full, "original.test");
    matcher
        .add_geoip_cidr("test", "192.0.2.0".parse().unwrap(), 24)
        .unwrap();
    let mut bytes = Vec::new();
    entry(
        "TEST",
        &[domain_record(Some(3), "replacement.test")],
        false,
        &mut bytes,
    );
    bytes.push(0x80);
    assert!(matcher.load_geosite_bytes(&bytes).is_err());
    assert!(matcher.match_geosite("test", "original.test"));
    assert!(!matcher.match_geosite("test", "replacement.test"));
    for records in [
        vec![cidr_record(&[1, 2, 3, 4, 5], Some(24))],
        vec![cidr_record(&[0; 4], Some(33))],
        vec![cidr_record(&[0; 16], Some(u64::MAX))],
    ] {
        let mut bytes = Vec::new();
        entry("TEST", &records, false, &mut bytes);
        assert!(matcher.load_geoip_bytes(&bytes).is_err());
        assert!(matcher.match_geoip("TEST", "192.0.2.1".parse().unwrap()));
    }
    assert!(matcher.load_geoip_bytes(&[0x0a, 0x9f]).is_err());
    assert!(matcher.load_geosite_bytes(&[0x80; 10]).is_err());
}

#[test]
fn filtered_geodata_loads_only_requested_tags_and_attributes() {
    let mut sites = Vec::new();
    let mut untagged = Vec::new();
    field_varint(1, 3, &mut untagged);
    field_bytes(2, b"without.test", &mut untagged);
    entry(
        "SITE",
        &[domain_record(Some(3), "with.test"), untagged],
        false,
        &mut sites,
    );
    entry(
        "OTHER",
        &[domain_record(Some(3), "other.test")],
        false,
        &mut sites,
    );

    let mut matcher = GeoMatcher::new();
    let tags = ["site@test", "site@!test"].map(str::to_owned).into();
    assert_eq!(GeoMatcher::validate_geosite_bytes(&sites).unwrap(), 2);
    assert_eq!(matcher.load_geosite_tags(&sites, &tags).unwrap(), 2);
    assert!(matcher.match_geosite("site@test", "with.test"));
    assert!(!matcher.match_geosite("site@test", "without.test"));
    assert!(matcher.match_geosite("site@!test", "without.test"));
    assert!(!matcher.match_geosite("site", "with.test"));
    assert!(!matcher.match_geosite("other", "other.test"));

    let mut ips = Vec::new();
    entry(
        "SITE",
        &[cidr_record(&[192, 0, 2, 0], Some(24))],
        false,
        &mut ips,
    );
    entry(
        "OTHER",
        &[cidr_record(&[192, 0, 2, 0], Some(24))],
        false,
        &mut ips,
    );
    assert_eq!(GeoMatcher::validate_geoip_bytes(&ips).unwrap(), 2);
    assert_eq!(
        matcher
            .load_geoip_tags(&ips, &["site".into()].into())
            .unwrap(),
        1
    );
    assert!(matcher.match_geoip("site", "192.0.2.1".parse().unwrap()));
    assert!(!matcher.match_geoip("other", "192.0.2.1".parse().unwrap()));
    assert!(GeoMatcher::validate_geoip_bytes(&[]).is_err());
}
