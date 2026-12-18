use rand::{seq::SliceRandom, Rng};
use rustls::{
    crypto::{
        aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768},
        ActiveKeyExchange, SupportedKxGroup,
    },
    pki_types::ServerName,
    NamedGroup,
};

use crate::error::{CoreError, Result};

use super::super::Fingerprint;

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const CHROME_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];

const FIREFOX_CIPHERS: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
    0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];

const SAFARI_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
    0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012,
];

const CHROME_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807,
];

const FIREFOX_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0807,
];

const SAFARI_SIGALGS_CLEAN: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0203, 0x0201, 0x0807,
];

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_COOKIE: u16 = 0x002c;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const GROUP_X25519MLKEM768: u16 = 0x11ec;
const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Profile {
    Chrome,
    Firefox,
    Safari,
    Android,
}

impl Profile {
    pub(super) fn from_fingerprint(fingerprint: Fingerprint) -> Self {
        match fingerprint {
            Fingerprint::Chrome | Fingerprint::Default => Self::Chrome,
            Fingerprint::Firefox => Self::Firefox,
            Fingerprint::Safari => Self::Safari,
            Fingerprint::Android => Self::Android,
            Fingerprint::Randomized => {
                [Self::Chrome, Self::Firefox, Self::Safari, Self::Android]
                    [rand::random_range(0..4)]
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct GreaseSet {
    cipher: u16,
    ext1: u16,
    ext2: u16,
    group: u16,
    version: u16,
}

impl GreaseSet {
    fn random() -> Self {
        let mut rng = rand::rng();
        let mut pick = || GREASE_TABLE[rng.random_range(0..GREASE_TABLE.len())];
        let ext1 = pick();
        let mut ext2 = pick();
        while ext2 == ext1 {
            ext2 = pick();
        }
        Self {
            cipher: pick(),
            ext1,
            ext2,
            group: pick(),
            version: pick(),
        }
    }
}

pub(in super::super) struct ClientHelloState {
    pub(super) profile: Profile,
    pub(super) grease: GreaseSet,
    pub(super) random: [u8; 32],
    pub(super) session_id: [u8; 32],
    pub(super) key_exchanges: Vec<(u16, Box<dyn ActiveKeyExchange>)>,
    pub(in super::super) message: Vec<u8>,
}

pub(in super::super) fn build_client_hello(
    profile: Profile,
    server_name: &ServerName<'_>,
    alpn: &[Vec<u8>],
) -> Result<ClientHelloState> {
    let mut rng = rand::rng();
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    rng.fill(&mut random);
    rng.fill(&mut session_id);
    let grease = GreaseSet::random();

    let key_exchanges = start_initial_kex(profile)?;
    let message = encode_client_hello(
        profile,
        grease,
        &random,
        &session_id,
        server_name,
        alpn,
        &key_exchanges,
        None,
    );
    Ok(ClientHelloState {
        profile,
        grease,
        random,
        session_id,
        key_exchanges,
        message,
    })
}

pub(super) fn rebuild_client_hello_for_hrr(
    state: &mut ClientHelloState,
    server_name: &ServerName<'_>,
    alpn: &[Vec<u8>],
    selected_group: Option<u16>,
    cookie: Option<&[u8]>,
) -> Result<()> {
    if let Some(group) = selected_group {
        if !state.key_exchanges.iter().any(|(id, _)| *id == group) {
            let kex = start_group(group)?;
            state.key_exchanges = vec![(group, kex)];
        } else {
            state.key_exchanges.retain(|(id, _)| *id == group);
        }
    }
    state.message = encode_client_hello(
        state.profile,
        state.grease,
        &state.random,
        &state.session_id,
        server_name,
        alpn,
        &state.key_exchanges,
        cookie,
    );
    Ok(())
}

fn start_initial_kex(profile: Profile) -> Result<Vec<(u16, Box<dyn ActiveKeyExchange>)>> {
    let groups: &[u16] = match profile {
        Profile::Chrome => &[GROUP_X25519MLKEM768, GROUP_X25519],
        Profile::Firefox => &[GROUP_X25519, GROUP_SECP256R1],
        Profile::Safari | Profile::Android => &[GROUP_X25519],
    };
    let mut out = Vec::with_capacity(groups.len());
    for &group in groups {
        out.push((group, start_group(group)?));
    }
    Ok(out)
}

fn start_group(group: u16) -> Result<Box<dyn ActiveKeyExchange>> {
    let kx: &'static dyn SupportedKxGroup = match group {
        GROUP_X25519MLKEM768 => X25519MLKEM768,
        GROUP_X25519 => X25519,
        GROUP_SECP256R1 => SECP256R1,
        GROUP_SECP384R1 => SECP384R1,
        other => {
            return Err(CoreError::Tls(format!(
                "unsupported TLS 1.3 key exchange group 0x{other:04x}"
            )))
        }
    };
    debug_assert_eq!(kx.name(), named_group_from_u16(group).unwrap());
    kx.start().map_err(|err| CoreError::Tls(err.to_string()))
}

fn named_group_from_u16(group: u16) -> Option<NamedGroup> {
    match group {
        GROUP_X25519MLKEM768 => Some(NamedGroup::X25519MLKEM768),
        GROUP_X25519 => Some(NamedGroup::X25519),
        GROUP_SECP256R1 => Some(NamedGroup::secp256r1),
        GROUP_SECP384R1 => Some(NamedGroup::secp384r1),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_client_hello(
    profile: Profile,
    grease: GreaseSet,
    random: &[u8; 32],
    session_id: &[u8; 32],
    server_name: &ServerName<'_>,
    alpn: &[Vec<u8>],
    key_exchanges: &[(u16, Box<dyn ActiveKeyExchange>)],
    cookie: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(1600);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);

    // Cipher suites
    let (use_grease, suites) = match profile {
        Profile::Chrome | Profile::Android => (true, CHROME_CIPHERS),
        Profile::Firefox => (false, FIREFOX_CIPHERS),
        Profile::Safari => (true, SAFARI_CIPHERS),
    };
    let suite_count = suites.len() + usize::from(use_grease);
    body.extend_from_slice(&((suite_count * 2) as u16).to_be_bytes());
    if use_grease {
        body.extend_from_slice(&grease.cipher.to_be_bytes());
    }
    for &suite in suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }

    // legacy_compression_methods = [0x00]
    body.extend_from_slice(&[0x01, 0x00]);

    // Build extensions list per browser profile.
    let mut exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(18);
    if let ServerName::DnsName(host) = server_name {
        exts.push((EXT_SERVER_NAME, ext_sni(host.as_ref())));
    }
    exts.push((EXT_EXTENDED_MASTER_SECRET, Vec::new()));
    exts.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
    exts.push((EXT_SUPPORTED_GROUPS, ext_supported_groups(profile, grease)));
    exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
    if matches!(profile, Profile::Chrome | Profile::Android) {
        exts.push((EXT_SESSION_TICKET, Vec::new()));
    }
    if !alpn.is_empty() {
        exts.push((EXT_ALPN, ext_alpn(alpn)));
    }
    exts.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
    exts.push((EXT_SIGNATURE_ALGORITHMS, ext_sigalgs(profile)));
    if matches!(profile, Profile::Chrome | Profile::Safari | Profile::Android) {
        exts.push((EXT_SCT, Vec::new()));
    }
    exts.push((
        EXT_KEY_SHARE,
        ext_key_share(profile, grease, key_exchanges),
    ));
    exts.push((EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));
    exts.push((
        EXT_SUPPORTED_VERSIONS,
        ext_supported_versions(profile, grease),
    ));
    match profile {
        Profile::Chrome | Profile::Android => {
            // compress_certificate = brotli (0x0002)
            exts.push((EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x02]));
        }
        Profile::Safari => {
            // compress_certificate = zlib (0x0001)
            exts.push((EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x01]));
        }
        Profile::Firefox => {
            // record_size_limit = 16385 (0x4001)
            exts.push((EXT_RECORD_SIZE_LIMIT, vec![0x40, 0x01]));
        }
    }
    if let Some(cookie) = cookie {
        let mut payload = Vec::with_capacity(2 + cookie.len());
        payload.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        payload.extend_from_slice(cookie);
        exts.push((EXT_COOKIE, payload));
    }

    // Chrome 106+ permutes inner extensions per handshake while anchoring GREASE #1 first
    // and GREASE #2 + padding last.
    if profile == Profile::Chrome {
        exts.shuffle(&mut rand::rng());
    }

    let mut ordered: Vec<(u16, Vec<u8>)> = Vec::with_capacity(exts.len() + 3);
    if use_grease {
        ordered.push((grease.ext1, Vec::new()));
    }
    ordered.extend(exts);
    if use_grease {
        ordered.push((grease.ext2, vec![0x00]));
    }

    // Calculate unpadded extensions length and apply BoringSSL 512-byte padding rule.
    let mut ext_bytes = Vec::with_capacity(1400);
    for (kind, data) in &ordered {
        ext_bytes.extend_from_slice(&kind.to_be_bytes());
        ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(data);
    }
    let unpadded_handshake_len = 4 + body.len() + 2 + ext_bytes.len();
    if (256..512).contains(&unpadded_handshake_len) {
        let pad_len = (512 - unpadded_handshake_len).saturating_sub(4);
        ext_bytes.extend_from_slice(&EXT_PADDING.to_be_bytes());
        ext_bytes.extend_from_slice(&(pad_len as u16).to_be_bytes());
        ext_bytes.resize(ext_bytes.len() + pad_len, 0);
    }

    body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext_bytes);

    let mut handshake = Vec::with_capacity(4 + body.len());
    let len = body.len() as u32;
    handshake.push(1); // HandshakeType::ClientHello
    handshake.extend_from_slice(&len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    handshake
}

fn ext_sni(host: &str) -> Vec<u8> {
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.extend_from_slice(&((bytes.len() + 3) as u16).to_be_bytes());
    out.push(0x00); // host_name
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

fn ext_alpn(alpn: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = alpn.iter().map(|id| 1 + id.len()).sum();
    let mut out = Vec::with_capacity(2 + total);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    for id in alpn {
        out.push(id.len() as u8);
        out.extend_from_slice(id);
    }
    out
}

fn ext_supported_groups(profile: Profile, grease: GreaseSet) -> Vec<u8> {
    let (use_grease, groups): (bool, &[u16]) = match profile {
        Profile::Chrome => (
            true,
            &[GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
        ),
        Profile::Android => (true, &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]),
        Profile::Firefox => (false, &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]),
        Profile::Safari => (true, &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]),
    };
    let count = groups.len() + usize::from(use_grease);
    let mut out = Vec::with_capacity(2 + count * 2);
    out.extend_from_slice(&((count * 2) as u16).to_be_bytes());
    if use_grease {
        out.extend_from_slice(&grease.group.to_be_bytes());
    }
    for &g in groups {
        out.extend_from_slice(&g.to_be_bytes());
    }
    out
}

fn ext_sigalgs(profile: Profile) -> Vec<u8> {
    let algs = match profile {
        Profile::Chrome | Profile::Android => CHROME_SIGALGS,
        Profile::Firefox => FIREFOX_SIGALGS,
        Profile::Safari => SAFARI_SIGALGS_CLEAN,
    };
    let mut out = Vec::with_capacity(2 + algs.len() * 2);
    out.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
    for &alg in algs {
        out.extend_from_slice(&alg.to_be_bytes());
    }
    out
}

fn ext_key_share(
    profile: Profile,
    grease: GreaseSet,
    key_exchanges: &[(u16, Box<dyn ActiveKeyExchange>)],
) -> Vec<u8> {
    let use_grease = profile != Profile::Firefox;
    let mut entries = Vec::with_capacity(1300);
    if use_grease {
        entries.extend_from_slice(&grease.group.to_be_bytes());
        entries.extend_from_slice(&1u16.to_be_bytes());
        entries.push(0x00);
    }
    for (group, kex) in key_exchanges {
        let pub_key = kex.pub_key();
        entries.extend_from_slice(&group.to_be_bytes());
        entries.extend_from_slice(&(pub_key.len() as u16).to_be_bytes());
        entries.extend_from_slice(pub_key);
    }
    let mut out = Vec::with_capacity(2 + entries.len());
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    out.extend_from_slice(&entries);
    out
}

fn ext_supported_versions(profile: Profile, grease: GreaseSet) -> Vec<u8> {
    let use_grease = profile != Profile::Firefox;
    let count = 2 + usize::from(use_grease);
    let mut out = Vec::with_capacity(1 + count * 2);
    out.push((count * 2) as u8);
    if use_grease {
        out.extend_from_slice(&grease.version.to_be_bytes());
    }
    out.extend_from_slice(&0x0304u16.to_be_bytes());
    out.extend_from_slice(&0x0303u16.to_be_bytes());
    out
}

#[cfg(all(test, feature = "full"))]
pub(in super::super) fn is_grease(value: u16) -> bool {
    GREASE_TABLE.contains(&value)
}

#[cfg(all(test, feature = "full"))]
pub(in super::super) struct ParsedHello {
    pub(in super::super) ciphers: Vec<u16>,
    pub(in super::super) extensions: Vec<u16>,
    #[allow(dead_code)]
    pub(in super::super) groups: Vec<u16>,
    pub(in super::super) versions: Vec<u16>,
    pub(in super::super) key_share_groups: Vec<u16>,
    pub(in super::super) has_grease_cipher: bool,
    pub(in super::super) has_grease_ext: bool,
    pub(in super::super) has_compress_cert: Option<u16>,
}

#[cfg(all(test, feature = "full"))]
pub(in super::super) fn inspect_client_hello(handshake: &[u8]) -> ParsedHello {
    assert_eq!(handshake[0], 1);
    let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    let mut cur = &handshake[4..4 + len];
    assert_eq!(&cur[..2], &[0x03, 0x03]);
    cur = &cur[2 + 32..];
    let sid_len = cur[0] as usize;
    cur = &cur[1 + sid_len..];
    let cs_len = u16::from_be_bytes([cur[0], cur[1]]) as usize;
    cur = &cur[2..];
    let mut ciphers = Vec::new();
    for chunk in cur[..cs_len].as_chunks::<2>().0 {
        ciphers.push(u16::from_be_bytes(*chunk));
    }
    cur = &cur[cs_len..];
    let comp_len = cur[0] as usize;
    cur = &cur[1 + comp_len..];
    let ext_len = u16::from_be_bytes([cur[0], cur[1]]) as usize;
    cur = &cur[2..2 + ext_len];

    let mut extensions = Vec::new();
    let mut groups = Vec::new();
    let mut versions = Vec::new();
    let mut key_share_groups = Vec::new();
    let mut has_compress_cert = None;
    while !cur.is_empty() {
        let kind = u16::from_be_bytes([cur[0], cur[1]]);
        let elen = u16::from_be_bytes([cur[2], cur[3]]) as usize;
        let data = &cur[4..4 + elen];
        cur = &cur[4 + elen..];
        extensions.push(kind);
        match kind {
            EXT_SUPPORTED_GROUPS => {
                let gl = u16::from_be_bytes([data[0], data[1]]) as usize;
                for c in data[2..2 + gl].as_chunks::<2>().0 {
                    groups.push(u16::from_be_bytes(*c));
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let vl = data[0] as usize;
                for c in data[1..1 + vl].as_chunks::<2>().0 {
                    versions.push(u16::from_be_bytes(*c));
                }
            }
            EXT_KEY_SHARE => {
                let kl = u16::from_be_bytes([data[0], data[1]]) as usize;
                let mut kc = &data[2..2 + kl];
                while !kc.is_empty() {
                    let g = u16::from_be_bytes([kc[0], kc[1]]);
                    let n = u16::from_be_bytes([kc[2], kc[3]]) as usize;
                    key_share_groups.push(g);
                    kc = &kc[4 + n..];
                }
            }
            EXT_COMPRESS_CERTIFICATE if data.len() >= 3 => {
                has_compress_cert = Some(u16::from_be_bytes([data[1], data[2]]));
            }
            _ => {}
        }
    }
    ParsedHello {
        has_grease_cipher: ciphers.iter().any(|&c| is_grease(c)),
        has_grease_ext: extensions.iter().any(|&e| is_grease(e)),
        ciphers,
        extensions,
        groups,
        versions,
        key_share_groups,
        has_compress_cert,
    }
}
