use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::subscription::{bounded_response, client, validated_url, Channel};
use crate::{
    error::{Error, Result},
    mihomo::process::CORE,
};

const APP_REPO: &str = "HlONGlin/IceDesk";
const CORE_REPO: &str = "MetaCubeX/mihomo";
const GEO_REPO: &str = "MetaCubeX/meta-rules-dat";
const GEO: &[&str] = &["geoip.dat", "geosite.dat", "country.mmdb"];
pub const ROUTING_GEO: &[&str] = &["geoip.dat", "geosite.dat"];
const GEO_CHECK: &str = "geo-last-checked";

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    body: Option<String>,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Upgrade {
    pub version: String,
    pub release_page: String,
    pub notes: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub app: Option<Upgrade>,
    pub mihomo: Upgrade,
    pub geo_versions: Vec<GeoVersion>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoVersion {
    pub name: String,
    pub bytes: u64,
    pub modified_at: Option<u64>,
}

impl From<Release> for Upgrade {
    fn from(release: Release) -> Self {
        Self {
            version: release.tag_name,
            release_page: release.html_url,
            notes: release
                .body
                .unwrap_or_default()
                .chars()
                .take(16000)
                .collect(),
        }
    }
}

async fn release(client: &reqwest::Client, repo: &str, endpoint: &str) -> Result<Option<Release>> {
    let response = client
        .get(format!(
            "https://api.github.com/repos/{repo}/releases/{endpoint}"
        ))
        .header("User-Agent", "IceDesk")
        .send()
        .await
        .map_err(|_| Error::Network)?;
    if response.status() == 404 {
        return Ok(None);
    }
    let response = response.error_for_status().map_err(|_| Error::Network)?;
    let bytes = bounded_response(response, 2 * 1024 * 1024).await?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn version(tag: &str) -> Option<(u64, u64, u64)> {
    let mut parts = tag.trim_start_matches('v').split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

pub async fn check(directory: &Path, channel: Option<&Channel>) -> Result<UpdateInfo> {
    let client = client(channel, false, Duration::from_secs(25))?;
    let (app, mihomo) = tokio::join!(
        release(&client, APP_REPO, "latest"),
        release(&client, CORE_REPO, "latest")
    );
    let app = app
        .ok()
        .flatten()
        .filter(|release| version(&release.tag_name) > version(env!("CARGO_PKG_VERSION")))
        .map(Upgrade::from);
    let mihomo = Upgrade::from(mihomo?.ok_or(Error::Network)?);
    let geo_versions = geo_status(directory);
    Ok(UpdateInfo {
        app,
        mihomo,
        geo_versions,
    })
}

pub fn geo_status(directory: &Path) -> Vec<GeoVersion> {
    GEO.iter()
        .filter_map(|name| {
            let meta = std::fs::metadata(directory.join(name)).ok()?;
            let modified_at = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_secs());
            Some(GeoVersion {
                name: (*name).into(),
                bytes: meta.len(),
                modified_at,
            })
        })
        .collect()
}

fn mirrored_url(url: &str, mirror: &str) -> String {
    let mirror = mirror.trim().trim_end_matches('/');
    if mirror.is_empty() {
        url.to_owned()
    } else {
        format!("{mirror}/{url}")
    }
}

pub fn geo_url(name: &str, mirror: &str) -> String {
    let official = format!("https://github.com/{GEO_REPO}/releases/download/latest/{name}");
    let url = mirrored_url(&official, mirror);
    if validated_url(&url, false).is_ok() {
        url
    } else {
        official
    }
}

pub fn geo_update_due(directory: &Path, interval: Duration, now: std::time::SystemTime) -> bool {
    if interval.is_zero() {
        return false;
    }
    let elapsed = std::fs::metadata(directory.join(GEO_CHECK))
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|checked| now.duration_since(checked).ok());
    elapsed.is_none_or(|elapsed| elapsed >= interval)
}

pub fn record_geo_check(directory: &Path) -> Result<()> {
    install(&directory.join(GEO_CHECK), b"", false)
}

async fn download(url: &str, mirror: &str, limit: usize) -> Result<Vec<u8>> {
    let url = mirrored_url(url, mirror);
    let url = validated_url(&url, false)?;
    let response = client(None, false, Duration::from_secs(180))?
        .get(url)
        .header("User-Agent", "IceDesk")
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| Error::Network)?;
    bounded_response(response, limit).await
}

async fn asset(release: &Release, name: &str, mirror: &str, limit: usize) -> Result<Vec<u8>> {
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == name)
        .ok_or(Error::NotFound)?;
    let bytes = download(&asset.browser_download_url, mirror, limit).await?;
    let hash = format!("sha256:{:x}", Sha256::digest(&bytes));
    if !asset
        .digest
        .as_ref()
        .is_some_and(|expected| hash.eq_ignore_ascii_case(expected))
    {
        return Err(Error::Mapping("The release asset checksum did not verify"));
    }
    Ok(bytes)
}

fn extract(bytes: Vec<u8>, selected: impl Fn(&str) -> bool, limit: usize) -> Result<Vec<u8>> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::InvalidData)?;
    for index in 0..zip.len() {
        let entry = zip.by_index(index).map_err(|_| Error::InvalidData)?;
        if entry.is_file() && entry.enclosed_name().is_some() && selected(entry.name()) {
            if entry.size() > limit as u64 {
                return Err(Error::TooLarge);
            }
            let mut result = Vec::new();
            entry.take((limit + 1) as u64).read_to_end(&mut result)?;
            if result.len() > limit {
                return Err(Error::TooLarge);
            }
            return Ok(result);
        }
    }
    Err(Error::NotFound)
}

fn install(path: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let staged = path.with_extension(format!("{}.tmp", crate::models::new_id()));
    std::fs::write(&staged, bytes)?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = executable;
    if let Err(error) = std::fs::rename(&staged, path) {
        let _ = std::fs::remove_file(&staged);
        return Err(error.into());
    }
    Ok(())
}

pub async fn core(directory: &Path, mirror: &str) -> Result<PathBuf> {
    if !cfg!(windows) {
        return Err(Error::Unsupported);
    }
    let client = client(None, false, Duration::from_secs(25))?;
    let release = release(&client, CORE_REPO, "latest")
        .await?
        .ok_or(Error::Network)?;
    let (major, minor, patch) = version(&release.tag_name).ok_or(Error::InvalidData)?;
    if (major, minor) < (1, 19) {
        return Err(Error::InvalidData);
    }
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    let architecture = if arch == "amd64" { "amd64-v1" } else { arch };
    let name = format!("mihomo-windows-{architecture}-{}.zip", release.tag_name);
    let compressed = asset(&release, &name, mirror, 96 * 1024 * 1024).await?;
    let bytes = extract(
        compressed,
        |name| name.starts_with("mihomo") && name.ends_with(".exe"),
        128 * 1024 * 1024,
    )?;
    let versioned = directory
        .join(format!("v{major}.{minor}.{patch}"))
        .join(crate::models::new_id());
    std::fs::create_dir_all(&versioned)?;
    let path = versioned.join(CORE);
    if !directory.join("wintun.dll").exists() {
        let dll = download(
            "https://www.wintun.net/builds/wintun-0.14.1.zip",
            "",
            4 * 1024 * 1024,
        )
        .await?;
        let dll = extract(
            dll,
            |name| name == format!("wintun/bin/{arch}/wintun.dll"),
            2 * 1024 * 1024,
        )?;
        install(&directory.join("wintun.dll"), &dll, false)?;
    }
    std::fs::copy(directory.join("wintun.dll"), versioned.join("wintun.dll"))?;
    install(&path, &bytes, true)?;
    Ok(path)
}

pub async fn geo(directory: &Path, mirror: &str) -> Result<Vec<String>> {
    geo_assets(directory, mirror, GEO).await
}

pub async fn geo_mmdb(directory: &Path, mirror: &str) -> Result<Vec<String>> {
    geo_assets(directory, mirror, &["country.mmdb"]).await
}

async fn geo_assets(directory: &Path, mirror: &str, names: &[&str]) -> Result<Vec<String>> {
    let client = client(None, false, Duration::from_secs(25))?;
    let release = release(&client, GEO_REPO, "tags/latest")
        .await?
        .ok_or(Error::Network)?;
    let mut incoming = Vec::new();
    for name in names {
        incoming.push((
            *name,
            asset(&release, name, mirror, 128 * 1024 * 1024).await?,
        ));
    }
    for (name, bytes) in incoming {
        install(&directory.join(name), &bytes, false)?;
    }
    Ok(names.iter().map(|name| (*name).into()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn geo_schedule_remembers_a_success_and_honors_off() {
        let folder = tempfile::tempdir().unwrap();
        let interval = Duration::from_secs(24 * 3600);
        let now = std::time::SystemTime::now();
        assert!(geo_update_due(folder.path(), interval, now));
        assert!(!geo_update_due(folder.path(), Duration::ZERO, now));
        record_geo_check(folder.path()).unwrap();
        let checked = std::fs::metadata(folder.path().join(GEO_CHECK))
            .unwrap()
            .modified()
            .unwrap();
        assert!(!geo_update_due(
            folder.path(),
            interval,
            checked + interval - Duration::from_secs(1)
        ));
        assert!(geo_update_due(folder.path(), interval, checked + interval));
    }

    #[tokio::test]
    async fn release_check_uses_the_configured_proxy_for_both_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let channel = Channel {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            credentials: None,
        };
        let proxy = async {
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("CONNECT api.github.com:443 "));
                while socket.read_line(&mut line).await.unwrap() > 2 {}
                socket.get_mut().write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
        };
        let (result, observed) = tokio::join!(
            check(Path::new("."), Some(&channel)),
            tokio::time::timeout(Duration::from_secs(3), proxy)
        );
        assert!(matches!(result, Err(Error::Network)));
        observed.unwrap();
    }
}
