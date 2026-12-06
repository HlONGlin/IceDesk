use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use futures_util::{future::try_join_all, StreamExt};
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
    size: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub target: String,
    pub stage: String,
    pub item: String,
    pub via_proxy: bool,
    pub downloaded: u64,
    pub total: Option<u64>,
    pub speed_bps: u64,
    pub completed_files: u32,
    pub total_files: u32,
    pub done: bool,
}

impl UpdateProgress {
    pub fn stage(
        target: &str,
        stage: &str,
        item: impl Into<String>,
        via_proxy: bool,
        done: bool,
    ) -> Self {
        Self {
            target: target.into(),
            stage: stage.into(),
            item: item.into(),
            via_proxy,
            downloaded: 0,
            total: None,
            speed_bps: 0,
            completed_files: 0,
            total_files: 0,
            done,
        }
    }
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

async fn download_with_progress(
    http: &reqwest::Client,
    url: &str,
    mirror: &str,
    limit: usize,
    mut on_chunk: impl FnMut(u64, Option<u64>),
) -> Result<Vec<u8>> {
    let url = mirrored_url(url, mirror);
    let url = validated_url(&url, false)?;
    let response = http
        .get(url)
        .header("User-Agent", "IceDesk")
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| Error::Network)?;
    let content_length = response.content_length();
    if content_length.is_some_and(|length| length > limit as u64) {
        return Err(Error::TooLarge);
    }
    let capacity = content_length
        .and_then(|length| usize::try_from(length).ok())
        .map_or(0, |length| length.min(limit).min(8 * 1024 * 1024));
    let mut output = Vec::with_capacity(capacity);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Error::Network)?;
        if output.len() + chunk.len() > limit {
            return Err(Error::TooLarge);
        }
        output.extend_from_slice(&chunk);
        on_chunk(chunk.len() as u64, content_length);
    }
    Ok(output)
}

async fn asset_with_progress(
    http: &reqwest::Client,
    release: &Release,
    name: &str,
    mirror: &str,
    limit: usize,
    on_chunk: impl FnMut(u64, Option<u64>),
) -> Result<(Vec<u8>, Option<String>)> {
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == name)
        .ok_or(Error::NotFound)?;
    let bytes = download_with_progress(http, &asset.browser_download_url, mirror, limit, on_chunk)
        .await?;
    Ok((bytes, asset.digest.clone()))
}

fn verify_digest(bytes: &[u8], expected: Option<&str>) -> Result<()> {
    let hash = format!("sha256:{:x}", Sha256::digest(bytes));
    if !expected.is_some_and(|expected| hash.eq_ignore_ascii_case(expected)) {
        return Err(Error::Mapping("The release asset checksum did not verify"));
    }
    Ok(())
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

pub async fn core(
    directory: &Path,
    mirror: &str,
    channel: Option<&Channel>,
    emit: impl Fn(UpdateProgress) + Send + Sync,
) -> Result<PathBuf> {
    if !cfg!(windows) {
        return Err(Error::Unsupported);
    }
    let via_proxy = channel.is_some();
    emit(UpdateProgress::stage("core", "checking", "Mihomo", via_proxy, false));
    let api_client = client(channel, false, Duration::from_secs(25))?;
    let release = release(&api_client, CORE_REPO, "latest")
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
    let expected_size = release
        .assets
        .iter()
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.size);
    let download_client = client(channel, false, Duration::from_secs(180))?;
    let started = Instant::now();
    let mut downloaded = 0u64;
    let mut total = expected_size;
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    emit(UpdateProgress {
        target: "core".into(),
        stage: "downloading".into(),
        item: name.clone(),
        via_proxy,
        downloaded: 0,
        total,
        speed_bps: 0,
        completed_files: 0,
        total_files: 1,
        done: false,
    });
    let (compressed, expected_digest) = asset_with_progress(
        &download_client,
        &release,
        &name,
        mirror,
        96 * 1024 * 1024,
        |chunk, content_len| {
            downloaded += chunk;
            if content_len.is_some() {
                total = content_len;
            }
            if last_emit.elapsed() >= Duration::from_millis(70)
                || total.is_some_and(|t| downloaded >= t)
            {
                last_emit = Instant::now();
                let elapsed = started.elapsed().as_secs_f64().max(0.05);
                emit(UpdateProgress {
                    target: "core".into(),
                    stage: "downloading".into(),
                    item: name.clone(),
                    via_proxy,
                    downloaded,
                    total,
                    speed_bps: (downloaded as f64 / elapsed) as u64,
                    completed_files: 0,
                    total_files: 1,
                    done: false,
                });
            }
        },
    )
    .await?;
    emit(UpdateProgress {
        target: "core".into(),
        stage: "verifying".into(),
        item: name.clone(),
        via_proxy,
        downloaded,
        total: total.or(Some(downloaded)),
        speed_bps: 0,
        completed_files: 1,
        total_files: 1,
        done: false,
    });
    verify_digest(&compressed, expected_digest.as_deref())?;
    emit(UpdateProgress {
        target: "core".into(),
        stage: "extracting".into(),
        item: format!("Mihomo {}", release.tag_name),
        via_proxy,
        downloaded,
        total: total.or(Some(downloaded)),
        speed_bps: 0,
        completed_files: 1,
        total_files: 1,
        done: false,
    });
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
        let dll = download_with_progress(
            &download_client,
            "https://www.wintun.net/builds/wintun-0.14.1.zip",
            "",
            4 * 1024 * 1024,
            |_, _| {},
        )
        .await?;
        let dll = extract(
            dll,
            |name| name == format!("wintun/bin/{arch}/wintun.dll"),
            2 * 1024 * 1024,
        )?;
        install(&directory.join("wintun.dll"), &dll, false)?;
    }
    emit(UpdateProgress {
        target: "core".into(),
        stage: "installing".into(),
        item: format!("Mihomo {}", release.tag_name),
        via_proxy,
        downloaded,
        total: total.or(Some(downloaded)),
        speed_bps: 0,
        completed_files: 1,
        total_files: 1,
        done: false,
    });
    std::fs::copy(directory.join("wintun.dll"), versioned.join("wintun.dll"))?;
    install(&path, &bytes, true)?;
    Ok(path)
}

pub async fn geo(
    directory: &Path,
    mirror: &str,
    channel: Option<&Channel>,
    emit: impl Fn(UpdateProgress) + Send + Sync,
) -> Result<Vec<String>> {
    geo_assets(directory, mirror, GEO, channel, emit).await
}

async fn geo_assets(
    directory: &Path,
    mirror: &str,
    names: &[&str],
    channel: Option<&Channel>,
    emit: impl Fn(UpdateProgress) + Send + Sync,
) -> Result<Vec<String>> {
    let via_proxy = channel.is_some();
    let label = names.join(" · ");
    emit(UpdateProgress::stage(
        "geo",
        "checking",
        label.clone(),
        via_proxy,
        false,
    ));
    let api_client = client(channel, false, Duration::from_secs(25))?;
    let release = release(&api_client, GEO_REPO, "tags/latest")
        .await?
        .ok_or(Error::Network)?;
    let total_files = names.len() as u32;
    let known_sizes: Vec<Option<u64>> = names
        .iter()
        .map(|name| {
            release
                .assets
                .iter()
                .find(|asset| asset.name == *name)
                .and_then(|asset| asset.size)
        })
        .collect();
    let total_bytes = if known_sizes.iter().all(Option::is_some) {
        Some(known_sizes.iter().flatten().sum::<u64>())
    } else {
        None
    };

    let download_client = client(channel, false, Duration::from_secs(180))?;
    let downloaded = Arc::new(AtomicU64::new(0));
    let completed = Arc::new(AtomicU32::new(0));
    let last_emit = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(1)));
    let started = Instant::now();
    let emit_ref = &emit;
    let release_ref = &release;
    let client_ref = &download_client;

    emit_ref(UpdateProgress {
        target: "geo".into(),
        stage: "downloading".into(),
        item: label.clone(),
        via_proxy,
        downloaded: 0,
        total: total_bytes,
        speed_bps: 0,
        completed_files: 0,
        total_files,
        done: false,
    });

    let downloads = names.iter().map(|&name| {
        let downloaded = downloaded.clone();
        let completed = completed.clone();
        let last_emit = last_emit.clone();
        let label = label.clone();
        async move {
            let (bytes, digest) = asset_with_progress(
                client_ref,
                release_ref,
                name,
                mirror,
                128 * 1024 * 1024,
                |chunk, _| {
                    let current = downloaded.fetch_add(chunk, Ordering::Relaxed) + chunk;
                    let should_emit = last_emit
                        .lock()
                        .ok()
                        .is_some_and(|mut guard| {
                            if guard.elapsed() >= Duration::from_millis(70) {
                                *guard = Instant::now();
                                true
                            } else {
                                false
                            }
                        });
                    if should_emit {
                        let elapsed = started.elapsed().as_secs_f64().max(0.05);
                        emit_ref(UpdateProgress {
                            target: "geo".into(),
                            stage: "downloading".into(),
                            item: name.into(),
                            via_proxy,
                            downloaded: current,
                            total: total_bytes,
                            speed_bps: (current as f64 / elapsed) as u64,
                            completed_files: completed.load(Ordering::Relaxed),
                            total_files,
                            done: false,
                        });
                    }
                },
            )
            .await?;
            let done_files = completed.fetch_add(1, Ordering::Relaxed) + 1;
            let current = downloaded.load(Ordering::Relaxed);
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            emit_ref(UpdateProgress {
                target: "geo".into(),
                stage: "downloading".into(),
                item: if done_files == total_files {
                    label
                } else {
                    name.into()
                },
                via_proxy,
                downloaded: current,
                total: total_bytes.or((done_files == total_files).then_some(current)),
                speed_bps: (current as f64 / elapsed) as u64,
                completed_files: done_files,
                total_files,
                done: false,
            });
            Ok::<_, Error>((name, bytes, digest))
        }
    });

    let incoming = try_join_all(downloads).await?;
    let total_downloaded = downloaded.load(Ordering::Relaxed);
    emit(UpdateProgress {
        target: "geo".into(),
        stage: "verifying".into(),
        item: label.clone(),
        via_proxy,
        downloaded: total_downloaded,
        total: total_bytes.or(Some(total_downloaded)),
        speed_bps: 0,
        completed_files: total_files,
        total_files,
        done: false,
    });
    for (_, bytes, digest) in &incoming {
        verify_digest(bytes, digest.as_deref())?;
    }
    emit(UpdateProgress {
        target: "geo".into(),
        stage: "installing".into(),
        item: label,
        via_proxy,
        downloaded: total_downloaded,
        total: total_bytes.or(Some(total_downloaded)),
        speed_bps: 0,
        completed_files: total_files,
        total_files,
        done: false,
    });
    for (name, bytes, _) in incoming {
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

    #[tokio::test]
    async fn geo_update_uses_proxy_channel_and_emits_progress() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let channel = Channel {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            credentials: None,
        };
        let proxy = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("CONNECT api.github.com:443 "));
            while socket.read_line(&mut line).await.unwrap() > 2 {}
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let folder = tempfile::tempdir().unwrap();
        let (result, observed) = tokio::join!(
            geo(folder.path(), "", Some(&channel), move |progress| {
                sink.lock().unwrap().push(progress);
            }),
            tokio::time::timeout(Duration::from_secs(3), proxy)
        );
        assert!(matches!(result, Err(Error::Network)));
        observed.unwrap();
        let recorded = events.lock().unwrap();
        assert!(!recorded.is_empty());
        assert_eq!(recorded[0].target, "geo");
        assert_eq!(recorded[0].stage, "checking");
        assert!(recorded[0].via_proxy);
    }
}
