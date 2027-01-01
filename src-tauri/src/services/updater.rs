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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppInstallKind {
    Portable,
    Installer,
}

pub struct PreparedAppUpdate {
    pub version: String,
    pub kind: AppInstallKind,
    pub payload_path: PathBuf,
}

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
    geo_next_due_in(directory, interval, now).is_some_and(|wait| wait.is_zero())
}

pub fn geo_next_due_in(
    directory: &Path,
    interval: Duration,
    now: std::time::SystemTime,
) -> Option<Duration> {
    if interval.is_zero() {
        return None;
    }
    let elapsed = std::fs::metadata(directory.join(GEO_CHECK))
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|checked| now.duration_since(checked).ok());
    Some(match elapsed {
        Some(elapsed) => interval.saturating_sub(elapsed),
        None => Duration::ZERO,
    })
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
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        verify_digest(&compressed, expected_digest.as_deref())?;
        extract(
            compressed,
            |name| name.starts_with("mihomo") && name.ends_with(".exe"),
            128 * 1024 * 1024,
        )
    })
    .await
    .map_err(|_| Error::InvalidData)??;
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
        let dest = directory.join("wintun.dll");
        let arch = arch.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let dll = extract(
                dll,
                |name| name == format!("wintun/bin/{arch}/wintun.dll"),
                2 * 1024 * 1024,
            )?;
            install(&dest, &dll, false)
        })
        .await
        .map_err(|_| Error::InvalidData)??;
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
    let src_wintun = directory.join("wintun.dll");
    let dst_wintun = versioned.join("wintun.dll");
    let install_path = path.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::copy(src_wintun, dst_wintun)?;
        install(&install_path, &bytes, true)
    })
    .await
    .map_err(|_| Error::InvalidData)??;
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
    let label = names.join(" 路 ");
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
            Ok::<_, Error>((name.to_owned(), bytes, digest))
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
    let incoming = tokio::task::spawn_blocking(move || -> Result<_> {
        for (_, bytes, digest) in &incoming {
            verify_digest(bytes, digest.as_deref())?;
        }
        Ok(incoming)
    })
    .await
    .map_err(|_| Error::InvalidData)??;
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
    let dir = directory.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        for (name, bytes, _) in incoming {
            install(&dir.join(name), &bytes, false)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::InvalidData)??;
    Ok(names.iter().map(|name| (*name).into()).collect())
}

pub fn detect_install_kind(exe_path: &Path) -> AppInstallKind {
    if let Some(dir) = exe_path.parent() {
        if dir.join("uninstall.exe").is_file() || dir.join("Uninstall.exe").is_file() {
            return AppInstallKind::Installer;
        }
    }
    let lowered = exe_path.to_string_lossy().to_ascii_lowercase();
    if lowered.contains(r"\program files\")
        || lowered.contains(r"\program files (x86)\")
        || lowered.contains(r"\appdata\local\programs\")
    {
        return AppInstallKind::Installer;
    }
    AppInstallKind::Portable
}

fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let entry = parts
            .next()?
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./");
        if hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && entry.eq_ignore_ascii_case(filename)
        {
            return Some(format!("sha256:{hash}"));
        }
    }
    None
}

fn select_app_asset(
    assets: &[Asset],
    preferred: AppInstallKind,
    full: bool,
) -> Option<(&Asset, AppInstallKind)> {
    let find = |suffix: &str| {
        assets.iter()
            .filter(|asset| asset.name.to_ascii_lowercase().ends_with(suffix))
            .max_by_key(|asset| asset.name.to_ascii_lowercase().contains("x64"))
    };
    let find_portable = || find(if full { "-portable-full.zip" } else { "-portable.zip" });
    let find_installer = || find(if full { "-setup-full.exe" } else { "-setup.exe" });
    match preferred {
        AppInstallKind::Portable => find_portable()
            .map(|asset| (asset, AppInstallKind::Portable))
            .or_else(|| find_installer().map(|asset| (asset, AppInstallKind::Installer))),
        AppInstallKind::Installer => find_installer()
            .map(|asset| (asset, AppInstallKind::Installer))
            .or_else(|| find_portable().map(|asset| (asset, AppInstallKind::Portable))),
    }
}

fn extract_zip_dir(bytes: Vec<u8>, destination: &Path, total_limit: usize) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::InvalidData)?;
    if archive.len() > 256 {
        return Err(Error::TooLarge);
    }
    std::fs::create_dir_all(destination)?;
    let mut extracted_bytes = 0usize;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).map_err(|_| Error::InvalidData)?;
        let Some(relative) = entry.enclosed_name() else {
            return Err(Error::InvalidData);
        };
        let target = destination.join(relative);
        if entry.is_dir() {
            std::fs::create_dir_all(&target)?;
            continue;
        }
        if !entry.is_file() {
            continue;
        }
        let remaining = total_limit.saturating_sub(extracted_bytes);
        if entry.size() > remaining as u64 {
            return Err(Error::TooLarge);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut data = Vec::new();
        entry
            .by_ref()
            .take((remaining + 1) as u64)
            .read_to_end(&mut data)?;
        if data.len() > remaining {
            return Err(Error::TooLarge);
        }
        extracted_bytes += data.len();
        std::fs::write(&target, &data)?;
    }
    Ok(())
}

pub async fn prepare_app_update(
    updates_dir: &Path,
    exe_path: &Path,
    mirror: &str,
    channel: Option<&Channel>,
    emit: impl Fn(UpdateProgress) + Send + Sync,
) -> Result<PreparedAppUpdate> {
    if !cfg!(windows) {
        return Err(Error::Unsupported);
    }
    let via_proxy = channel.is_some();
    emit(UpdateProgress::stage(
        "app",
        "checking",
        "IceDesk",
        via_proxy,
        false,
    ));
    let api_client = client(channel, false, Duration::from_secs(25))?;
    let release = release(&api_client, APP_REPO, "latest")
        .await?
        .ok_or(Error::Network)?;
    if version(&release.tag_name) <= version(env!("CARGO_PKG_VERSION")) {
        return Err(Error::Mapping("IceDesk is already up to date"));
    }
    let preferred = detect_install_kind(exe_path);
    let full = exe_path.parent().is_some_and(|dir| dir.join("resources").join(CORE).is_file());
    let (asset, kind) = select_app_asset(&release.assets, preferred, full).ok_or(Error::NotFound)?;
    let asset_name = asset.name.clone();
    let asset_url = asset.browser_download_url.clone();
    let asset_digest = asset.digest.clone();
    let expected_size = asset.size;

    let download_client = client(channel, false, Duration::from_secs(300))?;
    let started = Instant::now();
    let mut downloaded = 0u64;
    let mut total = expected_size;
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    emit(UpdateProgress {
        target: "app".into(),
        stage: "downloading".into(),
        item: asset_name.clone(),
        via_proxy,
        downloaded: 0,
        total,
        speed_bps: 0,
        completed_files: 0,
        total_files: 1,
        done: false,
    });

    let payload = download_with_progress(
        &download_client,
        &asset_url,
        mirror,
        160 * 1024 * 1024,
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
                    target: "app".into(),
                    stage: "downloading".into(),
                    item: asset_name.clone(),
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
        target: "app".into(),
        stage: "verifying".into(),
        item: asset_name.clone(),
        via_proxy,
        downloaded,
        total: total.or(Some(downloaded)),
        speed_bps: 0,
        completed_files: 1,
        total_files: 1,
        done: false,
    });

    let expected_digest = if let Some(digest) = asset_digest {
        Some(digest)
    } else if let Some(sums_asset) = release
        .assets
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
    {
        let sums_bytes = download_with_progress(
            &download_client,
            &sums_asset.browser_download_url,
            mirror,
            256 * 1024,
            |_, _| {},
        )
        .await?;
        let text = String::from_utf8(sums_bytes).map_err(|_| Error::InvalidData)?;
        parse_sha256sums(&text, &asset_name)
    } else {
        None
    };
    verify_digest(&payload, expected_digest.as_deref())?;

    std::fs::create_dir_all(updates_dir)?;
    let tag_slug: String = release
        .tag_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let payload_path = match kind {
        AppInstallKind::Portable => {
            emit(UpdateProgress {
                target: "app".into(),
                stage: "extracting".into(),
                item: format!("IceDesk {}", release.tag_name),
                via_proxy,
                downloaded,
                total: total.or(Some(downloaded)),
                speed_bps: 0,
                completed_files: 1,
                total_files: 1,
                done: false,
            });
            let staging = updates_dir.join(format!("staging-{tag_slug}-{}", crate::models::new_id()));
            if let Err(error) = extract_zip_dir(payload, &staging, 256 * 1024 * 1024) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
            if !staging.join("IceDesk.exe").is_file() {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(Error::InvalidData);
            }
            staging
        }
        AppInstallKind::Installer => {
            let file_path = updates_dir.join(format!(
                "IceDesk-{tag_slug}-{}-setup.exe",
                crate::models::new_id()
            ));
            install(&file_path, &payload, true)?;
            file_path
        }
    };

    Ok(PreparedAppUpdate {
        version: release.tag_name,
        kind,
        payload_path,
    })
}

pub fn apply_prepared_app_update(
    prepared: &PreparedAppUpdate,
    current_exe: &Path,
    current_pid: u32,
) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        match prepared.kind {
            AppInstallKind::Installer => {
                std::process::Command::new(&prepared.payload_path).spawn()?;
                Ok(())
            }
            AppInstallKind::Portable => {
                let target_dir = current_exe.parent().ok_or(Error::Platform)?;
                let target_exe = current_exe.file_name().ok_or(Error::Platform)?;
                let helper_dir = prepared.payload_path.parent().ok_or(Error::Platform)?;
                let script_path =
                    helper_dir.join(format!("apply-{}.ps1", crate::models::new_id()));
                let script = "\u{FEFF}param(\r\n  [int]$ParentPid,\r\n  [string]$StagingDir,\r\n  [string]$TargetDir,\r\n  [string]$TargetExe\r\n)\r\n$ErrorActionPreference = 'SilentlyContinue'\r\n$deadline = (Get-Date).AddSeconds(25)\r\nwhile ((Get-Date) -lt $deadline) {\r\n  if (-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { break }\r\n  Start-Sleep -Milliseconds 200\r\n}\r\nStart-Sleep -Milliseconds 400\r\n$srcExe = Join-Path $StagingDir 'IceDesk.exe'\r\n$dstExe = Join-Path $TargetDir $TargetExe\r\nfor ($i = 0; $i -lt 30; $i++) {\r\n  try {\r\n    Copy-Item -LiteralPath $srcExe -Destination $dstExe -Force -ErrorAction Stop\r\n    break\r\n  } catch {\r\n    Start-Sleep -Milliseconds 300\r\n  }\r\n}\r\n$srcRes = Join-Path $StagingDir 'resources'\r\nif (Test-Path -LiteralPath $srcRes) {\r\n  $dstRes = Join-Path $TargetDir 'resources'\r\n  New-Item -ItemType Directory -Force -Path $dstRes | Out-Null\r\n  Get-ChildItem -LiteralPath $srcRes -Force | ForEach-Object {\r\n    for ($i = 0; $i -lt 10; $i++) {\r\n      try {\r\n        Copy-Item -LiteralPath $_.FullName -Destination $dstRes -Recurse -Force -ErrorAction Stop\r\n        break\r\n      } catch {\r\n        Start-Sleep -Milliseconds 200\r\n      }\r\n    }\r\n  }\r\n}\r\nStart-Process -FilePath $dstExe -WorkingDirectory $TargetDir\r\nStart-Sleep -Seconds 2\r\nRemove-Item -LiteralPath $StagingDir -Recurse -Force\r\nRemove-Item -LiteralPath $PSCommandPath -Force\r\n";
                std::fs::write(&script_path, script.as_bytes())?;
                std::process::Command::new("powershell.exe")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-WindowStyle",
                        "Hidden",
                        "-File",
                    ])
                    .arg(&script_path)
                    .arg("-ParentPid")
                    .arg(current_pid.to_string())
                    .arg("-StagingDir")
                    .arg(&prepared.payload_path)
                    .arg("-TargetDir")
                    .arg(target_dir)
                    .arg("-TargetExe")
                    .arg(target_exe)
                    .spawn()?;
                Ok(())
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (prepared, current_exe, current_pid);
        Err(Error::Unsupported)
    }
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

    #[test]
    fn app_update_helpers_detect_install_kind_parse_checksums_and_select_assets() {
        let folder = tempfile::tempdir().unwrap();
        let portable_exe = folder.path().join("IceDesk.exe");
        assert_eq!(detect_install_kind(&portable_exe), AppInstallKind::Portable);
        std::fs::write(folder.path().join("uninstall.exe"), b"").unwrap();
        assert_eq!(detect_install_kind(&portable_exe), AppInstallKind::Installer);
        assert_eq!(
            detect_install_kind(Path::new(r"C:\Program Files\IceDesk\IceDesk.exe")),
            AppInstallKind::Installer
        );

        let sums = "ce3e7e548a0754295bdae629dae19da2966ffc7270ebe3043fcad951a8d440bd  IceDesk_0.1.6_x64-portable.zip\n582e6782ff728f445ac8e19e4a8ca5b60474f63681ead3236767cb06c1f6645f *IceDesk_0.1.6_x64-setup.exe\n";
        assert_eq!(
            parse_sha256sums(sums, "IceDesk_0.1.6_x64-portable.zip").as_deref(),
            Some("sha256:ce3e7e548a0754295bdae629dae19da2966ffc7270ebe3043fcad951a8d440bd")
        );
        assert_eq!(
            parse_sha256sums(sums, "IceDesk_0.1.6_x64-setup.exe").as_deref(),
            Some("sha256:582e6782ff728f445ac8e19e4a8ca5b60474f63681ead3236767cb06c1f6645f")
        );
        assert!(parse_sha256sums(sums, "missing.zip").is_none());

        let assets = vec![
            Asset {
                name: "IceDesk_0.4.2_x64-portable-full.zip".into(),
                browser_download_url: "https://example.test/full.zip".into(),
                digest: None,
                size: Some(30),
            },
            Asset {
                name: "IceDesk_0.4.2_x64-setup-full.exe".into(),
                browser_download_url: "https://example.test/full.exe".into(),
                digest: None,
                size: Some(40),
            },
            Asset {
                name: "IceDesk_0.1.6_x64-portable.zip".into(),
                browser_download_url: "https://example.test/portable.zip".into(),
                digest: None,
                size: Some(10),
            },
            Asset {
                name: "IceDesk_0.1.6_x64-setup.exe".into(),
                browser_download_url: "https://example.test/setup.exe".into(),
                digest: None,
                size: Some(20),
            },
        ];
        for (kind, suffix) in [
            (AppInstallKind::Portable, "-portable-full.zip"),
            (AppInstallKind::Installer, "-setup-full.exe"),
        ] {
            let (asset, selected) = select_app_asset(&assets, kind, true).unwrap();
            assert_eq!(selected, kind);
            assert!(asset.name.ends_with(suffix));
        }
        assert_eq!(
            select_app_asset(&assets, AppInstallKind::Portable, false).map(|(a, k)| (a.name.as_str(), k)),
            Some(("IceDesk_0.1.6_x64-portable.zip", AppInstallKind::Portable))
        );
        assert_eq!(
            select_app_asset(&assets, AppInstallKind::Installer, false).map(|(a, k)| (a.name.as_str(), k)),
            Some(("IceDesk_0.1.6_x64-setup.exe", AppInstallKind::Installer))
        );
    }

    #[tokio::test]
    async fn app_update_uses_proxy_channel_and_emits_app_progress() {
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
        let exe = folder.path().join("IceDesk.exe");
        let (result, observed) = tokio::join!(
            prepare_app_update(folder.path(), &exe, "", Some(&channel), move |progress| {
                sink.lock().unwrap().push(progress);
            }),
            tokio::time::timeout(Duration::from_secs(3), proxy)
        );
        assert!(matches!(result, Err(Error::Network)));
        observed.unwrap();
        let recorded = events.lock().unwrap();
        assert!(!recorded.is_empty());
        assert_eq!(recorded[0].target, "app");
        assert_eq!(recorded[0].stage, "checking");
        assert!(recorded[0].via_proxy);
    }
}
