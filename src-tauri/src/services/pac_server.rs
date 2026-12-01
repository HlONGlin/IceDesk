use std::{sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

use crate::{
    error::{Error, Result},
    models::new_id,
};

#[derive(Default)]
pub struct PacServer(Mutex<Option<PacInstance>>);

struct PacInstance {
    port: u16,
    url: String,
    script: Arc<std::sync::RwLock<String>>,
    cancel: CancellationToken,
}

impl Drop for PacInstance {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl PacServer {
    pub async fn start(&self, port: u16, proxy_port: u16, override_js: &str) -> Result<String> {
        if override_js.len() > 256 * 1024 {
            return Err(Error::TooLarge);
        }
        let script = if override_js.trim().is_empty() {
            format!("function FindProxyForURL(url, host) {{ if (isPlainHostName(host) || host === 'localhost' || shExpMatch(host, '*.local')) return 'DIRECT'; return 'PROXY 127.0.0.1:{proxy_port}; DIRECT'; }}")
        } else {
            override_js.to_owned()
        };
        let mut instance = self.0.lock().await;
        if let Some(current) = instance
            .as_mut()
            .filter(|current| port == 0 || port == current.port)
        {
            *current.script.write().map_err(|_| Error::Platform)? = script;
            return Ok(current.url.clone());
        }
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        let port = listener.local_addr()?.port();
        let path = format!("/pac?t={}", new_id());
        let url = format!("http://127.0.0.1:{port}{path}");
        let script = Arc::new(std::sync::RwLock::new(script));
        let cancel = CancellationToken::new();
        tokio::spawn(serve(listener, path, script.clone(), cancel.clone()));
        *instance = Some(PacInstance {
            port,
            url: url.clone(),
            script,
            cancel,
        });
        Ok(url)
    }

    pub async fn stop(&self) {
        *self.0.lock().await = None;
    }
}

async fn serve(
    listener: TcpListener,
    path: String,
    script: Arc<std::sync::RwLock<String>>,
    cancel: CancellationToken,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let result = tokio::select! { _ = cancel.cancelled() => return, result = listener.accept() => result };
        let Ok((mut socket, _)) = result else {
            break;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let path = path.clone();
        let script = script.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let mut request = Vec::with_capacity(1024);
                let mut buffer = [0; 1024];
                while request.len() < 8192 && !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let size = socket.read(&mut buffer).await?;
                    if size == 0 { return Ok::<_, std::io::Error>(()); }
                    request.extend_from_slice(&buffer[..size]);
                }
                let valid = std::str::from_utf8(&request).ok().and_then(|request| request.lines().next())
                    .is_some_and(|line| line.split_ascii_whitespace().take(2).eq(["GET", path.as_str()]));
                if valid {
                    let script = script.read().map(|script| script.clone()).unwrap_or_default();
                    let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", script.len());
                    socket.write_all(header.as_bytes()).await?;
                    socket.write_all(script.as_bytes()).await?;
                } else { socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?; }
                socket.shutdown().await
            }).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_only_nonce_path_and_reloads_script() {
        let pac = PacServer::default();
        let address = pac.start(0, 10808, "").await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(client
            .get(&address)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("PROXY 127.0.0.1:10808"));
        let new = pac.start(0, 10809, "").await.unwrap();
        assert_eq!(address, new);
        assert!(client
            .get(&address)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
            .contains("PROXY 127.0.0.1:10809"));
        assert_eq!(
            client
                .get(address.split('?').next().unwrap())
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        pac.stop().await;
    }
}
