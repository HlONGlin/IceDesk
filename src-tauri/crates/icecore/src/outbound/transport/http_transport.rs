use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

use ::http::{
    header::{HeaderName, HeaderValue, HOST},
    uri::{Authority, PathAndQuery},
    Method, Request, Uri,
};
use tokio::io::AsyncWriteExt;

use crate::{
    error::{CoreError, Result},
    traits::BoxedStream,
};

use super::{http, Endpoint};

struct Hosts {
    values: Vec<Authority>,
    next: AtomicUsize,
}

impl Hosts {
    fn new(hosts: &[String]) -> Result<Self> {
        let values = hosts
            .iter()
            .map(|host| authority(host))
            .collect::<Result<_>>()?;
        Ok(Self {
            values,
            next: AtomicUsize::new(0),
        })
    }

    fn get(&self, endpoint: &Endpoint) -> Result<Authority> {
        if self.values.is_empty() {
            return authority(&http::authority(&endpoint.target)?);
        }
        Ok(self.values[self.next.fetch_add(1, Ordering::Relaxed) % self.values.len()].clone())
    }
}

fn authority(input: &str) -> Result<Authority> {
    let host: Authority = input.parse().map_err(|_| invalid())?;
    if host.host().is_empty() || input.contains('@') {
        return Err(invalid());
    }
    Ok(host)
}

fn path(input: &str) -> Result<PathAndQuery> {
    let input = if input.starts_with('/') {
        input.to_owned()
    } else {
        format!("/{input}")
    };
    input.parse().map_err(|_| invalid())
}

fn invalid() -> CoreError {
    CoreError::InvalidConfig("invalid HTTP transport options".into())
}

pub(super) struct H2 {
    path: PathAndQuery,
    hosts: Hosts,
}

impl H2 {
    pub(super) fn new(input: &str, hosts: &[String]) -> Result<Self> {
        Ok(Self {
            path: path(input)?,
            hosts: Hosts::new(hosts)?,
        })
    }

    pub(super) fn request(&self, endpoint: &Endpoint, tls: bool) -> Result<Request<()>> {
        let uri = Uri::builder()
            .scheme(if tls { "https" } else { "http" })
            .authority(self.hosts.get(endpoint)?)
            .path_and_query(self.path.clone())
            .build()
            .map_err(|_| invalid())?;
        Request::post(uri).body(()).map_err(|_| invalid())
    }
}

pub(super) struct Http {
    path: PathAndQuery,
    hosts: Hosts,
    method: Method,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl Http {
    pub(super) fn new(
        input: &str,
        hosts: &[String],
        method: Option<&str>,
        headers: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let method = method
            .filter(|value| !value.is_empty())
            .unwrap_or("GET")
            .parse()
            .map_err(|_| invalid())?;
        let headers = headers
            .iter()
            .map(|(name, value)| {
                let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
                if matches!(name.as_str(), "content-length" | "transfer-encoding") {
                    return Err(invalid());
                }
                let value = HeaderValue::from_str(value).map_err(|_| invalid())?;
                Ok((name, value))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            path: path(input)?,
            hosts: Hosts::new(hosts)?,
            method,
            headers,
        })
    }

    pub(super) async fn connect(
        &self,
        mut stream: BoxedStream,
        endpoint: &Endpoint,
    ) -> Result<BoxedStream> {
        let mut request = format!("{} {} HTTP/1.1\r\n", self.method, self.path).into_bytes();
        if !self.headers.iter().any(|(name, _)| name == HOST) {
            request
                .extend_from_slice(format!("Host: {}\r\n", self.hosts.get(endpoint)?).as_bytes());
        }
        for (name, value) in &self.headers {
            request.extend_from_slice(name.as_str().as_bytes());
            request.extend_from_slice(b": ");
            request.extend_from_slice(value.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(http::skip_response(stream))
    }
}

