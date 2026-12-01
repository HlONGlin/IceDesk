use serde::Serialize;
use url::Url;

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DeepLink {
    Node { link: String },
    Subscription { url: String, name: String },
}

pub fn plain_subscription(
    input: &str,
    allow_http: impl FnOnce() -> Result<bool>,
) -> Result<Option<DeepLink>> {
    if input.len() > super::MAX_IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    if input.chars().any(char::is_whitespace) {
        return Ok(None);
    }
    let Ok(url) = Url::parse(input) else {
        return Ok(None);
    };
    // Keep HTTP proxy share links with authority credentials or a display-name fragment.
    if !matches!(url.scheme(), "http" | "https")
        || (url.path() == "/"
            && (url.query().is_none()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query_pairs().any(|(key, _)| {
                    matches!(
                        key.as_ref(),
                        "sni" | "tls" | "insecure" | "allowInsecure" | "skip-cert-verify"
                    )
                })))
    {
        return Ok(None);
    }
    if url.scheme() == "http" && !allow_http()? {
        return Err(Error::Mapping(
            "HTTP subscription URLs require insecure subscriptions to be enabled",
        ));
    }
    let name = url.host_str().ok_or(Error::InvalidLink)?.to_owned();
    Ok(Some(DeepLink::Subscription {
        name,
        url: url.into(),
    }))
}

pub fn parse(input: &str) -> Result<DeepLink> {
    if input.len() > super::MAX_IMPORT_BYTES {
        return Err(Error::TooLarge);
    }
    if let Some((scheme, _)) = input.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https")
            && super::share_links::protocol(&scheme).is_some()
        {
            super::share_links::parse_many(input)?;
            return Ok(DeepLink::Node { link: input.into() });
        }
    }
    let url = Url::parse(input).map_err(|_| Error::InvalidLink)?;
    let action = url.host_str().unwrap_or_default();
    let accepted = match url.scheme() {
        "icedesk" => action == "install-config",
        "iceflow" => matches!(action, "install-config" | "import-config"),
        "clash" => action == "install-config",
        "v2rayn" => action == "install-sub",
        "sing-box" => action == "import-remote-profile",
        "http" | "https" => false,
        _ => false,
    };
    if !accepted {
        return Err(Error::InvalidLink);
    }
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let target = query.get("url").ok_or(Error::InvalidLink)?;
    let remote = Url::parse(target).map_err(|_| Error::InvalidLink)?;
    if remote.scheme() != "https" || remote.host().is_none() {
        return Err(Error::InvalidLink);
    }
    let name = query
        .get("name")
        .map(|name| name.as_ref())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| remote.host_str().unwrap_or("Subscription"));
    let name = name.to_owned();
    Ok(DeepLink::Subscription {
        url: remote.into(),
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_subscription_respects_http_opt_in_and_preserves_proxy_shares() {
        assert!(
            matches!(plain_subscription("https://example.test/feed?token=test", || Ok(false)).unwrap(),
            Some(DeepLink::Subscription { name, .. }) if name == "example.test")
        );
        assert!(plain_subscription("http://example.test/feed", || Ok(false)).is_err());
        assert!(plain_subscription("http://example.test/feed", || Ok(true))
            .unwrap()
            .is_some());
        for share in [
            "https://example.test:8443#Proxy",
            "https://user:pass@example.test:8443?tls=1",
        ] {
            assert!(plain_subscription(share, || Ok(false)).unwrap().is_none());
        }
    }

    #[test]
    fn plain_subscription_obeys_import_size_limit() {
        let oversized = format!(
            "https://example.test/{}",
            "a".repeat(super::super::MAX_IMPORT_BYTES)
        );
        assert!(matches!(
            plain_subscription(&oversized, || Ok(false)),
            Err(Error::TooLarge)
        ));
    }
}
