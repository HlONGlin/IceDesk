use std::net::{Ipv4Addr, SocketAddr};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

use crate::{
    config::InboundAuth,
    error::{CoreError, Result},
    types::TargetAddr,
};

use super::{socks5::domain_target, Client, Request};

pub(super) async fn handshake(
    client: &mut Client,
    auth: Option<&InboundAuth>,
) -> Result<(TargetAddr, Request)> {
    match read_request(client, auth).await {
        Ok(target) => Ok((target, Request::Socks4)),
        Err(error) => {
            reply(client, false).await?;
            Err(error)
        }
    }
}

async fn read_request(client: &mut Client, auth: Option<&InboundAuth>) -> Result<TargetAddr> {
    let mut request = [0; 8];
    client.read_exact(&mut request).await?;
    let [version, command, hi, lo, a, b, c, d] = request;
    let port = u16::from_be_bytes([hi, lo]);
    if version != 4 || port == 0 {
        return Err(CoreError::Protocol("invalid SOCKS4 request".into()));
    }
    if auth.is_some() {
        return Err(CoreError::AuthFailed);
    }
    if command != 1 {
        return Err(CoreError::Unsupported(format!("SOCKS4 command {command}")));
    }

    let mut field = Vec::new();
    read_field(client, &mut field).await?; // USERID
    if [a, b, c] != [0, 0, 0] || d == 0 {
        return Ok(TargetAddr::Ip(SocketAddr::new(
            Ipv4Addr::new(a, b, c, d).into(),
            port,
        )));
    }
    field.clear();
    read_field(client, &mut field).await?;
    domain_target(&field[..field.len() - 1], port)
        .ok_or_else(|| CoreError::InvalidAddress("invalid SOCKS4a domain".into()))
}

async fn read_field(client: &mut Client, field: &mut Vec<u8>) -> Result<()> {
    // Include the terminator in the limit, and leave any early application data buffered.
    client.reader_mut().take(256).read_until(0, field).await?;
    if field.last() != Some(&0) {
        return Err(CoreError::Protocol("invalid SOCKS4 field length".into()));
    }
    Ok(())
}

pub(super) async fn reply(client: &mut Client, success: bool) -> Result<()> {
    let code = if success { 0x5a } else { 0x5b };
    client.write_all(&[0, code, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}
