use std::{
    collections::HashMap,
    io,
    sync::{Arc, RwLock},
};

use super::{frame, ClientStream, WASTE};
use md5::{Digest, Md5};
use rand::Rng;
use tokio::io::{AsyncWriteExt, WriteHalf};

const DEFAULT: &str = concat!(
    "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"
);

struct Scheme {
    md5: String,
    stop: u32,
    records: HashMap<u32, Vec<Rule>>,
}

#[derive(Clone, Copy)]
enum Rule {
    Check,
    Size(u16, u16),
}

impl Scheme {
    fn parse(wire: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut records = HashMap::new();
        for line in std::str::from_utf8(wire).ok()?.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if key == "stop" {
                stop = value.parse().ok();
                continue;
            }
            let Ok(index) = key.parse() else {
                continue;
            };
            let rules: Vec<_> = value
                .split(',')
                .take(32)
                .filter_map(|part| {
                    if part == "c" {
                        return Some(Rule::Check);
                    }
                    let (a, b) = part.split_once('-')?;
                    let (a, b): (u16, u16) = (a.parse().ok()?, b.parse().ok()?);
                    (a != 0 && b != 0).then_some(Rule::Size(a.min(b), a.max(b)))
                })
                .collect();
            records.insert(index, rules);
        }
        Some(Self {
            md5: format!("{:x}", Md5::digest(wire)),
            stop: stop?,
            records,
        })
    }

    fn sizes(&self, packet: u32) -> Vec<Option<usize>> {
        if packet >= self.stop {
            return Vec::new();
        }
        self.records
            .get(&packet)
            .into_iter()
            .flatten()
            .map(|rule| match *rule {
                Rule::Check => None,
                Rule::Size(a, b) if a == b => Some(usize::from(a)),
                Rule::Size(a, b) => Some(usize::from(rand::rng().random_range(a..b))),
            })
            .collect()
    }
}

pub(super) struct Padding(RwLock<Scheme>);

impl Default for Padding {
    fn default() -> Self {
        Self(RwLock::new(Scheme::parse(DEFAULT.as_bytes()).unwrap()))
    }
}

impl Padding {
    pub(super) fn configured(lines: &[String]) -> crate::error::Result<Self> {
        if lines.is_empty() {
            return Ok(Self::default());
        }
        Scheme::parse(lines.join("\n").as_bytes())
            .map(|scheme| Self(RwLock::new(scheme)))
            .ok_or_else(|| crate::error::CoreError::InvalidConfig("invalid AnyTLS padding scheme".into()))
    }

    pub(super) fn update(&self, wire: &[u8]) {
        if let Some(scheme) = Scheme::parse(wire) {
            *self.0.write().unwrap() = scheme;
        }
    }

    pub(super) fn md5(&self) -> String {
        self.0.read().unwrap().md5.clone()
    }

    pub(super) fn auth_len(&self) -> usize {
        self.0
            .read()
            .unwrap()
            .sizes(0)
            .into_iter()
            .flatten()
            .next()
            .unwrap_or(0)
    }
}

pub(super) struct PaddedWriter {
    io: WriteHalf<ClientStream>,
    padding: Arc<Padding>,
    packet: u32,
    clean: bool,
}

impl PaddedWriter {
    pub(super) fn new(io: WriteHalf<ClientStream>, padding: Arc<Padding>) -> Self {
        Self {
            io,
            padding,
            packet: 1,
            clean: true,
        }
    }

    pub(super) fn is_clean(&self) -> bool {
        self.clean
    }

    pub(super) async fn send(&mut self, mut data: &[u8]) -> io::Result<()> {
        if !self.clean {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.clean = false;
        let sizes = self.padding.0.read().unwrap().sizes(self.packet);
        self.packet = self.packet.saturating_add(1);
        for size in sizes {
            let Some(size) = size else {
                if data.is_empty() {
                    break;
                }
                continue;
            };
            if data.len() > size {
                self.write_record(&data[..size]).await?;
                data = &data[size..];
            } else {
                let padding = if data.is_empty() {
                    size
                } else {
                    size.saturating_sub(data.len() + 7)
                };
                if padding > 0 {
                    let mut record = Vec::with_capacity(data.len() + 7 + padding);
                    record.extend_from_slice(data);
                    frame(&mut record, WASTE, 0, &vec![0; padding]);
                    self.write_record(&record).await?;
                } else {
                    self.write_record(data).await?;
                }
                data = &[];
            }
        }
        if !data.is_empty() {
            self.write_record(data).await?;
        }
        self.clean = true;
        Ok(())
    }

    async fn write_record(&mut self, data: &[u8]) -> io::Result<()> {
        self.io.write_all(data).await?;
        self.io.flush().await
    }
}
