use std::{
    ops::{Deref, DerefMut},
    sync::Mutex,
};

const BLOCK_SIZE: usize = 2048;
const IDLE_LIMIT: usize = 512;

#[derive(Default)]
struct Pool(Mutex<Vec<Vec<u8>>>);

static PACKETS: Pool = Pool(Mutex::new(Vec::new()));

pub(super) struct Packet {
    data: Vec<u8>,
    length: usize,
    pool: &'static Pool,
}

impl Packet {
    pub(super) fn sized(length: usize) -> Self {
        let mut packet = PACKETS.rent(length);
        // Some packet emitters leave reserved bits untouched.
        packet.fill(0);
        packet
    }

    pub(super) fn copy_from(bytes: &[u8]) -> Self {
        let mut packet = PACKETS.rent(bytes.len());
        packet.copy_from_slice(bytes);
        packet
    }
}

impl Pool {
    fn rent(&'static self, length: usize) -> Packet {
        let data = if length <= BLOCK_SIZE {
            let idle = self.0.lock().unwrap().pop();
            idle.unwrap_or_else(|| vec![0; BLOCK_SIZE])
        } else {
            vec![0; length]
        };
        Packet {
            data,
            length,
            pool: self,
        }
    }
}

impl Deref for Packet {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data[..self.length]
    }
}

impl DerefMut for Packet {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.data[..self.length]
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        if self.data.capacity() == BLOCK_SIZE {
            let mut idle = self.pool.0.lock().unwrap();
            if idle.len() < IDLE_LIMIT {
                idle.push(std::mem::take(&mut self.data));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_packets_and_bounds_idle_storage() {
        static POOL: Pool = Pool(Mutex::new(Vec::new()));
        let mut packet = POOL.rent(1500);
        let address = packet.as_ptr();
        packet.fill(0xff);
        drop(packet);
        let reused = POOL.rent(BLOCK_SIZE);
        assert_eq!(reused.as_ptr(), address);
        assert_eq!(reused[1499], 0xff);
        let packets: Vec<_> = (0..IDLE_LIMIT).map(|_| POOL.rent(1280)).collect();
        drop(reused);
        drop(packets);
        assert_eq!(POOL.0.lock().unwrap().len(), IDLE_LIMIT);
        let jumbo = POOL.rent(9000);
        assert_eq!(jumbo.len(), 9000);
        drop(jumbo);
        assert_eq!(POOL.0.lock().unwrap().len(), IDLE_LIMIT);
    }

    #[test]
    fn a_full_writer_queue_returns_the_dropped_packet_to_the_pool() {
        static POOL: Pool = Pool(Mutex::new(Vec::new()));
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        assert!(tx.try_send(POOL.rent(1500)).is_ok());
        let rejected = POOL.rent(1500);
        let address = rejected.as_ptr();
        assert!(matches!(
            tx.try_send(rejected),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));
        assert_eq!(POOL.rent(1500).as_ptr(), address);
        drop(rx);
        assert_eq!(POOL.0.lock().unwrap().len(), 2);
    }
}
