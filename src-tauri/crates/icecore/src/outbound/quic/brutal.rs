use std::{any::Any, sync::Arc, time::{Duration, Instant}};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};

const SLOTS: usize = 5;
const SENT_HISTORY: usize = 256;
// 100 Gbps ceiling keeps u128/u64 conversions and pacing rates overflow-free.
const MAX_BRUTAL_BYTES_PER_SEC: u64 = 12_500_000_000;

pub(super) struct Factory {
    bytes_per_second: u64,
    minimum: u64,
}

impl Factory {
    pub(super) fn new(mbps: u32, cwnd: Option<u32>) -> Self {
        Self {
            bytes_per_second: u64::from(mbps)
                .saturating_mul(125_000)
                .min(MAX_BRUTAL_BYTES_PER_SEC),
            minimum: u64::from(cwnd.unwrap_or(0)),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Sample {
    second: u64,
    delivered: u64,
    lost: u64,
}

#[derive(Clone)]
struct Brutal {
    factory: Arc<Factory>,
    started: Instant,
    sent: Vec<Option<(u64, Instant)>>,
    samples: [Sample; SLOTS],
    rtt: Duration,
    mtu: u16,
    rate: u64,
    in_flight: u64,
    sent_bytes: u64,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: self.bytes_per_second,
            factory: self,
            started: now,
            sent: vec![None; SENT_HISTORY],
            samples: [Sample::default(); SLOTS],
            rtt: Duration::ZERO,
            mtu: current_mtu,
            in_flight: 0,
            sent_bytes: 0,
        })
    }
}

impl Brutal {
    fn sample(&mut self, now: Instant, delivered: u64, lost: u64) {
        let second = now.saturating_duration_since(self.started).as_secs();
        let slot = &mut self.samples[second as usize % SLOTS];
        if slot.second != second {
            *slot = Sample { second, ..Sample::default() };
        }
        slot.lost = slot.lost.saturating_add(lost);
        slot.delivered = slot.delivered.saturating_add(delivered);
        let (delivered, lost) = self.samples.iter()
            .filter(|slot| second.saturating_sub(slot.second) < SLOTS as u64)
            .fold((0u128, 0u128), |(a, l), slot| {
                (
                    a.saturating_add(u128::from(slot.delivered)),
                    l.saturating_add(u128::from(slot.lost)),
                )
            });
        let total = delivered.saturating_add(lost);
        self.rate = if total < u128::from(self.mtu) * 50 {
            self.factory.bytes_per_second
        } else {
            let denom = delivered.max(total * 4 / 5).max(1);
            let scaled = u128::from(self.factory.bytes_per_second)
                .saturating_mul(total)
                / denom;
            scaled.min(u128::from(MAX_BRUTAL_BYTES_PER_SEC)) as u64
        };
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.sent[last_packet_number as usize % SENT_HISTORY] = Some((last_packet_number, now));
        self.sent_bytes = self.sent_bytes.saturating_add(bytes);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, _: bool, largest: Option<u64>) {
        if let Some(largest) = largest {
            let entry = &mut self.sent[largest as usize % SENT_HISTORY];
            if let Some((_, sent)) = entry.take_if(|entry| entry.0 == largest) {
                let sample = now.saturating_duration_since(sent);
                self.rtt = if self.rtt.is_zero() { sample } else { self.rtt * 7 / 8 + sample / 8 };
            }
        }
        let delivered = self.in_flight.saturating_add(self.sent_bytes).saturating_sub(in_flight);
        self.in_flight = in_flight;
        self.sent_bytes = 0;
        self.sample(now, delivered, 0);
    }

    fn on_congestion_event(&mut self, now: Instant, _: Instant, _: bool, lost: u64) {
        let tracked = self.in_flight.saturating_add(self.sent_bytes).saturating_sub(lost);
        self.in_flight = tracked;
        self.sent_bytes = 0;
        self.sample(now, 0, lost);
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
    }

    fn window(&self) -> u64 {
        if self.rtt.is_zero() {
            return self.initial_window();
        }
        // Quinn paces at 1.25 times window/RTT. Scale the window to the
        // compensated rate used by this controller.
        let scaled = self.rate as f64 * self.rtt.as_secs_f64() / 1.25;
        let window = if scaled.is_finite() && scaled >= 0.0 {
            scaled.min(u64::from(u32::MAX) as f64) as u64
        } else {
            u64::from(u32::MAX)
        };
        window.clamp(self.factory.minimum.max(u64::from(self.mtu) * 4), u64::from(u32::MAX))
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.rate.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> { Box::new(self.clone()) }
    fn initial_window(&self) -> u64 { self.factory.minimum.max(u64::from(self.mtu) * 10) }
    fn into_any(self: Box<Self>) -> Box<dyn Any> { self }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_compensation_is_bounded_and_samples_expire() {
        let start = Instant::now();
        let mut controller = Arc::new(Factory::new(8, Some(20_000))).build(start, 1200);
        assert_eq!(controller.window(), 20_000);
        controller.on_sent(start, 120_000, 1);
        controller.on_congestion_event(start, start, false, 60_000);
        controller.on_end_acks(start + Duration::from_millis(50), 0, false, Some(1));
        assert_eq!(controller.metrics().pacing_rate, Some(10_000_000));
        assert!(controller.window() >= 20_000);
        controller.on_end_acks(start + Duration::from_secs(6), 0, false, None);
        assert_eq!(controller.metrics().pacing_rate, Some(8_000_000));
    }

    #[test]
    fn extreme_bandwidth_and_samples_do_not_overflow() {
        let start = Instant::now();
        let mut controller = Arc::new(Factory::new(u32::MAX, Some(u32::MAX))).build(start, 1200);
        controller.on_sent(start, u64::MAX / 2, 1);
        controller.on_congestion_event(start, start, false, u64::MAX / 2);
        controller.on_end_acks(start + Duration::from_secs(1), 0, false, Some(1));
        assert!(controller.window() <= u64::from(u32::MAX));
        assert!(controller.metrics().pacing_rate.unwrap() <= MAX_BRUTAL_BYTES_PER_SEC * 8);
    }

    #[test]
    fn zero_delivered_and_slot_wrap_stay_bounded() {
        let start = Instant::now();
        let mut controller = Arc::new(Factory::new(100, None)).build(start, 1200);
        for second in 0..20u64 {
            let now = start + Duration::from_secs(second);
            controller.on_sent(now, 100_000, second + 1);
            controller.on_congestion_event(now, now, false, 100_000);
            let pacing = controller.metrics().pacing_rate.unwrap();
            assert!(pacing >= 100 * 1_000_000);
            assert!(pacing <= 100 * 1_250_000);
        }
    }
}
