

#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_futures::join::join3;
use embassy_time::{Duration, Timer};
use esp_csi_rs::logging::logging::{LogMode, init_logger};
use esp_csi_rs::{
    CsiConfig, CsiNode, CsiNodeClient, MeasurementSetup, NodeHardware, WifiSnifferConfig, log_ln,
    wire::MAX_CSI_BYTES,
};
#[cfg(feature = "statistics")]
use esp_csi_rs::{get_dropped_packets_rx, get_pps_rx, get_total_rx_packets};
use esp_hal::clock::CpuClock;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::wifi::WifiController;
use {esp_backtrace as _, esp_println as _};

extern crate alloc;

// ── Knobs ───────────────────────────────────────────────────────────────────────────────────────

const CHANNEL: u8 = 11;

/// Mean absolute sample difference above which the channel counts as disturbed,
/// in raw I/Q units. Calibrate on a quiet channel: watch the jitter floor of an
/// empty room first, then set this comfortably above it.
const JITTER_THRESHOLD: u64 = 10;

#[allow(dead_code, reason = "selected by the `MEASURE` const")]
#[derive(PartialEq, Eq)]
enum Measure {
    /// RX rate, totals and the sequence-gap drop count.
    Throughput,
    /// Heap-free, sampled once a second.
    Heap,
    /// Quiet — for runs where the instrument is external.
    Quiet,
}
const MEASURE: Measure = Measure::Throughput;

/// The output format under test. See the module docs — this is a measured variable.
const LOG_MODE: LogMode = LogMode::Text;

// ────────────────────────────────────────────────────────────────────────────────────────────────

static WIFI_CONTROLLER: static_cell::StaticCell<WifiController<'static>> =
    static_cell::StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();


/// Mean absolute per-sample difference between a capture and the reference.
/// Zero for an unchanged channel, larger as something moves through it.
fn csi_jitter(present: &[i8], reference: &[i8]) -> u64 {
    let n = present.len().min(reference.len());
    if n == 0 {
        return 0;
    }
    let total: u64 = present
        .iter()
        .zip(reference)
        .map(|(p, r)| (*p as i16 - *r as i16).unsigned_abs() as u64)
        .sum();
    total / n as u64
}

/// Drains CSI packets while the node is running.
///
/// Takes a reference to the node's CSI client handle: `CsiNode::run` owns the
/// node, and the client is the only way to observe its CSI state from the
/// outside. `next_csi_packet` parks until the WiFi callback enqueues a packet,
/// so this task can be as slow as it likes without delaying the WiFi hot path.
/// There is a single consumer slot, so run exactly one drainer per node.
///
/// Each capture is compared against a reference capture; the mean absolute
/// sample difference is the *jitter*. Above [`JITTER_THRESHOLD`] something is
/// moving through the channel (or an object is present that wasn't when the
/// reference was taken).
async fn csi_drainer(client: &mut CsiNodeClient) {
    // The channel fingerprint the jitter is measured against.
    let mut reference = [0i8; MAX_CSI_BYTES];
    let mut reference_len = 0usize;
    let mut moving = false;

    loop {
        let packet = client.next_csi_packet().await;
        let present = packet.csi_data();

        // Seed (or re-seed) the reference on the first capture and whenever the
        // buffer layout changes, e.g. a different PPDU format or transmitter.
        if reference_len == 0 || present.len() != reference_len {
            let n = present.len().min(MAX_CSI_BYTES);
            reference[..n].copy_from_slice(&present[..n]);
            reference_len = n;
            moving = false;
            log_ln!("reference captured: {} bytes", n);
            if n == 0 {
                continue;
            }
        }

        // jitter = mean |present - reference| over the interleaved I/Q samples.
        let jitter = csi_jitter(present, &reference[..reference_len]);

        match (jitter > JITTER_THRESHOLD, moving) {
            (true, false) => {
                moving = true;
                log_ln!("motion detected: jitter {} > {}", jitter, JITTER_THRESHOLD);
            }
            (false, true) => {
                moving = false;
                log_ln!("channel still again: jitter {}", jitter);
            }
            _ => {}
        }

        // While still, let the reference follow slow channel drift; while
        // moving, freeze it so the excursion stays detectable.
        if !moving {
            for (r, p) in reference[..reference_len].iter_mut().zip(present) {
                *r = (*r as i16 + (*p as i16 - *r as i16) / 8) as i8;
            }
        }
    }
}

async fn report_task() {
    #[cfg(feature = "statistics")]
    let mut last_rx_total = get_total_rx_packets();
    loop {
        Timer::after_secs(1).await;
        match MEASURE {
            Measure::Throughput => {
                #[cfg(feature = "statistics")]
                {
                    let rx_total = get_total_rx_packets();
                    log_ln!(
                        "RX: {}, RX PPS: {}, dropped: {}",
                        rx_total.saturating_sub(last_rx_total),
                        get_pps_rx(),
                        get_dropped_packets_rx(),
                    );
                    last_rx_total = rx_total;
                }
                #[cfg(not(feature = "statistics"))]
                log_ln!("RX stats unavailable: build with --features statistics");
            }
            Measure::Heap => log_ln!("heap free: {}", esp_alloc::HEAP.free()),
            Measure::Quiet => {}
        }
    }
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);
    init_logger(spawner, LOG_MODE);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 60000);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    let config_radio = esp_radio::wifi::ControllerConfig::default();
    let wifi_controller = esp_radio::wifi::WifiController::new(peripherals.WIFI, config_radio)
        .expect("Failed to initialize Wi-Fi controller");
    let controller = WIFI_CONTROLLER.init(wifi_controller);

    log_ln!("Sniffer bench — channel {}", CHANNEL);

    let mut node_handle = CsiNodeClient::new();
    let csi_hardware = NodeHardware::new(controller);
    let mut node = CsiNode::sniffer(
        WifiSnifferConfig::default().with_channel(CHANNEL),
        MeasurementSetup::new().acquisition(CsiConfig::default()),
        csi_hardware,
    );
    // Deliberately no `set_protocol`: on the C5 the broadcast PHY is not forced, so frames can be
    // legacy/11g, and pinning N here would filter out exactly what a sniffer is meant to overhear.
    let _ = &mut node;

    join3(node.run(), csi_drainer(&mut node_handle), report_task()).await;

    loop {
        log_ln!("bench stopped");
        Timer::after(Duration::from_secs(5)).await;
    }
}