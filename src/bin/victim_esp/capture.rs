//! Client tracking: record every station that associates with the honeypot.
//!
//! IP capture limitation: `esp-radio` (beta) exposes AP station events (MAC +
//! AID) but no DHCP-lease / netif API, and its `sys` bindings are crate-private.
//! The ESP-IDF DHCP server on the soft-AP hands out 192.168.4.x leases, but the
//! lease table cannot be read through this stack — so `ip` stays `None` and the
//! log says so instead of inventing an address. The MAC + AID are the real,
//! captured identifiers; passive sniffers (airmon/airodump listeners) that never
//! associate are inherently invisible to an AP and cannot be logged.

use embassy_time::{Duration, Timer};
use esp_radio::wifi::{WifiController, ap::EventInfo};
use esp_println::println;

use crate::log;

#[derive(Clone, Copy, Debug)]
pub struct CapturedClient {
    pub mac: [u8; 6],
    pub aid: u16,
    /// Always `None` for now — see module docs (no DHCP lease API in esp-radio).
    pub ip: Option<[u8; 4]>,
}

const MAX_CAPTURED: usize = 16;

#[embassy_executor::task]
pub async fn capture_task(controller: &'static WifiController<'static>) {
    let mut clients: [Option<CapturedClient>; MAX_CAPTURED] = [None; MAX_CAPTURED];
    let mut count = 0usize;

    loop {
        match controller.wait_for_access_point_connected_event_async().await {
            Ok(EventInfo::Connected(info)) => {
                let already = clients[..count].iter().flatten().any(|c| c.mac == info.mac);
                if !already && count < MAX_CAPTURED {
                    clients[count] = Some(CapturedClient {
                        mac: info.mac,
                        aid: info.aid,
                        ip: None,
                    });
                    count += 1;
                }
                log::log_connected(&info.mac, info.aid, None);
                log::log_summary(&clients[..count]);
            }
            Ok(EventInfo::Disconnected(info)) => {
                log::log_disconnected(&info.mac, info.aid, info.reason);
            }
            Err(e) => {
                println!("[victim_esp] AP event wait failed ({e:?}), retrying in 1s");
                Timer::after(Duration::from_secs(1)).await;
            }
        }
    }
}
