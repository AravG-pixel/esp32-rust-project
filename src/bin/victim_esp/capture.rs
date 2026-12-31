//! Client tracking: record every station that associates with the honeypot.
//!
//! IP capture: this task records MAC + AID from AP station events. The IP
//! side lives in `net.rs` — our own DHCP server hands out 192.168.4.x leases
//! and logs `mac -> ip` when it ACKs a request (`log_ip_captured`), since
//! `esp-radio` exposes no DHCP-lease API. The `ip` field here therefore stays
//! `None`; see the DHCP log line for the captured address. Passive sniffers
//! (airmon/airodump listeners) that never associate are inherently invisible
//! to an AP and cannot be logged.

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
