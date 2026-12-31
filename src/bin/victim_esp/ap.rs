//! The trap: a soft-AP masquerading as a phone hotspot.
//!
//! Security note: `esp-radio` 1.0.0-beta.1 explicitly rejects WEP in AP mode
//! (`AccessPointConfig::validate` returns `WifiError::Unsupported`), and WEP has
//! no handshake to capture anyway. So we try WEP first (as requested), then
//! fall back to WPA (WPA1) — the weakest AP auth this stack supports, whose
//! 4-way handshake is exactly what tools like airodump-ng capture — and
//! finally to an open AP so the demo never dead-ends. (WPA/WPA2 mixed mode
//! was tried and rejected joins with this driver, so WPA1 it is.)

use esp_radio::wifi::{
    AuthenticationMethodConfig, Config, WifiController, WifiError, ap::AccessPointConfig,
};
use esp_println::println;

pub const SSID: &str = "oneplus nord 3";
pub const CHANNEL: u8 = 6;
/// Deliberately weak keys: this AP is bait, not infrastructure.
const WEP_KEY: &str = "12345"; // 5 ASCII chars = 40-bit WEP key
const WPA_PASSWORD: &str = "12345678"; // minimum-length WPA passphrase

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveAuth {
    Wep,
    Wpa,
    Open,
}

impl ActiveAuth {
    pub fn name(self) -> &'static str {
        match self {
            ActiveAuth::Wep => "WEP (WAP1)",
            ActiveAuth::Wpa => "WPA (WPA1 fallback)",
            ActiveAuth::Open => "OPEN (last-resort fallback)",
        }
    }
}

fn ap_config(authentication: AuthenticationMethodConfig) -> Result<AccessPointConfig, WifiError> {
    Ok(AccessPointConfig::default()
        .with_ssid(SSID.try_into()?)
        .with_channel(CHANNEL)
        .with_authentication(authentication))
}

/// Start the honeypot AP, walking the fallback chain WEP -> WPA -> Open.
/// Returns which auth mode actually went live.
#[allow(
    clippy::large_stack_frames,
    reason = "esp_radio::wifi::Config is a ~3KB enum; this runs once at startup on the main task stack"
)]
pub fn start_honeypot(controller: &mut WifiController<'static>) -> Result<ActiveAuth, WifiError> {
    let attempts: [(ActiveAuth, AuthenticationMethodConfig); 3] = [
        (
            ActiveAuth::Wep,
            AuthenticationMethodConfig::Wep(WEP_KEY.try_into()?),
        ),
        (
            ActiveAuth::Wpa,
            AuthenticationMethodConfig::Wpa(WPA_PASSWORD.try_into()?),
        ),
        (ActiveAuth::Open, AuthenticationMethodConfig::Open),
    ];

    let mut last_err = WifiError::Other;
    for (mode, auth) in attempts {
        match controller.set_config(&Config::AccessPoint(ap_config(auth)?)) {
            Ok(()) => {
                println!(
                    "[victim_esp] AP up: SSID={SSID:?} channel={CHANNEL} auth={}",
                    mode.name()
                );
                return Ok(mode);
            }
            Err(e) => {
                println!(
                    "[victim_esp] auth {} rejected ({e:?}), trying next fallback",
                    mode.name()
                );
                last_err = e;
            }
        }
    }
    Err(last_err)
}
