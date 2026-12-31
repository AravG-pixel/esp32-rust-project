//! Serial-only capture logger (`esp_println`). Nothing is sent over the air.

use esp_println::println;

use esp_radio::wifi::DisconnectReason;

use crate::capture::CapturedClient;

pub fn format_mac(mac: &[u8; 6]) -> alloc::string::String {
    alloc::format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn ip_text(ip: Option<[u8; 4]>) -> alloc::string::String {
    match ip {
        Some([a, b, c, d]) => alloc::format!("{a}.{b}.{c}.{d}"),
        None => alloc::string::String::from("192.168.4.x (DHCP lease not exposed by esp-radio)"),
    }
}

pub fn log_connected(mac: &[u8; 6], aid: u16, ip: Option<[u8; 4]>) {
    println!(
        "[capture] attacker connected: mac={} aid={} ip={}",
        format_mac(mac),
        aid,
        ip_text(ip)
    );
}

pub fn log_ip_captured(mac: &[u8; 6], ip: [u8; 4]) {
    println!(
        "[capture] attacker ip captured: mac={} ip={}",
        format_mac(mac),
        ip_text(Some(ip))
    );
}

pub fn log_disconnected(mac: &[u8; 6], aid: u16, reason: DisconnectReason) {
    println!(
        "[capture] client disconnected: mac={} aid={} reason={reason:?}",
        format_mac(mac),
        aid
    );
}

pub fn log_summary(clients: &[Option<CapturedClient>]) {
    println!("[capture] captured so far ({}):", clients.len());
    for (i, client) in clients.iter().flatten().enumerate() {
        println!(
            "  {}. mac={} aid={} ip={}",
            i + 1,
            format_mac(&client.mac),
            client.aid,
            ip_text(client.ip)
        );
    }
}
