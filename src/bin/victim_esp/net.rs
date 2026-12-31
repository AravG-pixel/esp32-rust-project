//! IP stack: embassy-net on the AP interface + a minimal DHCP server.
//!
//! The stack gives the AP a static address (192.168.4.1/24). `embassy-net`'s
//! dhcpv4 feature is client-only, so this file runs a tiny DHCP server on a
//! UDP socket bound to port 67: DISCOVER -> OFFER, REQUEST -> ACK. When we
//! ACK, we know the client's MAC (chaddr) and the IP we just handed out —
//! that pair is the captured attacker IP, logged to serial.

use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config, IpAddress, IpEndpoint, Ipv4Address, Ipv4Cidr, StaticConfigV4};
use esp_println::println;

use crate::log;

pub const AP_IP: Ipv4Address = Ipv4Address::new(192, 168, 4, 1);
const FIRST_HOST_OCTET: u8 = 2;
const LAST_HOST_OCTET: u8 = 254;
const MAX_LEASES: usize = 16;

type Mac = [u8; 6];
type LeaseTable = [Option<(Mac, [u8; 4])>; MAX_LEASES];

fn lease_for(table: &LeaseTable, mac: &Mac, next_octet: &mut u8) -> Option<[u8; 4]> {
    for entry in table.iter().flatten() {
        if &entry.0 == mac {
            return Some(entry.1);
        }
    }
    if *next_octet > LAST_HOST_OCTET {
        return None;
    }
    let ip = [192, 168, 4, *next_octet];
    *next_octet += 1;
    Some(ip)
}

fn store_lease(table: &mut LeaseTable, mac: Mac, ip: [u8; 4]) {
    for entry in table.iter_mut() {
        match entry {
            Some((m, i)) if *m == mac => {
                *i = ip;
                return;
            }
            None => {
                *entry = Some((mac, ip));
                return;
            }
            _ => {}
        }
    }
}

/// DHCP message type from option 53, and requested IP from option 50.
fn parse_options(pkt: &[u8]) -> (Option<u8>, Option<[u8; 4]>) {
    let (mut msg_type, mut requested) = (None, None);
    let mut i = 240;
    while i + 2 <= pkt.len() {
        match pkt[i] {
            0 => i += 1, // pad
            255 => break, // end
            code => {
                let len = pkt[i + 1] as usize;
                if i + 2 + len > pkt.len() {
                    break;
                }
                let value = &pkt[i + 2..i + 2 + len];
                if code == 53 && len == 1 {
                    msg_type = Some(value[0]);
                } else if code == 50 && len == 4 {
                    requested = Some([value[0], value[1], value[2], value[3]]);
                }
                i += 2 + len;
            }
        }
    }
    (msg_type, requested)
}

fn build_reply(req: &[u8], msg_type: u8, yiaddr: [u8; 4]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; 300];
    out[0] = 2; // BOOTREPLY
    out[1] = 1; // Ethernet
    out[2] = 6; // MAC length
    out[4..8].copy_from_slice(&req[4..8]); // xid
    out[16..20].copy_from_slice(&yiaddr);
    out[20..24].copy_from_slice(&[192, 168, 4, 1]); // siaddr (server)
    out[28..44].copy_from_slice(&req[28..44]); // chaddr
    out[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie

    let mut o = 240;
    let mut opt = |out: &mut [u8], code: u8, value: &[u8]| {
        out[o] = code;
        out[o + 1] = value.len() as u8;
        out[o + 2..o + 2 + value.len()].copy_from_slice(value);
        o += 2 + value.len();
    };
    opt(&mut out, 53, &[msg_type]);
    opt(&mut out, 54, &[192, 168, 4, 1]); // server identifier
    opt(&mut out, 51, &3600u32.to_be_bytes()); // lease time (s)
    opt(&mut out, 1, &[255, 255, 255, 0]); // subnet mask
    opt(&mut out, 3, &[192, 168, 4, 1]); // router
    opt(&mut out, 28, &[192, 168, 4, 255]); // broadcast address
    out[o] = 255; // end
    out
}

#[embassy_executor::task]
pub async fn net_task(
    mut runner: embassy_net::Runner<'static, esp_radio::wifi::Interface>,
) -> ! {
    runner.run().await
}

#[allow(
    clippy::large_stack_frames,
    reason = "embassy task futures live in the executor pool, not on the call stack; socket buffers are heap-allocated"
)]
#[embassy_executor::task]
pub async fn dhcp_task(stack: embassy_net::Stack<'static>) {
    // Socket buffers live on the heap (leaked once) to keep the task frame small.
    let rx_meta: &'static mut [PacketMetadata] = alloc::vec![PacketMetadata::EMPTY; 4].leak();
    let rx_buf: &'static mut [u8] = alloc::vec![0u8; 576].leak();
    let tx_meta: &'static mut [PacketMetadata] = alloc::vec![PacketMetadata::EMPTY; 4].leak();
    let tx_buf: &'static mut [u8] = alloc::vec![0u8; 576].leak();

    let mut socket = UdpSocket::new(
        stack,
        &mut *rx_meta,
        &mut *rx_buf,
        &mut *tx_meta,
        &mut *tx_buf,
    );
    if socket.bind(67).is_err() {
        println!("[victim_esp] DHCP: failed to bind UDP/67");
        return;
    }
    println!("[victim_esp] DHCP server up on {AP_IP}");

    let mut leases: LeaseTable = [None; MAX_LEASES];
    let mut next_octet = FIRST_HOST_OCTET;
    let mut buf = alloc::vec![0u8; 576];

    loop {
        let (n, _meta) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                println!("[victim_esp] DHCP recv error ({e:?})");
                continue;
            }
        };
        let pkt = &buf[..n];
        // BOOTP header (236) + magic cookie (4) minimum; op must be a request.
        if n < 240 || pkt[0] != 1 || pkt[236..240] != [99, 130, 83, 99] {
            continue;
        }
        let mac: Mac = pkt[28..34].try_into().unwrap();
        let (msg_type, requested) = parse_options(pkt);
        let reply_type = match msg_type {
            Some(1) => 2, // DISCOVER -> OFFER
            Some(3) => 5, // REQUEST -> ACK
            _ => continue,
        };
        let ip = match requested {
            Some(ip) if ip[..3] == [192, 168, 4] && (2..=LAST_HOST_OCTET).contains(&ip[3]) => ip,
            _ => match lease_for(&leases, &mac, &mut next_octet) {
                Some(ip) => ip,
                None => continue, // pool exhausted
            },
        };
        store_lease(&mut leases, mac, ip);

        let reply = build_reply(pkt, reply_type, ip);
        let dest = IpEndpoint::new(IpAddress::v4(255, 255, 255, 255), 68);
        if socket.send_to(&reply, dest).await.is_ok() && reply_type == 5 {
            log::log_ip_captured(&mac, ip);
        }
    }
}

/// Build the embassy-net stack on the AP interface.
#[allow(
    clippy::large_stack_frames,
    reason = "embassy_net::new and Config/StackResources are multi-KB values; this runs once at startup"
)]
pub fn init_stack(
    device: esp_radio::wifi::Interface,
    mac: [u8; 6],
) -> (
    embassy_net::Stack<'static>,
    embassy_net::Runner<'static, esp_radio::wifi::Interface>,
) {
    static RESOURCES: static_cell::StaticCell<embassy_net::StackResources<3>> =
        static_cell::StaticCell::new();
    let seed = u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0xA5, 0x5A]);
    let resources = RESOURCES.init(embassy_net::StackResources::new());
    embassy_net::new(device, stack_config(), resources, seed)
}

pub fn stack_config() -> Config {
    Config::ipv4_static(StaticConfigV4 {
        address: Ipv4Cidr::new(AP_IP, 24),
        gateway: Some(AP_IP),
        dns_servers: Default::default(),
    })
}
