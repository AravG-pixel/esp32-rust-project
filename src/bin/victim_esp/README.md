# victim_esp

A small ESP32 honeypot I built for a hackathon. It pretends to be a phone hotspot called "oneplus nord 3" and sits there waiting for someone to connect. Whenever a device joins, it prints the MAC address to the serial monitor, so you can see exactly who took the bait.

Honest limitation: esp-radio rejects WEP in AP mode, so it falls back to WPA, and the DHCP lease table isn't exposed yet — IPs show as 192.168.4.x for now.

Build and run (with the board plugged in):

```bash
source ~/export-esp.sh
cargo run --bin victim-esp
```

Then scan for the network and join it from any phone to test the trap.
