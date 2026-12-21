#![no_std]
#![no_main]

use core::panic::PanicInfo;

use esp_radio::wifi::WifiController;

 use esp_radio::wifi::csi::WifiCsiInfo;
 use esp_radio::wifi::csi::CsiConfig;

use core::sync::atomic::{AtomicU32, Ordering};

use esp_hal::{
    main,
    ram,
    peripherals::WIFI,
    timer::timg::TimerGroup,
};

use esp_radio::wifi::{
    AuthenticationMethodConfig,
    Config,
    sta::StationConfig,
};


static CSI_PACKET_COUNT: AtomicU32 = AtomicU32::new(0);
static CSI_LAST_RSSI: AtomicU32 = AtomicU32::new(0);
static CSI_LAST_SUBCARRIERS: AtomicU32 = AtomicU32::new(0);
static CSI_LAST_AVG_POWER: AtomicU32 = AtomicU32::new(0);




#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default());

    init_heap();

    let timg0 = TimerGroup::new(peripherals.TIMG0);

    esp_rtos::start(
        timg0.timer0,
        peripherals.FROM_CPU_INTR0,
    );

    let mut wifi = init_wifi(peripherals.WIFI);

    configure_csi(&mut wifi);

    loop {
        core::hint::spin_loop();
    }
    let mut wifi = init_wifi(peripherals.WIFI);

configure_wifi(&mut wifi);
configure_csi(&mut wifi);
}

fn init_heap() {
    esp_alloc::heap_allocator!(#[ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 36 * 1024);
}

fn init_wifi(wifi: WIFI<'static>) -> WifiController<'static> {
    WifiController::new(wifi, Default::default())
        .expect("Wi-Fi initialization failed")
}
fn configure_csi(wifi: &mut WifiController<'static>) {
    let config = CsiConfig::default();

    wifi.set_csi(config, process_csi)
        .expect("CSI initialization failed");
}
fn process_csi(info: WifiCsiInfo<'_>) {
    let samples = info.buf();

    if samples.len() < 2 {
        return;
    }

    CSI_PACKET_COUNT.fetch_add(1, Ordering::Relaxed);

    CSI_LAST_RSSI.store(
        info.rssi() as i32 as u32,
        Ordering::Relaxed,
    );

    CSI_LAST_SUBCARRIERS.store(
        (samples.len() / 2) as u32,
        Ordering::Relaxed,
    );
}

//put your info in this instead of YOUR_WIFI_NAME and YOUR_WIFI_PASSWORD
fn configure_wifi(wifi: &mut WifiController<'_>) {
    let config = Config::Station(
        StationConfig::default()
            .with_ssid("YOUR_WIFI_NAME".try_into().unwrap())
            .with_authentication(
                AuthenticationMethodConfig::Wpa2Personal(
                    "YOUR_WIFI_PASSWORD".try_into().unwrap(),
                ),
            ),
    );

    wifi.set_config(&config)
        .expect("Station configuration failed");
}
