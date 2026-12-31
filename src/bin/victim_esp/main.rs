#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

mod ap;
mod capture;
mod log;

use embassy_executor::Spawner;
use esp_hal::clock::CpuClock;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::wifi::WifiController;
use esp_println::println;
use {esp_backtrace as _, esp_println as _};

extern crate alloc;

static WIFI_CONTROLLER: static_cell::StaticCell<WifiController<'static>> =
    static_cell::StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 60000);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    let mut wifi_controller =
        WifiController::new(peripherals.WIFI, Default::default()).expect("Wi-Fi init failed");

    // The trap: fake "oneplus nord 3" hotspot. WEP -> WPA -> Open fallback.
    let auth = ap::start_honeypot(&mut wifi_controller).expect("failed to start honeypot AP");
    println!("[victim_esp] honeypot live with auth={}", auth.name());

    let controller: &'static WifiController<'static> = WIFI_CONTROLLER.init(wifi_controller);
    spawner.spawn(
        capture::capture_task(controller).expect("failed to create capture task token"),
    );

    println!("[victim_esp] waiting for attackers to connect (serial log only)...");
    loop {
        embassy_time::Timer::after(embassy_time::Duration::from_secs(60)).await;
    }
}
