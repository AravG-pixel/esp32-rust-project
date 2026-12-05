
#![no_std]
#![no_main]

use esp_hal::{
    gpio::DriveMode,
    ledc::{
        channel::{self, ChannelIFace},
        timer::{self, LSClockSource, TimerIFace},
        Ledc,
        LowSpeed,
        LSGlobalClkSource,
    },
    main,
    time::Rate,
};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

esp_bootloader_esp_idf::esp_app_desc!();

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(
        esp_hal::Config::default()
    );

    // GPIO2 as LED output
    let led = peripherals.GPIO2;

    // Initialize LEDC
    let mut ledc = Ledc::new(peripherals.LEDC);

    ledc.set_global_slow_clock(
        LSGlobalClkSource::APBClk
    );

    // Timer configuration
    let mut timer0 =
        ledc.timer::<LowSpeed>(timer::Number::Timer0);

    timer0.configure(
        timer::config::Config {
            duty: timer::config::Duty::Duty5Bit,
            clock_source: LSClockSource::APBClk,
            frequency: Rate::from_khz(24),
        }
    ).unwrap();

    // Channel configuration
    let mut channel0 =
        ledc.channel(channel::Number::Channel0, led);

    channel0.configure(
        channel::config::Config {
            timer: &timer0,
            duty_pct: 0,
            drive_mode: DriveMode::PushPull,
        }
    ).unwrap();

    // Breathing LED
    loop {
        channel0.start_duty_fade(0, 100, 1000).unwrap();

        while channel0.is_duty_fade_running() {}

        channel0.start_duty_fade(100, 0, 1000).unwrap();

        while channel0.is_duty_fade_running() {}
    }
}
