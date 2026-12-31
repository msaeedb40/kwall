//! Starter eBPF kernel programs for kWALL (XDP stats, TC stats, process exec tracepoint).
//!
//! Build with nightly + `bpf-linker`:
//! `cargo +nightly build --manifest-path crates/kwall-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release`

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, tracepoint, xdp},
    maps::{PerCpuArray, RingBuf},
    programs::{TracePointContext, XdpContext},
};
use kwall_ebpf_events::{EventHeader, EventKind};

#[map]
static KWALL_EVENTS: RingBuf = RingBuf::with_byte_size(16 * 1024 * 1024, 0);

#[map]
static KWALL_PACKET_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(16, 0);

#[xdp]
pub fn kwall_xdp_stats(_ctx: XdpContext) -> u32 {
    if let Some(counter) = KWALL_PACKET_STATS.get_ptr_mut(0) {
        unsafe {
            *counter = (*counter).saturating_add(1);
        }
    }
    xdp_action::XDP_PASS
}

#[tracepoint]
pub fn kwall_sched_process_exec(_ctx: TracePointContext) -> u32 {
    if let Some(mut entry) = KWALL_EVENTS.reserve::<[u8; 32]>(0) {
        let header = EventHeader::new(EventKind::ProcessExec, 0, 0, 0, 0, 0);
        entry.write(header.to_le_bytes());
        entry.submit(0);
    }
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
