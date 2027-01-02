//! Starter eBPF kernel programs for kWALL:
//! - XDP packet stats (`kwall_xdp_stats`, counter index 0)
//! - TC traffic stats (`kwall_tc_stats`, counter index 1)
//! - Process execution tracepoint (`kwall_sched_process_exec`)
//! - Kernel probe hook (`kwall_kprobe_hook`)
//!
//! Build with nightly + `bpf-linker`:
//! `cargo +nightly build --manifest-path crates/kwall-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release`

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_OK},
    macros::{classifier, kprobe, map, tracepoint, xdp},
    maps::{PerCpuArray, RingBuf},
    programs::{ProbeContext, TcContext, TracePointContext, XdpContext},
};
use kwall_ebpf_events::{EventHeader, EventKind};

const STAT_XDP_PACKETS: u32 = 0;
const STAT_TC_PACKETS: u32 = 1;

#[map]
static KWALL_EVENTS: RingBuf = RingBuf::with_byte_size(16 * 1024 * 1024, 0);

#[map]
static KWALL_PACKET_STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(16, 0);

#[inline(always)]
fn bump_stat(index: u32) {
    if let Some(counter) = KWALL_PACKET_STATS.get_ptr_mut(index) {
        unsafe {
            *counter = (*counter).saturating_add(1);
        }
    }
}

#[inline(always)]
fn emit_header(kind: EventKind) {
    if let Some(mut entry) = KWALL_EVENTS.reserve::<[u8; 32]>(0) {
        let header = EventHeader::new(kind, 0, 0, 0, 0, 0);
        entry.write(header.to_le_bytes());
        entry.submit(0);
    }
}

#[xdp]
pub fn kwall_xdp_stats(_ctx: XdpContext) -> u32 {
    bump_stat(STAT_XDP_PACKETS);
    xdp_action::XDP_PASS
}

#[classifier]
pub fn kwall_tc_stats(_ctx: TcContext) -> i32 {
    bump_stat(STAT_TC_PACKETS);
    TC_ACT_OK
}

#[tracepoint]
pub fn kwall_sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit_header(EventKind::ProcessExec);
    0
}

#[kprobe]
pub fn kwall_kprobe_hook(_ctx: ProbeContext) -> u32 {
    emit_header(EventKind::KernelProbe);
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
