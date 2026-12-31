use crate::metrics::HostMetricsSnapshot;

/// Render a [`HostMetricsSnapshot`] in Prometheus text exposition format.
pub fn render_prometheus(snap: &HostMetricsSnapshot) -> String {
    format!(
        "# TYPE kwall_cpu_utilization_pct gauge\n\
         kwall_cpu_utilization_pct {}\n\
         # TYPE kwall_cpu_system_pct gauge\n\
         kwall_cpu_system_pct {}\n\
         # TYPE kwall_memory_used_bytes gauge\n\
         kwall_memory_used_bytes {}\n\
         # TYPE kwall_memory_total_bytes gauge\n\
         kwall_memory_total_bytes {}\n\
         # TYPE kwall_network_rx_packets_total counter\n\
         kwall_network_rx_packets_total {}\n\
         # TYPE kwall_network_tx_packets_total counter\n\
         kwall_network_tx_packets_total {}\n\
         # TYPE kwall_network_drops_total counter\n\
         kwall_network_drops_total {}\n\
         # TYPE kwall_tcp_retransmissions_total counter\n\
         kwall_tcp_retransmissions_total {}\n\
         # TYPE kwall_disk_read_bytes_total counter\n\
         kwall_disk_read_bytes_total {}\n\
         # TYPE kwall_disk_write_bytes_total counter\n\
         kwall_disk_write_bytes_total {}\n\
         # TYPE kwall_kernel_event_rate gauge\n\
         kwall_kernel_event_rate {}\n\
         # TYPE kwall_ebpf_prog_runs_total counter\n\
         kwall_ebpf_prog_runs_total {}\n",
        snap.cpu.utilization_pct,
        snap.cpu.system_pct,
        snap.memory.used_bytes,
        snap.memory.total_bytes,
        snap.network.rx_packets,
        snap.network.tx_packets,
        snap.network.drops,
        snap.network.tcp_retransmissions,
        snap.disk.read_bytes,
        snap.disk.write_bytes,
        snap.kernel.event_rate_per_sec,
        snap.kernel.ebpf_prog_runs,
    )
}
