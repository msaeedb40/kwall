//! Shared `no_std`-compatible eBPF event ABI contract for kWALL.
//!
//! All numeric fields use explicit fixed-width integers (`u8`, `u16`, `u32`, `u64`).
//! No `usize` or `isize` appears in any event layout or wire format.

#![cfg_attr(not(feature = "std"), no_std)]

/// Current ABI version embedded in every eBPF ring-buffer event header.
pub const EVENT_ABI_VERSION: u16 = 1;

/// Fixed size of [`EventHeader`] in bytes.
pub const EVENT_HEADER_SIZE: u32 = 32;

/// Maximum fixed buffer length for process `comm` name (matches Linux `TASK_COMM_LEN`).
pub const TASK_COMM_LEN: u32 = 16;

/// Event kinds emitted over the shared BPF Ring Buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum EventKind {
    Unknown = 0,
    PacketObserved = 1,
    PacketDropped = 2,
    FlowCreated = 3,
    FlowClosed = 4,
    DnsQuery = 5,
    ProcessExec = 6,
    ProcessExit = 7,
    FileAccess = 8,
    PrivilegeChange = 9,
    SyscallAlert = 10,
    KernelProbe = 11,
    MetricSample = 12,
}

impl EventKind {
    pub const fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::PacketObserved,
            2 => Self::PacketDropped,
            3 => Self::FlowCreated,
            4 => Self::FlowClosed,
            5 => Self::DnsQuery,
            6 => Self::ProcessExec,
            7 => Self::ProcessExit,
            8 => Self::FileAccess,
            9 => Self::PrivilegeChange,
            10 => Self::SyscallAlert,
            11 => Self::KernelProbe,
            12 => Self::MetricSample,
            _ => Self::Unknown,
        }
    }
}

/// Fixed-size, little-endian event header shared between kernel and user space.
///
/// Layout (32 bytes):
/// - `abi_version`: `u16` (offset 0)
/// - `kind`: `u16` (offset 2)
/// - `payload_len`: `u32` (offset 4)
/// - `timestamp_ns`: `u64` (offset 8)
/// - `pid`: `u32` (offset 16)
/// - `tgid`: `u32` (offset 20)
/// - `cgroup_id`: `u64` (offset 24)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct EventHeader {
    pub abi_version: u16,
    pub kind: u16,
    pub payload_len: u32,
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub cgroup_id: u64,
}

impl EventHeader {
    pub const fn new(
        kind: EventKind,
        payload_len: u32,
        timestamp_ns: u64,
        pid: u32,
        tgid: u32,
        cgroup_id: u64,
    ) -> Self {
        Self {
            abi_version: EVENT_ABI_VERSION,
            kind: kind as u16,
            payload_len,
            timestamp_ns,
            pid,
            tgid,
            cgroup_id,
        }
    }

    pub const fn kind_enum(&self) -> EventKind {
        EventKind::from_u16(self.kind)
    }

    /// Encode header into a fixed 32-byte little-endian buffer without `unsafe`.
    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..2].copy_from_slice(&self.abi_version.to_le_bytes());
        buf[2..4].copy_from_slice(&self.kind.to_le_bytes());
        buf[4..8].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[8..16].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pid.to_le_bytes());
        buf[20..24].copy_from_slice(&self.tgid.to_le_bytes());
        buf[24..32].copy_from_slice(&self.cgroup_id.to_le_bytes());
        buf
    }

    /// Safely decode a ring-buffer frame header with bounds and version checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let Some(head) = bytes.get(..32) else {
            return Err(DecodeError::TruncatedHeader);
        };
        let abi_version = read_u16_le(head, 0)?;
        if abi_version != EVENT_ABI_VERSION {
            return Err(DecodeError::UnsupportedAbiVersion(abi_version));
        }
        let kind = read_u16_le(head, 2)?;
        let payload_len = read_u32_le(head, 4)?;
        let timestamp_ns = read_u64_le(head, 8)?;
        let pid = read_u32_le(head, 16)?;
        let tgid = read_u32_le(head, 20)?;
        let cgroup_id = read_u64_le(head, 24)?;

        let remaining = bytes.len().saturating_sub(32) as u64;
        if remaining < u64::from(payload_len) {
            return Err(DecodeError::TruncatedPayload {
                expected: payload_len,
                actual: remaining,
            });
        }

        Ok(Self {
            abi_version,
            kind,
            payload_len,
            timestamp_ns,
            pid,
            tgid,
            cgroup_id,
        })
    }
}

/// Fixed-size process execution payload (32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct ProcessExecPayload {
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub exit_code: u32,
    pub comm: [u8; 16],
}

impl ProcessExecPayload {
    pub const BYTE_LEN: u32 = 32;

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&self.ppid.to_le_bytes());
        buf[4..8].copy_from_slice(&self.uid.to_le_bytes());
        buf[8..12].copy_from_slice(&self.gid.to_le_bytes());
        buf[12..16].copy_from_slice(&self.exit_code.to_le_bytes());
        buf[16..32].copy_from_slice(&self.comm);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let Some(slice) = bytes.get(..32) else {
            return Err(DecodeError::TruncatedPayload {
                expected: Self::BYTE_LEN,
                actual: bytes.len() as u64,
            });
        };
        let mut comm = [0u8; 16];
        if let Some(src) = slice.get(16..32) {
            comm.copy_from_slice(src);
        }
        Ok(Self {
            ppid: read_u32_le(slice, 0)?,
            uid: read_u32_le(slice, 4)?,
            gid: read_u32_le(slice, 8)?,
            exit_code: read_u32_le(slice, 12)?,
            comm,
        })
    }
}

/// Fixed-size network packet summary payload (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PacketEventPayload {
    pub ifindex: u32,
    pub protocol: u8,
    pub action: u8,
    pub ip_version: u8,
    pub direction: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub packet_len: u32,
    pub reserved: u64,
}

impl PacketEventPayload {
    pub const BYTE_LEN: u32 = 24;

    /// Encode packet summary payload into a fixed 24-byte little-endian buffer.
    pub fn to_le_bytes(self) -> [u8; 24] {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&self.ifindex.to_le_bytes());
        buf[4] = self.protocol;
        buf[5] = self.action;
        buf[6] = self.ip_version;
        buf[7] = self.direction;
        buf[8..10].copy_from_slice(&self.src_port.to_le_bytes());
        buf[10..12].copy_from_slice(&self.dst_port.to_le_bytes());
        buf[12..16].copy_from_slice(&self.packet_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.reserved.to_le_bytes());
        buf
    }

    /// Safely decode a 24-byte packet summary payload without `unsafe`.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let Some(slice) = bytes.get(..24) else {
            return Err(DecodeError::TruncatedPayload {
                expected: Self::BYTE_LEN,
                actual: bytes.len() as u64,
            });
        };
        Ok(Self {
            ifindex: read_u32_le(slice, 0)?,
            protocol: slice[4],
            action: slice[5],
            ip_version: slice[6],
            direction: slice[7],
            src_port: read_u16_le(slice, 8)?,
            dst_port: read_u16_le(slice, 10)?,
            packet_len: read_u32_le(slice, 12)?,
            reserved: read_u64_le(slice, 16)?,
        })
    }
}

/// Errors produced when decoding raw ring-buffer event frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    TruncatedHeader,
    UnsupportedAbiVersion(u16),
    TruncatedPayload { expected: u32, actual: u64 },
}

fn read_u16_le(bytes: &[u8], offset: u32) -> Result<u16, DecodeError> {
    let start = offset as usize;
    let end = start.checked_add(2).ok_or(DecodeError::TruncatedHeader)?;
    let slice = bytes.get(start..end).ok_or(DecodeError::TruncatedHeader)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| DecodeError::TruncatedHeader)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: u32) -> Result<u32, DecodeError> {
    let start = offset as usize;
    let end = start.checked_add(4).ok_or(DecodeError::TruncatedHeader)?;
    let slice = bytes.get(start..end).ok_or(DecodeError::TruncatedHeader)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| DecodeError::TruncatedHeader)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: u32) -> Result<u64, DecodeError> {
    let start = offset as usize;
    let end = start.checked_add(8).ok_or(DecodeError::TruncatedHeader)?;
    let slice = bytes.get(start..end).ok_or(DecodeError::TruncatedHeader)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| DecodeError::TruncatedHeader)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_header_round_trip() {
        let header = EventHeader::new(EventKind::ProcessExec, 32, 123_456_789, 100, 100, 42);
        let mut frame = [0u8; 64];
        frame[..32].copy_from_slice(&header.to_le_bytes());
        let decoded = EventHeader::decode(&frame);
        assert_eq!(decoded, Ok(header));
    }

    #[test]
    fn event_header_rejects_bad_version() {
        let mut frame = EventHeader::new(EventKind::PacketObserved, 0, 1, 2, 3, 4).to_le_bytes();
        frame[0] = 99;
        assert_eq!(
            EventHeader::decode(&frame),
            Err(DecodeError::UnsupportedAbiVersion(99))
        );
    }

    #[test]
    fn process_exec_payload_round_trip() {
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"bash");
        let payload = ProcessExecPayload {
            ppid: 1,
            uid: 1000,
            gid: 1000,
            exit_code: 0,
            comm,
        };
        let bytes = payload.to_le_bytes();
        assert_eq!(ProcessExecPayload::decode(&bytes), Ok(payload));
    }

    #[test]
    fn packet_event_payload_round_trip_and_truncation() {
        let payload = PacketEventPayload {
            ifindex: 2,
            protocol: 6,
            action: 1,
            ip_version: 4,
            direction: 0,
            src_port: 443,
            dst_port: 51_234,
            packet_len: 1500,
            reserved: 0,
        };
        let bytes = payload.to_le_bytes();
        assert_eq!(PacketEventPayload::decode(&bytes), Ok(payload));
        assert_eq!(
            PacketEventPayload::decode(&bytes[..10]),
            Err(DecodeError::TruncatedPayload {
                expected: PacketEventPayload::BYTE_LEN,
                actual: 10,
            })
        );
    }
}
