//! Network sense — the organism knows its connections.
//!
//! Reads `/proc/self/net/tcp`, `/proc/self/net/udp`, `/proc/self/net/unix`
//! to enumerate all active network connections, their state, and queue depths.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Complete network self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct NetworkSense {
    pub tcp_connections: Vec<TcpConnection>,
    pub udp_sockets: Vec<UdpSocket>,
    pub unix_sockets: Vec<UnixSocket>,
    pub summary: NetSummary,
}

/// A TCP connection.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TcpConnection {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: TcpState,
    /// Bytes in transmit queue
    pub tx_queue: u32,
    /// Bytes in receive queue
    pub rx_queue: u32,
    pub inode: u64,
}

/// TCP connection state.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TcpState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown(u8),
}

impl std::fmt::Display for TcpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Established => write!(f, "ESTABLISHED"),
            Self::SynSent => write!(f, "SYN_SENT"),
            Self::SynRecv => write!(f, "SYN_RECV"),
            Self::FinWait1 => write!(f, "FIN_WAIT1"),
            Self::FinWait2 => write!(f, "FIN_WAIT2"),
            Self::TimeWait => write!(f, "TIME_WAIT"),
            Self::Close => write!(f, "CLOSE"),
            Self::CloseWait => write!(f, "CLOSE_WAIT"),
            Self::LastAck => write!(f, "LAST_ACK"),
            Self::Listen => write!(f, "LISTEN"),
            Self::Closing => write!(f, "CLOSING"),
            Self::Unknown(n) => write!(f, "UNKNOWN({})", n),
        }
    }
}

impl TcpState {
    fn from_hex(hex: u8) -> Self {
        match hex {
            0x01 => Self::Established,
            0x02 => Self::SynSent,
            0x03 => Self::SynRecv,
            0x04 => Self::FinWait1,
            0x05 => Self::FinWait2,
            0x06 => Self::TimeWait,
            0x07 => Self::Close,
            0x08 => Self::CloseWait,
            0x09 => Self::LastAck,
            0x0A => Self::Listen,
            0x0B => Self::Closing,
            n => Self::Unknown(n),
        }
    }
}

/// A UDP socket.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UdpSocket {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub inode: u64,
}

/// A Unix domain socket.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UnixSocket {
    pub path: String,
    pub socket_type: String,
    pub state: String,
    pub inode: u64,
}

/// Network summary.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct NetSummary {
    pub tcp_established: usize,
    pub tcp_listen: usize,
    pub tcp_time_wait: usize,
    pub tcp_other: usize,
    pub udp_count: usize,
    pub unix_count: usize,
    pub total_tx_queued: u64,
    pub total_rx_queued: u64,
}

impl NetworkSense {
    /// Capture a complete network snapshot.
    pub fn capture() -> Self {
        let mut tcp = Self::read_tcp("/proc/self/net/tcp");
        tcp.extend(Self::read_tcp("/proc/self/net/tcp6"));
        let mut udp = Self::read_udp("/proc/self/net/udp");
        udp.extend(Self::read_udp("/proc/self/net/udp6"));
        let unix = Self::read_unix();

        let summary = Self::summarize(&tcp, &udp, &unix);

        Self {
            tcp_connections: tcp,
            udp_sockets: udp,
            unix_sockets: unix,
            summary,
        }
    }

    fn read_tcp(path: &str) -> Vec<TcpConnection> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let is_v6 = path.contains("tcp6");

        content.lines().skip(1) // skip header
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 10 { return None; }

                let (local_addr, local_port) = parse_addr_port(fields[1], is_v6)?;
                let (remote_addr, remote_port) = parse_addr_port(fields[2], is_v6)?;
                let state = u8::from_str_radix(fields[3], 16).ok()?;
                let (tx_queue, rx_queue) = parse_queue(fields[4])?;
                let inode: u64 = fields[9].parse().ok()?;

                Some(TcpConnection {
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    state: TcpState::from_hex(state),
                    tx_queue,
                    rx_queue,
                    inode,
                })
            })
            .collect()
    }

    fn read_udp(path: &str) -> Vec<UdpSocket> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let is_v6 = path.contains("udp6");

        content.lines().skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 10 { return None; }

                let (local_addr, local_port) = parse_addr_port(fields[1], is_v6)?;
                let (remote_addr, remote_port) = parse_addr_port(fields[2], is_v6)?;
                let (tx_queue, rx_queue) = parse_queue(fields[4])?;
                let inode: u64 = fields[9].parse().ok()?;

                Some(UdpSocket {
                    local_addr, local_port,
                    remote_addr, remote_port,
                    tx_queue, rx_queue,
                    inode,
                })
            })
            .collect()
    }

    fn read_unix() -> Vec<UnixSocket> {
        let content = match fs::read_to_string("/proc/self/net/unix") {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        content.lines().skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 7 { return None; }

                let inode: u64 = fields[6].parse().ok()?;
                let socket_type = match fields[4] {
                    "0001" => "STREAM",
                    "0002" => "DGRAM",
                    "0005" => "SEQPACKET",
                    _ => "OTHER",
                }.to_string();
                let state = match fields[5] {
                    "01" => "LISTENING",
                    "03" => "CONNECTED",
                    _ => "OTHER",
                }.to_string();
                let path = fields.get(7).unwrap_or(&"").to_string();

                Some(UnixSocket { path, socket_type, state, inode })
            })
            .collect()
    }

    fn summarize(tcp: &[TcpConnection], udp: &[UdpSocket], unix: &[UnixSocket]) -> NetSummary {
        let mut s = NetSummary {
            udp_count: udp.len(),
            unix_count: unix.len(),
            ..Default::default()
        };

        for conn in tcp {
            match conn.state {
                TcpState::Established => s.tcp_established += 1,
                TcpState::Listen => s.tcp_listen += 1,
                TcpState::TimeWait => s.tcp_time_wait += 1,
                _ => s.tcp_other += 1,
            }
            s.total_tx_queued += conn.tx_queue as u64;
            s.total_rx_queued += conn.rx_queue as u64;
        }
        for sock in udp {
            s.total_tx_queued += sock.tx_queue as u64;
            s.total_rx_queued += sock.rx_queue as u64;
        }
        s
    }
}

/// Parse "ADDR:PORT" from /proc/net/tcp format.
///
/// IPv4: hex-encoded little-endian 4 bytes (e.g. "0100007F:0050" = 127.0.0.1:80)
/// IPv6: hex-encoded 16 bytes in network byte order groups of 4
fn parse_addr_port(s: &str, is_v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let addr = if is_v6 {
        parse_ipv6_addr(addr_hex)
    } else {
        parse_ipv4_addr(addr_hex)
    }?;

    Some((addr.to_string(), port))
}

fn parse_ipv4_addr(hex: &str) -> Option<IpAddr> {
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(n.to_be())))
}

fn parse_ipv6_addr(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 { return None; }
    // /proc/net/tcp6 stores IPv6 as 4 groups of 8 hex chars, each group in host byte order
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let group = &hex[i * 8..(i + 1) * 8];
        let val = u32::from_str_radix(group, 16).ok()?;
        let bytes = val.to_be_bytes();
        // Reverse within each 4-byte group (host to network order)
        octets[i * 4] = bytes[3];
        octets[i * 4 + 1] = bytes[2];
        octets[i * 4 + 2] = bytes[1];
        octets[i * 4 + 3] = bytes[0];
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

fn parse_queue(s: &str) -> Option<(u32, u32)> {
    let (tx, rx) = s.split_once(':')?;
    Some((
        u32::from_str_radix(tx, 16).ok()?,
        u32::from_str_radix(rx, 16).ok()?,
    ))
}
