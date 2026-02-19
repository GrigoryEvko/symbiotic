//! Network sense — the organism knows its connections.
//!
//! **Fast path** (default): reads `/proc/self/net/sockstat` (~200 bytes) for
//! TCP/UDP counts, scans raw bytes of `/proc/self/net/tcp` for state
//! classification without address parsing, counts UNIX socket lines
//! without parsing. Target: <20us.
//!
//! **Detailed path**: full connection enumeration with addresses for export.

use std::fs;

/// Complete network self-awareness snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct NetworkSense {
    pub tcp_connections: Vec<TcpConnection>,
    pub udp_sockets: Vec<UdpSocket>,
    pub unix_sockets: Vec<UnixSocket>,
    pub summary: NetSummary,
}

/// A TCP connection (only populated in detailed mode).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TcpConnection {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: TcpState,
    pub tx_queue: u32,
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

/// A UDP socket (only populated in detailed mode).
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

/// A Unix domain socket (only populated in detailed mode).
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
    /// Total bytes sent (from BPF sendto/sendmsg tracking)
    pub tx_bytes: u64,
    /// Total bytes received (from BPF recvfrom/recvmsg tracking)
    pub rx_bytes: u64,
    /// TCP retransmit count (connection quality indicator)
    pub tcp_retransmit_count: u64,
    /// TCP RST packets sent (system-wide)
    pub tcp_rst_sent: u64,
    /// Socket error reports
    pub tcp_error_count: u64,
    /// Packet drops (system-wide, kfree_skb)
    pub skb_drop_count: u64,
    /// Minimum smoothed RTT (microseconds)
    pub tcp_min_srtt_us: u64,
    /// Maximum smoothed RTT (microseconds)
    pub tcp_max_srtt_us: u64,
    /// Last observed congestion window size
    pub tcp_last_cwnd: u64,
    /// TCP congestion loss events
    pub tcp_cong_loss: u64,
}

impl NetworkSense {
    /// Construct from BPF zero-copy counters (~0ns, no allocation).
    #[cfg(feature = "ebpf")]
    pub fn from_counters(c: &super::zero_copy::SenseCounters) -> Self {
        Self {
            summary: NetSummary {
                tcp_established: c.tcp_established as usize,
                tcp_listen: c.tcp_listen as usize,
                tcp_time_wait: c.tcp_time_wait as usize,
                tcp_other: (c.tcp_other + c.tcp_close_wait) as usize,
                udp_count: c.udp_active as usize,
                unix_count: c.unix_active as usize,
                total_tx_queued: 0,
                total_rx_queued: 0,
                tx_bytes: c.net_tx_bytes,
                rx_bytes: c.net_rx_bytes,
                tcp_retransmit_count: c.tcp_retransmit_count,
                tcp_rst_sent: c.tcp_rst_sent,
                tcp_error_count: c.tcp_error_count,
                skb_drop_count: c.skb_drop_count,
                tcp_min_srtt_us: c.tcp_min_srtt_us,
                tcp_max_srtt_us: c.tcp_max_srtt_us,
                tcp_last_cwnd: c.tcp_last_cwnd,
                tcp_cong_loss: c.tcp_cong_loss,
            },
            tcp_connections: Vec::new(),
            udp_sockets: Vec::new(),
            unix_sockets: Vec::new(),
        }
    }

    /// Fast capture — summary only, no connection details.
    ///
    /// Reads sockstat (~200B) + scans tcp state bytes + counts unix lines.
    /// Zero String allocation in the hot path. Target: <20us.
    pub fn capture() -> Self {
        let mut summary = NetSummary::default();

        // TCP states: scan raw bytes for the 2-char state field per line.
        // This avoids ALL address parsing — we only touch field #4 (state)
        // and field #5 (tx_queue:rx_queue).
        Self::scan_tcp_states(b"/proc/self/net/tcp\0", &mut summary);
        Self::scan_tcp_states(b"/proc/self/net/tcp6\0", &mut summary);

        // UDP count from sockstat (tiny file, ~200 bytes)
        Self::read_sockstat(&mut summary);

        // UNIX count: count newlines in raw bytes, subtract header
        summary.unix_count = Self::count_lines(b"/proc/self/net/unix\0").saturating_sub(1);

        Self {
            summary,
            tcp_connections: Vec::new(),
            udp_sockets: Vec::new(),
            unix_sockets: Vec::new(),
        }
    }

    /// Scan /proc/self/net/tcp for TCP state bytes without parsing addresses.
    ///
    /// Each line: `  sl  local_address rem_address  st tx_queue:rx_queue ...`
    /// We skip to field index 3 (state) and 4 (queues) by counting whitespace
    /// transitions. No String allocation.
    fn scan_tcp_states(path: &[u8], summary: &mut NetSummary) {
        // Use raw read into stack buffer — tcp file is tiny (<10KB typically)
        let path_str = unsafe { std::str::from_utf8_unchecked(&path[..path.len() - 1]) };
        let data = match fs::read(path_str) {
            Ok(d) => d,
            Err(_) => return,
        };

        // Skip header line
        let start = match data.iter().position(|&b| b == b'\n') {
            Some(pos) => pos + 1,
            None => return,
        };

        for line in data[start..].split(|&b| b == b'\n') {
            if line.is_empty() { continue; }

            // Walk to field #3 (state) by skipping 3 whitespace-delimited fields
            let mut pos = 0;
            let len = line.len();

            for _field in 0..3 {
                // Skip leading whitespace
                while pos < len && line[pos] == b' ' { pos += 1; }
                // Skip field content
                while pos < len && line[pos] != b' ' { pos += 1; }
            }

            // Now at field #3 (state) — skip whitespace, read 2 hex chars
            while pos < len && line[pos] == b' ' { pos += 1; }
            if pos + 2 > len { continue; }

            let state = hex_byte(line[pos], line[pos + 1]);
            match state {
                0x01 => summary.tcp_established += 1,
                0x0A => summary.tcp_listen += 1,
                0x06 => summary.tcp_time_wait += 1,
                _ => summary.tcp_other += 1,
            }

            // Skip to field #4 (tx_queue:rx_queue)
            while pos < len && line[pos] != b' ' { pos += 1; }
            while pos < len && line[pos] == b' ' { pos += 1; }

            // Parse tx_queue:rx_queue (hex:hex)
            let field_start = pos;
            while pos < len && line[pos] != b' ' { pos += 1; }
            if let Some(colon_offset) = line[field_start..pos].iter().position(|&b| b == b':') {
                let tx = parse_hex_u32(&line[field_start..field_start + colon_offset]);
                let rx = parse_hex_u32(&line[field_start + colon_offset + 1..pos]);
                summary.total_tx_queued += tx as u64;
                summary.total_rx_queued += rx as u64;
            }
        }
    }

    /// Read /proc/self/net/sockstat for UDP count.
    /// Format: `UDP: inuse 12 mem 2560`
    fn read_sockstat(summary: &mut NetSummary) {
        let data = match fs::read("/proc/self/net/sockstat") {
            Ok(d) => d,
            Err(_) => return,
        };
        // Also check sockstat6
        let data6 = fs::read("/proc/self/net/sockstat6").unwrap_or_default();

        for line in data.split(|&b| b == b'\n').chain(data6.split(|&b| b == b'\n')) {
            // "UDP: inuse 12 mem 2560" or "UDP6: inuse 16"
            if line.starts_with(b"UDP") {
                // Find "inuse" then parse the number after it
                if let Some(inuse_pos) = find_bytes(line, b"inuse ") {
                    let num_start = inuse_pos + 6;
                    let mut num_end = num_start;
                    while num_end < line.len() && line[num_end].is_ascii_digit() {
                        num_end += 1;
                    }
                    if let Ok(n) = std::str::from_utf8(&line[num_start..num_end])
                        .unwrap_or("0")
                        .parse::<usize>()
                    {
                        summary.udp_count += n;
                    }
                }
            }
        }
    }

    /// Count newlines in a /proc file using raw read. No String, no parsing.
    fn count_lines(path: &[u8]) -> usize {
        let path_str = unsafe { std::str::from_utf8_unchecked(&path[..path.len() - 1]) };
        let data = match fs::read(path_str) {
            Ok(d) => d,
            Err(_) => return 0,
        };
        data.iter().filter(|&&b| b == b'\n').count()
    }

    /// Full detailed capture for export — parses all connections with addresses.
    pub fn capture_detailed() -> Self {
        let mut tcp = Self::read_tcp("/proc/self/net/tcp");
        tcp.extend(Self::read_tcp("/proc/self/net/tcp6"));
        let mut udp = Self::read_udp("/proc/self/net/udp");
        udp.extend(Self::read_udp("/proc/self/net/udp6"));
        let unix = Self::read_unix();

        let summary = Self::summarize(&tcp, &udp, &unix);

        Self { tcp_connections: tcp, udp_sockets: udp, unix_sockets: unix, summary }
    }

    fn read_tcp(path: &str) -> Vec<TcpConnection> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let is_v6 = path.contains("tcp6");

        content.lines().skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 10 { return None; }
                let (local_addr, local_port) = parse_addr_port(fields[1], is_v6)?;
                let (remote_addr, remote_port) = parse_addr_port(fields[2], is_v6)?;
                let state = u8::from_str_radix(fields[3], 16).ok()?;
                let (tx_queue, rx_queue) = parse_queue(fields[4])?;
                let inode: u64 = fields[9].parse().ok()?;
                Some(TcpConnection {
                    local_addr, local_port, remote_addr, remote_port,
                    state: TcpState::from_hex(state), tx_queue, rx_queue, inode,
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
                    local_addr, local_port, remote_addr, remote_port,
                    tx_queue, rx_queue, inode,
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
                    "0001" => "STREAM", "0002" => "DGRAM", "0005" => "SEQPACKET", _ => "OTHER",
                }.to_string();
                let state = match fields[5] {
                    "01" => "LISTENING", "03" => "CONNECTED", _ => "OTHER",
                }.to_string();
                let path = fields.get(7).unwrap_or(&"").to_string();
                Some(UnixSocket { path, socket_type, state, inode })
            })
            .collect()
    }

    fn summarize(tcp: &[TcpConnection], udp: &[UdpSocket], unix: &[UnixSocket]) -> NetSummary {
        let mut s = NetSummary { udp_count: udp.len(), unix_count: unix.len(), ..Default::default() };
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

// ── Zero-alloc hex helpers ───────────────────────────────────────────────────

/// Parse a single hex digit to its value (0-15).
#[inline(always)]
fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Parse two hex ASCII chars into a byte.
#[inline(always)]
fn hex_byte(hi: u8, lo: u8) -> u8 {
    hex_val(hi) << 4 | hex_val(lo)
}

/// Parse a hex string (byte slice) into u32.
#[inline]
fn parse_hex_u32(bytes: &[u8]) -> u32 {
    let mut val = 0u32;
    for &b in bytes {
        val = val << 4 | hex_val(b) as u32;
    }
    val
}

/// Find a byte subsequence in a slice.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ── Detailed-mode address parsing ────────────────────────────────────────────

fn parse_addr_port(s: &str, is_v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if is_v6 { parse_ipv6_addr(addr_hex) } else { parse_ipv4_addr(addr_hex) }?;
    Some((addr.to_string(), port))
}

fn parse_ipv4_addr(hex: &str) -> Option<std::net::IpAddr> {
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(n.to_be())))
}

fn parse_ipv6_addr(hex: &str) -> Option<std::net::IpAddr> {
    if hex.len() != 32 { return None; }
    let mut octets = [0u8; 16];
    for i in 0..4 {
        let group = &hex[i * 8..(i + 1) * 8];
        let val = u32::from_str_radix(group, 16).ok()?;
        let bytes = val.to_be_bytes();
        octets[i * 4] = bytes[3];
        octets[i * 4 + 1] = bytes[2];
        octets[i * 4 + 2] = bytes[1];
        octets[i * 4 + 3] = bytes[0];
    }
    Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)))
}

fn parse_queue(s: &str) -> Option<(u32, u32)> {
    let (tx, rx) = s.split_once(':')?;
    Some((u32::from_str_radix(tx, 16).ok()?, u32::from_str_radix(rx, 16).ok()?))
}
