use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::TryFrom,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use anyhow::Context as _;
use aya::maps::PerCpuArray;
use ebpf_tui_common::PacketInfo;
use ratatui::{
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

use crate::{PANEL_ACCENT, PANEL_NEUTRAL};

pub struct PacketStore {
    pub packets: VecDeque<PacketInfo>,
    pub open_ports: HashSet<(u8, u16)>,
    pub open_port_packets: HashMap<(u8, u16), u64>,
    last_open_ports_refresh: Instant,
}

impl PacketStore {
    pub fn new() -> Self {
        Self::with_open_ports(read_open_ports())
    }

    pub fn with_open_ports(open_ports: HashSet<(u8, u16)>) -> Self {
        Self {
            packets: VecDeque::with_capacity(200),
            open_ports,
            open_port_packets: HashMap::new(),
            last_open_ports_refresh: Instant::now(),
        }
    }

    pub fn record(&mut self, packet: PacketInfo) {
        let src_open = self
            .open_ports
            .contains(&(packet.protocol, packet.src_port));
        let dst_open = self
            .open_ports
            .contains(&(packet.protocol, packet.dst_port));

        if src_open {
            *self
                .open_port_packets
                .entry((packet.protocol, packet.src_port))
                .or_default() += 1;
        }
        if dst_open && (!src_open || packet.dst_port != packet.src_port) {
            *self
                .open_port_packets
                .entry((packet.protocol, packet.dst_port))
                .or_default() += 1;
        }

        if self.packets.len() == 200 {
            self.packets.pop_front();
        }
        self.packets.push_back(packet);
    }

    pub fn refresh_open_ports(&mut self) {
        if self.last_open_ports_refresh.elapsed() >= Duration::from_secs(2) {
            self.update_open_ports(read_open_ports());
        }
    }

    pub fn update_open_ports(&mut self, open_ports: HashSet<(u8, u16)>) {
        self.open_ports = open_ports;
        self.open_port_packets
            .retain(|key, _| self.open_ports.contains(key));
        self.last_open_ports_refresh = Instant::now();
    }
}

impl Default for PacketStore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn read_packet_count(ebpf: &mut aya::Ebpf) -> anyhow::Result<u64> {
    let map = PerCpuArray::<_, u64>::try_from(
        ebpf.map_mut("PACKET_COUNT")
            .context("PACKET_COUNT map not found")?,
    )?;

    let counts = map.get(&0, 0)?;
    Ok(counts.iter().sum())
}

pub fn packet_count_widget(count: anyhow::Result<u64>) -> Paragraph<'static> {
    let count_text = match count {
        Ok(number) => number.to_string(),
        Err(_) => " map read error ".to_string(),
    };

    Paragraph::new(Line::from(vec![
        Span::raw(" Total Packets: "),
        Span::styled(
            count_text,
            Style::default()
                .fg(PANEL_ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(" Packets ")
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}

pub fn parse_proc_net_ports(
    contents: &str,
    protocol: u8,
    required_state: Option<&str>,
    ports: &mut HashSet<(u8, u16)>,
) {
    for line in contents.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        if let Some(state) = required_state
            && !fields[3].eq_ignore_ascii_case(state)
        {
            continue;
        }
        if let Some((_, port)) = fields[1].rsplit_once(':')
            && let Ok(port) = u16::from_str_radix(port, 16)
        {
            ports.insert((protocol, port));
        }
    }
}

pub fn read_open_ports() -> HashSet<(u8, u16)> {
    let mut ports = HashSet::new();

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(contents) = fs::read_to_string(path) {
            parse_proc_net_ports(&contents, 6, Some("0A"), &mut ports);
        }
    }

    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Ok(contents) = fs::read_to_string(path) {
            parse_proc_net_ports(&contents, 17, None, &mut ports);
        }
    }

    ports
}

pub fn format_ip(bytes: &[u8; 16], version: u8) -> String {
    if version == 4 {
        Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).to_string()
    } else {
        Ipv6Addr::from(*bytes).to_string()
    }
}

pub fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "OTHER",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(protocol: u8, src_port: u16, dst_port: u16) -> PacketInfo {
        PacketInfo {
            src_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1],
            dst_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1],
            src_port,
            dst_port,
            ip_version: 4,
            protocol,
        }
    }

    #[test]
    fn record_does_not_double_count_same_src_and_dst_port() {
        let mut store = PacketStore::with_open_ports(HashSet::from([(17, 5353)]));
        store.record(packet(17, 5353, 5353));

        assert_eq!(store.open_port_packets.get(&(17, 5353)), Some(&1));
    }

    #[test]
    fn record_counts_distinct_open_ports_and_caps_history() {
        let mut store = PacketStore::with_open_ports(HashSet::from([(6, 80), (6, 8080)]));
        for i in 0..205_u16 {
            store.record(packet(6, 80, 8080 + (i % 2)));
        }

        assert_eq!(store.packets.len(), 200);
        assert_eq!(store.open_port_packets.get(&(6, 80)), Some(&205));
        assert_eq!(store.open_port_packets.get(&(6, 8080)), Some(&103));
    }

    #[test]
    fn update_open_ports_prunes_closed_port_counters() {
        let mut store = PacketStore::with_open_ports(HashSet::from([(6, 22), (6, 80)]));
        store.record(packet(6, 50000, 22));
        store.record(packet(6, 50001, 80));

        store.update_open_ports(HashSet::from([(6, 22)]));

        assert_eq!(store.open_port_packets.get(&(6, 22)), Some(&1));
        assert!(!store.open_port_packets.contains_key(&(6, 80)));
    }

    #[test]
    fn parses_proc_net_tcp_listening_and_udp_bound_ports() {
        let tcp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 123
   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 456
";
        let udp_table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 789
";
        let mut ports = HashSet::new();
        parse_proc_net_ports(tcp_table, 6, Some("0A"), &mut ports);
        parse_proc_net_ports(udp_table, 17, None, &mut ports);

        assert!(ports.contains(&(6, 22)));
        assert!(!ports.contains(&(6, 8080)));
        assert!(ports.contains(&(17, 53)));
    }

    #[test]
    fn formats_addresses_and_protocols() {
        let v4 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 10];
        assert_eq!(format_ip(&v4, 4), "192.0.2.10");

        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(format_ip(&v6, 6), "2001:db8::1");

        assert_eq!(protocol_name(6), "TCP");
        assert_eq!(protocol_name(17), "UDP");
        assert_eq!(protocol_name(1), "ICMP");
        assert_eq!(protocol_name(47), "OTHER");
    }
}
