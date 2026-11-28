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
        Self {
            packets: VecDeque::with_capacity(200),
            open_ports: read_open_ports(),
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
        if dst_open {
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
            self.open_ports = read_open_ports();
            self.last_open_ports_refresh = Instant::now();
        }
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

pub fn read_open_ports() -> HashSet<(u8, u16)> {
    let mut ports = HashSet::new();

    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(contents) = fs::read_to_string(path) {
            for line in contents.lines().skip(1) {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                if fields.len() >= 4
                    && fields[3].eq_ignore_ascii_case("0A")
                    && let Some((_, port)) = fields[1].rsplit_once(':')
                    && let Ok(port) = u16::from_str_radix(port, 16)
                {
                    ports.insert((6, port));
                }
            }
        }
    }

    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Ok(contents) = fs::read_to_string(path) {
            for line in contents.lines().skip(1) {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                if fields.len() >= 4
                    && let Some((_, port)) = fields[1].rsplit_once(':')
                    && let Ok(port) = u16::from_str_radix(port, 16)
                {
                    ports.insert((17, port));
                }
            }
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
