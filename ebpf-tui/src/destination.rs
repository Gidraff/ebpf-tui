use ratatui::{
    style::{Color, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

use crate::{
    PANEL_ACCENT, PANEL_NEUTRAL,
    packets::{PacketStore, format_ip, protocol_name},
};

pub fn traffic_widget(store: &PacketStore) -> Paragraph<'static> {
    let traffic_lines = store
        .packets
        .iter()
        .rev()
        .take(12)
        .map(|packet| {
            let src = format_ip(&packet.src_ip, packet.ip_version);
            let dst = format_ip(&packet.dst_ip, packet.ip_version);
            let src_port = if packet.src_port == 0 {
                "-".to_string()
            } else {
                packet.src_port.to_string()
            };
            let dst_port = if packet.dst_port == 0 {
                "-".to_string()
            } else {
                packet.dst_port.to_string()
            };
            let open = store
                .open_ports
                .contains(&(packet.protocol, packet.src_port))
                || store
                    .open_ports
                    .contains(&(packet.protocol, packet.dst_port));

            Line::from(vec![
                Span::raw(format!(
                    "{} {}:{} -> {}:{}",
                    protocol_name(packet.protocol),
                    src,
                    src_port,
                    dst,
                    dst_port,
                )),
                if open {
                    Span::styled("  OPEN", Style::default().fg(Color::Green))
                } else {
                    Span::raw("")
                },
            ])
        })
        .collect::<Vec<_>>();

    Paragraph::new(traffic_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(" Source / Destination ")
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}

pub fn open_ports_widget(store: &PacketStore) -> Paragraph<'static> {
    let mut open_ports = store.open_ports.iter().copied().collect::<Vec<_>>();
    open_ports.sort_unstable();
    open_ports.truncate(12);

    let open_lines = open_ports
        .into_iter()
        .map(|(protocol, port)| {
            let packets = store
                .open_port_packets
                .get(&(protocol, port))
                .copied()
                .unwrap_or(0);
            Line::from(format!(
                "{} {:>5}  packets: {}",
                protocol_name(protocol),
                port,
                packets,
            ))
        })
        .collect::<Vec<_>>();

    Paragraph::new(open_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(" Listening / Open Ports ")
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}
