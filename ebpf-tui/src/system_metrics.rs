use std::{fs, time::Duration};

use ratatui::{
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

use crate::{PANEL_ACCENT, PANEL_NEUTRAL};

#[derive(Clone, Copy)]
struct CpuSnapshot {
    idle: u64,
    total: u64,
}

#[derive(Clone, Copy)]
struct NetworkSnapshot {
    rx_bytes: u64,
    tx_bytes: u64,
}

pub struct SystemMetrics {
    previous_cpu: Option<CpuSnapshot>,
    previous_network: Option<NetworkSnapshot>,
    last_refresh: std::time::Instant,
    cpu_percent: f64,
    memory_usage: Option<(u64, u64)>,
    network_usage: (u64, u64),
}

impl SystemMetrics {
    pub fn new(interface: &str) -> Self {
        Self {
            previous_cpu: read_cpu_snapshot(),
            previous_network: read_network_snapshot(interface),
            last_refresh: std::time::Instant::now(),
            cpu_percent: 0.0,
            memory_usage: read_memory_usage(),
            network_usage: (0, 0),
        }
    }

    pub fn refresh(&mut self, interface: &str) {
        if self.last_refresh.elapsed() < Duration::from_secs(1) {
            return;
        }

        let elapsed_seconds = self.last_refresh.elapsed().as_secs_f64();
        let current_cpu = read_cpu_snapshot();
        self.cpu_percent = calculate_cpu_percent(self.previous_cpu, current_cpu);
        self.previous_cpu = current_cpu;

        let current_network = read_network_snapshot(interface);
        self.network_usage =
            calculate_network_usage(self.previous_network, current_network, elapsed_seconds);
        self.previous_network = current_network;

        self.memory_usage = read_memory_usage();
        self.last_refresh = std::time::Instant::now();
    }

    pub fn widget(&self) -> Paragraph<'static> {
        let memory_text = self
            .memory_usage
            .map(|(used, total)| {
                format!(
                    "{:.1}% ({} / {})",
                    used as f64 * 100.0 / total as f64,
                    format_bytes(used),
                    format_bytes(total),
                )
            })
            .unwrap_or_else(|| " unavailable".to_string());

        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(" CPU: ", Style::default().fg(PANEL_NEUTRAL)),
                Span::styled(
                    format!("{:.1}%", self.cpu_percent),
                    Style::default()
                        .fg(PANEL_ACCENT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(" RAM: ", Style::default().fg(PANEL_NEUTRAL)),
                Span::styled(memory_text, Style::default().fg(PANEL_ACCENT)),
            ]),
            Line::from(vec![
                Span::styled(" NET RX/TX: ", Style::default().fg(PANEL_NEUTRAL)),
                Span::styled(
                    format!(
                        "{}/s  {}/s",
                        format_bytes(self.network_usage.0),
                        format_bytes(self.network_usage.1),
                    ),
                    Style::default().fg(PANEL_ACCENT),
                ),
            ]),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(PANEL_ACCENT))
                .title(" System ")
                .title_style(Style::default().fg(PANEL_NEUTRAL)),
        )
    }
}

fn read_cpu_snapshot() -> Option<CpuSnapshot> {
    let contents = fs::read_to_string("/proc/stat").ok()?;
    let fields = contents
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;

    if fields.len() < 5 {
        return None;
    }

    let idle = fields.get(3).copied().unwrap_or(0) + fields.get(4).copied().unwrap_or(0);
    let total = fields.iter().take(8).sum();
    Some(CpuSnapshot { idle, total })
}

fn calculate_cpu_percent(previous: Option<CpuSnapshot>, current: Option<CpuSnapshot>) -> f64 {
    let (Some(previous), Some(current)) = (previous, current) else {
        return 0.0;
    };

    let total_delta = current.total.saturating_sub(previous.total);
    if total_delta == 0 {
        return 0.0;
    }

    let idle_delta = current.idle.saturating_sub(previous.idle);
    (1.0 - idle_delta as f64 / total_delta as f64) * 100.0
}

fn read_memory_usage() -> Option<(u64, u64)> {
    let contents = fs::read_to_string("/proc/meminfo").ok()?;
    parse_memory_usage(&contents)
}

fn parse_memory_usage(contents: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;

    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(Ok(value)) = fields.next().map(str::parse::<u64>) else {
            continue;
        };
        match name {
            "MemTotal:" => total = Some(value * 1024),
            "MemAvailable:" => available = Some(value * 1024),
            _ => {}
        }
    }

    let total = total?;
    let available = available?;
    Some((total.saturating_sub(available), total))
}

fn read_network_snapshot(interface: &str) -> Option<NetworkSnapshot> {
    let contents = fs::read_to_string("/proc/net/dev").ok()?;
    parse_network_snapshot(&contents, interface)
}

fn parse_network_snapshot(contents: &str, interface: &str) -> Option<NetworkSnapshot> {
    for line in contents.lines().skip(2) {
        let Some((name, values)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != interface {
            continue;
        }

        let fields = values.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 9 {
            return None;
        }

        return Some(NetworkSnapshot {
            rx_bytes: fields[0].parse().ok()?,
            tx_bytes: fields[8].parse().ok()?,
        });
    }

    None
}

fn calculate_network_usage(
    previous: Option<NetworkSnapshot>,
    current: Option<NetworkSnapshot>,
    elapsed_seconds: f64,
) -> (u64, u64) {
    let (Some(previous), Some(current)) = (previous, current) else {
        return (0, 0);
    };
    if elapsed_seconds <= 0.0 {
        return (0, 0);
    }

    let rx = current.rx_bytes.saturating_sub(previous.rx_bytes) as f64 / elapsed_seconds;
    let tx = current.tx_bytes.saturating_sub(previous.tx_bytes) as f64 / elapsed_seconds;
    (rx as u64, tx as u64)
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    format!("{value:.1}{}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_skipping_non_numeric_lines() {
        let meminfo = "\
MemTotal:        8000000 kB
WeirdField:      non_numeric
MemFree:         1000000 kB
MemAvailable:    2000000 kB
";
        assert_eq!(
            parse_memory_usage(meminfo),
            Some((6_000_000 * 1024, 8_000_000 * 1024))
        );
    }

    #[test]
    fn parses_proc_net_dev_for_matching_interface() {
        let net_dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:   1024      10    0    0    0     0          0         0     2048      20    0    0    0     0       0          0
malformed line without colon
  eth0: 100000     100    0    0    0     0          0         0   250000     200    0    0    0     0       0          0
";
        let snapshot = parse_network_snapshot(net_dev, "eth0").unwrap();
        assert_eq!(snapshot.rx_bytes, 100_000);
        assert_eq!(snapshot.tx_bytes, 250_000);
        assert!(parse_network_snapshot(net_dev, "wlan0").is_none());
    }

    #[test]
    fn calculates_cpu_and_network_rates() {
        let prev_cpu = Some(CpuSnapshot {
            idle: 100,
            total: 200,
        });
        let curr_cpu = Some(CpuSnapshot {
            idle: 125,
            total: 300,
        });
        let pct = calculate_cpu_percent(prev_cpu, curr_cpu);
        assert!((pct - 75.0).abs() < 1e-6);

        let prev_net = Some(NetworkSnapshot {
            rx_bytes: 1000,
            tx_bytes: 2000,
        });
        let curr_net = Some(NetworkSnapshot {
            rx_bytes: 3000,
            tx_bytes: 6000,
        });
        assert_eq!(calculate_network_usage(prev_net, curr_net, 2.0), (1000, 2000));
        assert_eq!(calculate_network_usage(prev_net, curr_net, 0.0), (0, 0));
    }

    #[test]
    fn formats_byte_units() {
        assert_eq!(format_bytes(512), "512.0B");
        assert_eq!(format_bytes(2048), "2.0KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0MB");
    }
}
