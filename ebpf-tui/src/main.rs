// use anyhow::{Context as _, Ok};
use std::ffi::CString;

use anyhow::Context as _;
use aya::programs::{Xdp, xdp::XdpMode};

#[rustfmt::skip]
use log::{debug, warn};
use std::{convert::TryFrom, fs, io, time::Duration};

use aya::maps::ring_buf::RingBuf;
use crossterm::{
    event::{self, Event, KeyCode},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ebpf_tui::{
    PANEL_ACCENT, PANEL_NEUTRAL,
    destination::{open_ports_widget, traffic_widget},
    packets::{PacketStore, packet_count_widget, read_packet_count},
    system_metrics::SystemMetrics,
};
use ebpf_tui_common::PacketInfo;
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};

struct TerminalSession {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalSession {
    fn new() -> anyhow::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error.into());
        }

        match Terminal::new(CrosstermBackend::new(stdout)) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(error) => {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                Err(error.into())
            }
        }
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn available_interfaces() -> anyhow::Result<Vec<String>> {
    let entries =
        fs::read_dir("/sys/class/net").context("failed to enumerate network interfaces")?;
    let mut interfaces = entries
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, _>>()
        .context("failed to read network interface entry")?;
    interfaces.sort_unstable();

    if interfaces.is_empty() {
        anyhow::bail!("no network interfaces found");
    }

    Ok(interfaces)
}

fn select_interface(interfaces: &[String]) -> anyhow::Result<Option<String>> {
    let mut session = TerminalSession::new()?;
    let mut selected = 0;

    loop {
        session.terminal.draw(|frame| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(0), Constraint::Length(3)])
                .split(frame.area());
            let items = interfaces
                .iter()
                .map(|interface| ListItem::new(interface.as_str()))
                .collect::<Vec<_>>();
            let list = List::new(items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(PANEL_ACCENT))
                        .title(" Select network interface "),
                )
                .highlight_style(
                    Style::default()
                        .fg(PANEL_ACCENT)
                        .add_modifier(Modifier::BOLD),
                )
                .highlight_symbol("> ");
            let mut state = ListState::default().with_selected(Some(selected));
            frame.render_stateful_widget(list, chunks[0], &mut state);
            frame.render_widget(
                Paragraph::new("Up/Down or j/k to select  Enter to monitor  q to quit")
                    .block(Block::default().borders(Borders::ALL)),
                chunks[1],
            );
        })?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = selected.checked_sub(1).unwrap_or(interfaces.len() - 1);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        selected = (selected + 1) % interfaces.len();
                    }
                    KeyCode::Enter => return Ok(Some(interfaces[selected].clone())),
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(None),
                    _ => {}
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let interfaces = available_interfaces()?;
    let Some(iface) = select_interface(&interfaces)? else {
        return Ok(());
    };

    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/ebpf-tui"
    )))?;

    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )?
            };
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    // ── XDP attach ───
    let program: &mut Xdp = ebpf.program_mut("ebpf_tui").unwrap().try_into()?;
    program.load()?;

    let c_iface =
        CString::new(iface.clone()).context("Invalid interface name contains null bytes")?;

    program.attach(c_iface.as_c_str(), XdpMode::default())
        .context("failed to attach the XDP program with default flags - try changing XdpFlags::default() to XdpFlags::SKB_MODE")?;

    let mut session = TerminalSession::new()?;
    let mut packet_events = RingBuf::<aya::maps::MapData>::try_from(
        ebpf.take_map("PACKET_EVENTS")
            .context("PACKET_EVENTS ring buffer not found")?,
    )?;
    let mut packets = PacketStore::new();
    let mut system_metrics = SystemMetrics::new(&iface);

    loop {
        while let Some(item) = packet_events.next() {
            if item.len() == std::mem::size_of::<PacketInfo>() {
                let packet =
                    unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<PacketInfo>()) };
                packets.record(packet);
            }
        }

        packets.refresh_open_ports();
        system_metrics.refresh(&iface);

        let packet_count = read_packet_count(&mut ebpf);

        session.terminal.draw(|frame| {
            let area = frame.area();

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(5),
                    Constraint::Min(0),
                ])
                .split(area);

            let title = Paragraph::new(Line::from(vec![
                Span::styled(" ebpf-tui ", Style::default().fg(PANEL_ACCENT)),
                Span::styled("│ XDP on: ", Style::default().fg(PANEL_NEUTRAL)),
                Span::styled(iface.as_str(), Style::default().fg(PANEL_ACCENT)),
                Span::styled("  │  q to quit", Style::default().fg(PANEL_NEUTRAL)),
            ]))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(PANEL_ACCENT)),
            );
            frame.render_widget(title, chunks[0]);

            let counter_row = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
                .split(chunks[1]);

            frame.render_widget(packet_count_widget(packet_count), counter_row[0]);
            frame.render_widget(system_metrics.widget(), counter_row[1]);

            let body = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
                .split(chunks[2]);

            frame.render_widget(traffic_widget(&packets), body[0]);
            frame.render_widget(open_ports_widget(&packets), body[1]);
        })?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if key.code == KeyCode::Char('q') {
                    break;
                }
            }
        }
    }

    Ok(())
}
