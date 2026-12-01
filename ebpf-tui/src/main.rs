use std::{
    convert::TryFrom,
    env,
    ffi::CString,
    fmt, fs, io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, anyhow};
use aya::maps::ring_buf::RingBuf;
use aya::programs::{Xdp, xdp::XdpMode};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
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
use log::debug;
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
};
use tokio::signal::unix::{SignalKind, signal};

const MAX_RINGBUF_EVENTS_PER_TICK: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachedXdpMode {
    Default,
    Skb,
    Driver,
}

impl AttachedXdpMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Skb => "skb",
            Self::Driver => "driver",
        }
    }
}

impl fmt::Display for AttachedXdpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<AttachedXdpMode> for XdpMode {
    fn from(mode: AttachedXdpMode) -> Self {
        match mode {
            AttachedXdpMode::Default => XdpMode::default(),
            AttachedXdpMode::Skb => XdpMode::Skb,
            AttachedXdpMode::Driver => XdpMode::Driver,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachModePreference {
    Auto,
    Exact(AttachedXdpMode),
}

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    iface: Option<String>,
    mode: AttachModePreference,
    show_help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            iface: None,
            mode: AttachModePreference::Auto,
            show_help: false,
        }
    }
}

fn parse_cli_args<I, S>(args: I) -> anyhow::Result<CliOptions>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut options = CliOptions::default();
    let mut iter = args.into_iter().map(Into::into);
    let _program_name = iter.next();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                options.show_help = true;
            }
            "-i" | "--iface" => {
                let value = iter
                    .next()
                    .ok_or_else(|| anyhow!("missing value for {arg}"))?;
                options.iface = Some(value);
            }
            "--skb" => {
                options.mode = AttachModePreference::Exact(AttachedXdpMode::Skb);
            }
            "--mode" => {
                let value = iter
                    .next()
                    .ok_or_else(|| anyhow!("missing value for --mode"))?;
                options.mode = match value.as_str() {
                    "auto" => AttachModePreference::Auto,
                    "default" => AttachModePreference::Exact(AttachedXdpMode::Default),
                    "skb" => AttachModePreference::Exact(AttachedXdpMode::Skb),
                    "driver" => AttachModePreference::Exact(AttachedXdpMode::Driver),
                    other => anyhow::bail!(
                        "unsupported XDP mode '{other}'; expected one of: auto, default, skb, driver"
                    ),
                };
            }
            other => {
                anyhow::bail!("unknown argument '{other}' (run with --help for usage)");
            }
        }
    }

    Ok(options)
}

fn print_usage() {
    println!(
        "Usage: ebpf-tui [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 -i, --iface <NAME>             Network interface to monitor\n\
         \x20     --mode <auto|default|skb|driver>\n\
         \x20                                XDP attach mode (default: auto, falls back to skb)\n\
         \x20     --skb                      Shorthand for --mode skb\n\
         \x20 -h, --help                     Print help"
    );
}

fn is_ebusy(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_err| io_err.raw_os_error() == Some(libc::EBUSY))
    }) {
        return true;
    }

    let message = format!("{err:#}");
    message.contains("Device or resource busy") || message.contains("os error 16")
}

fn ebusy_hint(iface: &str) -> String {
    format!(
        "Another XDP program or bpf_link may already be attached to '{iface}'. \
         Inspect with `sudo bpftool net list` and `ip -d link show dev {iface}`, \
         stop any process holding the bpf_link, or clear legacy XDP attachments with \
         `sudo ip link set dev {iface} xdp off`."
    )
}

fn attach_xdp_with_mode<T, F>(
    iface: &str,
    preference: AttachModePreference,
    mut attach_fn: F,
) -> anyhow::Result<(AttachedXdpMode, T)>
where
    F: FnMut(AttachedXdpMode) -> anyhow::Result<T>,
{
    match preference {
        AttachModePreference::Exact(mode) => attach_fn(mode).map(|link| (mode, link)).map_err(|err| {
            if is_ebusy(&err) {
                err.context(format!(
                    "failed to attach XDP program to '{iface}' in {mode} mode. {}",
                    ebusy_hint(iface)
                ))
            } else if mode != AttachedXdpMode::Skb {
                err.context(format!(
                    "failed to attach XDP program to '{iface}' in {mode} mode; try `--mode skb` (XdpMode::Skb)"
                ))
            } else {
                err.context(format!(
                    "failed to attach XDP program to '{iface}' in skb mode"
                ))
            }
        }),
        AttachModePreference::Auto => match attach_fn(AttachedXdpMode::Default) {
            Ok(link) => Ok((AttachedXdpMode::Default, link)),
            Err(default_err) => match attach_fn(AttachedXdpMode::Skb) {
                Ok(link) => Ok((AttachedXdpMode::Skb, link)),
                Err(skb_err) => {
                    if is_ebusy(&default_err) || is_ebusy(&skb_err) {
                        Err(skb_err.context(format!(
                            "failed to attach XDP program to '{iface}' in default mode ({default_err:#}) and XdpMode::Skb fallback. {}",
                            ebusy_hint(iface)
                        )))
                    } else {
                        Err(skb_err.context(format!(
                            "failed to attach XDP program to '{iface}' in default mode ({default_err:#}) and XdpMode::Skb fallback"
                        )))
                    }
                }
            },
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectAction {
    None,
    MoveUp,
    MoveDown,
    Select,
    Quit,
}

fn select_action_for_key(key: KeyEvent) -> SelectAction {
    if key.kind != KeyEventKind::Press {
        return SelectAction::None;
    }

    match key.code {
        KeyCode::Char('c') | KeyCode::Char('C') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            SelectAction::Quit
        }
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => SelectAction::Quit,
        KeyCode::Up | KeyCode::Char('k') => SelectAction::MoveUp,
        KeyCode::Down | KeyCode::Char('j') => SelectAction::MoveDown,
        KeyCode::Enter => SelectAction::Select,
        _ => SelectAction::None,
    }
}

fn should_quit_dashboard(key: KeyEvent) -> bool {
    if key.kind != KeyEventKind::Press {
        return false;
    }

    match key.code {
        KeyCode::Char('c') | KeyCode::Char('C') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            true
        }
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => true,
        _ => false,
    }
}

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

fn select_interface(interfaces: &[String], shutdown: &AtomicBool) -> anyhow::Result<Option<String>> {
    let mut session = TerminalSession::new()?;
    let mut selected = 0;

    loop {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(None);
        }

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
                Paragraph::new("Up/Down or j/k to select  Enter to monitor  q / Ctrl+C to quit")
                    .block(Block::default().borders(Borders::ALL)),
                chunks[1],
            );
        })?;

        if event::poll(Duration::from_millis(100))? {
            loop {
                if let Event::Key(key) = event::read()? {
                    match select_action_for_key(key) {
                        SelectAction::MoveUp => {
                            selected = selected.checked_sub(1).unwrap_or(interfaces.len() - 1);
                        }
                        SelectAction::MoveDown => {
                            selected = (selected + 1) % interfaces.len();
                        }
                        SelectAction::Select => return Ok(Some(interfaces[selected].clone())),
                        SelectAction::Quit => return Ok(None),
                        SelectAction::None => {}
                    }
                }
                if !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
    }
}

fn spawn_shutdown_watcher() -> Arc<AtomicBool> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_flag = Arc::clone(&shutdown);

    tokio::spawn(async move {
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();

        tokio::select! {
            _ = async {
                if let Some(ref mut stream) = sigint {
                    stream.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut stream) = sigterm {
                    stream.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }

        shutdown_flag.store(true, Ordering::Relaxed);
    });

    shutdown
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let options = parse_cli_args(env::args())?;
    if options.show_help {
        print_usage();
        return Ok(());
    }

    let shutdown = spawn_shutdown_watcher();

    let interfaces = available_interfaces()?;
    let iface = match options.iface {
        Some(requested) => {
            if !interfaces.iter().any(|candidate| candidate == &requested) {
                anyhow::bail!(
                    "network interface '{requested}' not found (available: {})",
                    interfaces.join(", ")
                );
            }
            requested
        }
        None => match select_interface(&interfaces, &shutdown)? {
            Some(selected) => selected,
            None => return Ok(()),
        },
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
            debug!("eBPF logger unavailable: {e}");
        }
        Ok(logger) => {
            let mut logger = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    logger,
                    tokio::io::Interest::READABLE,
                )?
            };
            tokio::task::spawn(async move {
                while let Ok(mut guard) = logger.readable_mut().await {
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

    let (attached_mode, ()) = attach_xdp_with_mode(&iface, options.mode, |mode| {
        program.attach(c_iface.as_c_str(), mode.into())?;
        Ok(())
    })?;

    let mut session = TerminalSession::new()?;
    let mut packet_events = RingBuf::<aya::maps::MapData>::try_from(
        ebpf.take_map("PACKET_EVENTS")
            .context("PACKET_EVENTS ring buffer not found")?,
    )?;
    let mut packets = PacketStore::new();
    let mut system_metrics = SystemMetrics::new(&iface);

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }

        let mut drained = 0;
        while drained < MAX_RINGBUF_EVENTS_PER_TICK {
            let Some(item) = packet_events.next() else {
                break;
            };
            if item.len() == std::mem::size_of::<PacketInfo>() {
                let packet =
                    unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<PacketInfo>()) };
                packets.record(packet);
            }
            drained += 1;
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
                Span::styled(
                    format!("│ XDP ({attached_mode}) on: "),
                    Style::default().fg(PANEL_NEUTRAL),
                ),
                Span::styled(iface.as_str(), Style::default().fg(PANEL_ACCENT)),
                Span::styled("  │  q / Ctrl+C to quit", Style::default().fg(PANEL_NEUTRAL)),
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
            let mut should_quit = false;
            loop {
                if let Event::Key(key) = event::read()? {
                    if should_quit_dashboard(key) {
                        should_quit = true;
                        break;
                    }
                }
                if !event::poll(Duration::ZERO)? {
                    break;
                }
            }
            if should_quit {
                break;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_options() {
        let opts = parse_cli_args(["ebpf-tui", "--iface", "eth0", "--skb"]).unwrap();
        assert_eq!(
            opts,
            CliOptions {
                iface: Some("eth0".to_string()),
                mode: AttachModePreference::Exact(AttachedXdpMode::Skb),
                show_help: false,
            }
        );

        let opts = parse_cli_args(["ebpf-tui", "-i", "veth0", "--mode", "driver"]).unwrap();
        assert_eq!(
            opts,
            CliOptions {
                iface: Some("veth0".to_string()),
                mode: AttachModePreference::Exact(AttachedXdpMode::Driver),
                show_help: false,
            }
        );

        assert!(parse_cli_args(["ebpf-tui", "--mode", "invalid"]).is_err());
        assert!(parse_cli_args(["ebpf-tui", "--iface"]).is_err());
    }

    #[test]
    fn attach_auto_falls_back_to_skb() {
        let mut attempts = Vec::new();
        let result = attach_xdp_with_mode("eth0", AttachModePreference::Auto, |mode| {
            attempts.push(mode);
            match mode {
                AttachedXdpMode::Default => Err(anyhow!("operation not supported")),
                AttachedXdpMode::Skb => Ok("skb-link"),
                AttachedXdpMode::Driver => unreachable!(),
            }
        })
        .unwrap();

        assert_eq!(attempts, vec![AttachedXdpMode::Default, AttachedXdpMode::Skb]);
        assert_eq!(result, (AttachedXdpMode::Skb, "skb-link"));
    }

    #[test]
    fn attach_auto_reports_ebusy_guidance_when_both_fail() {
        let err = attach_xdp_with_mode::<(), _>("eth0", AttachModePreference::Auto, |_| {
            Err(io::Error::from_raw_os_error(libc::EBUSY).into())
        })
        .unwrap_err();

        let rendered = format!("{err:#}");
        assert!(rendered.contains("bpftool net list"));
        assert!(rendered.contains("ip -d link show dev eth0"));
        assert!(rendered.contains("XdpMode::Skb"));
    }

    #[test]
    fn attach_exact_does_not_fall_back() {
        let mut attempts = Vec::new();
        let err = attach_xdp_with_mode::<(), _>(
            "eth0",
            AttachModePreference::Exact(AttachedXdpMode::Driver),
            |mode| {
                attempts.push(mode);
                Err(anyhow!("unsupported"))
            },
        )
        .unwrap_err();

        assert_eq!(attempts, vec![AttachedXdpMode::Driver]);
        assert!(format!("{err:#}").contains("--mode skb"));
    }

    #[test]
    fn key_handlers_support_ctrl_c_and_ignore_releases() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(select_action_for_key(ctrl_c), SelectAction::Quit);
        assert!(should_quit_dashboard(ctrl_c));

        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(select_action_for_key(esc), SelectAction::Quit);
        assert!(should_quit_dashboard(esc));

        let mut release_q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        release_q.kind = KeyEventKind::Release;
        assert_eq!(select_action_for_key(release_q), SelectAction::None);
        assert!(!should_quit_dashboard(release_q));
    }
}
