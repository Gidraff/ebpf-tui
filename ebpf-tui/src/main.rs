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
use aya::maps::{Array, ring_buf::RingBuf};
use aya::programs::{TracePoint, Xdp, xdp::XdpMode};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ebpf_tui::{
    PANEL_ACCENT, PANEL_NEUTRAL,
    destination::{open_ports_widget, traffic_widget},
    packets::{PacketStore, packet_count_widget, read_packet_count},
    privileged::{
        PrivilegedStore, open_fds_widget, privileged_summary_widget, syscalls_widget,
    },
    system_metrics::SystemMetrics,
};
use ebpf_tui_common::{PacketInfo, SyscallEvent};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveTab {
    Network,
    Privileged,
}

impl ActiveTab {
    fn toggle(self) -> Self {
        match self {
            Self::Network => Self::Privileged,
            Self::Privileged => Self::Network,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    iface: Option<String>,
    mode: AttachModePreference,
    initial_tab: ActiveTab,
    show_help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            iface: None,
            mode: AttachModePreference::Auto,
            initial_tab: ActiveTab::Network,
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
            "--view" => {
                let value = iter
                    .next()
                    .ok_or_else(|| anyhow!("missing value for --view"))?;
                options.initial_tab = match value.as_str() {
                    "network" => ActiveTab::Network,
                    "privileged" => ActiveTab::Privileged,
                    other => anyhow::bail!(
                        "unsupported view '{other}'; expected one of: network, privileged"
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
         \x20     --view <network|privileged>\n\
         \x20                                Initial dashboard tab (default: network)\n\
         \x20 -h, --help                     Print help"
    );
}

fn is_xdp_conflict(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|io_err| {
            matches!(io_err.raw_os_error(), Some(libc::EBUSY | libc::EEXIST))
        })
    }) {
        return true;
    }

    let message = format!("{err:#}");
    message.contains("Device or resource busy")
        || message.contains("os error 16")
        || message.contains("File exists")
        || message.contains("os error 17")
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
            if is_xdp_conflict(&err) {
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
                    if is_xdp_conflict(&default_err) || is_xdp_conflict(&skb_err) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DashboardAction {
    None,
    ToggleTab,
    SwitchTab(ActiveTab),
    CycleFdFilter,
    ToggleUidScope,
    RefreshPrivileged,
    ScrollUp,
    ScrollDown,
    Quit,
}

fn dashboard_action_for_key(key: KeyEvent) -> DashboardAction {
    if key.kind != KeyEventKind::Press {
        return DashboardAction::None;
    }

    match key.code {
        KeyCode::Char('c') | KeyCode::Char('C') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            DashboardAction::Quit
        }
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => DashboardAction::Quit,
        KeyCode::Tab => DashboardAction::ToggleTab,
        KeyCode::Char('1') => DashboardAction::SwitchTab(ActiveTab::Network),
        KeyCode::Char('2') => DashboardAction::SwitchTab(ActiveTab::Privileged),
        KeyCode::Char('f') => DashboardAction::CycleFdFilter,
        KeyCode::Char('u') => DashboardAction::ToggleUidScope,
        KeyCode::Char('r') => DashboardAction::RefreshPrivileged,
        KeyCode::Up | KeyCode::Char('k') => DashboardAction::ScrollUp,
        KeyCode::Down | KeyCode::Char('j') => DashboardAction::ScrollDown,
        _ => DashboardAction::None,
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

fn attach_syscall_tracepoints(ebpf: &mut aya::Ebpf) {
    const TRACEPOINTS: [(&str, &str, &str); 7] = [
        ("trace_openat", "syscalls", "sys_enter_openat"),
        ("trace_openat2", "syscalls", "sys_enter_openat2"),
        ("trace_socket", "syscalls", "sys_enter_socket"),
        ("trace_bind", "syscalls", "sys_enter_bind"),
        ("trace_connect", "syscalls", "sys_enter_connect"),
        ("trace_listen", "syscalls", "sys_enter_listen"),
        ("trace_accept4", "syscalls", "sys_enter_accept4"),
    ];

    for (prog_name, category, tp_name) in TRACEPOINTS {
        let Some(program) = ebpf.program_mut(prog_name) else {
            continue;
        };
        match TryInto::<&mut TracePoint>::try_into(program) {
            Ok(tp) => {
                if let Err(err) = tp.load().and_then(|_| tp.attach(category, tp_name)) {
                    debug!("skipping tracepoint {category}/{tp_name}: {err}");
                }
            }
            Err(err) => {
                debug!("unexpected program type for {prog_name}: {err}");
            }
        }
    }
}

fn set_priv_filter(ebpf: &mut aya::Ebpf, capture_all_uids: bool) {
    if let Some(map) = ebpf.map_mut("PRIV_FILTER")
        && let Ok(mut filter_map) = Array::<_, u8>::try_from(map)
    {
        let value = u8::from(capture_all_uids);
        let _ = filter_map.set(0, &value, 0);
    }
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

    if let Some(map) = ebpf.map_mut("SELF_PID") {
        let mut self_pid_map = Array::<_, u32>::try_from(map)?;
        self_pid_map.set(0, &std::process::id(), 0)?;
    }
    attach_syscall_tracepoints(&mut ebpf);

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
    let mut syscall_events = RingBuf::<aya::maps::MapData>::try_from(
        ebpf.take_map("SYSCALL_EVENTS")
            .context("SYSCALL_EVENTS ring buffer not found")?,
    )?;
    let mut packets = PacketStore::new();
    let mut privileged = PrivilegedStore::new(std::process::id());
    let mut system_metrics = SystemMetrics::new(&iface);
    let mut active_tab = options.initial_tab;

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

        let mut drained_syscalls = 0;
        while drained_syscalls < MAX_RINGBUF_EVENTS_PER_TICK {
            let Some(item) = syscall_events.next() else {
                break;
            };
            if item.len() == std::mem::size_of::<SyscallEvent>() {
                let event =
                    unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<SyscallEvent>()) };
                privileged.record_syscall(&event);
            }
            drained_syscalls += 1;
        }

        packets.refresh_open_ports();
        privileged.refresh_if_due();
        system_metrics.refresh(&iface);

        let packet_count = read_packet_count(&mut ebpf);

        session.terminal.draw(|frame| {
            let area = frame.area();
            let second_row_height = match active_tab {
                ActiveTab::Network => 5,
                ActiveTab::Privileged => 3,
            };

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(second_row_height),
                    Constraint::Min(0),
                ])
                .split(area);

            let net_style = if active_tab == ActiveTab::Network {
                Style::default()
                    .fg(PANEL_ACCENT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(PANEL_NEUTRAL)
            };
            let priv_style = if active_tab == ActiveTab::Privileged {
                Style::default()
                    .fg(PANEL_ACCENT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(PANEL_NEUTRAL)
            };

            let title = Paragraph::new(Line::from(vec![
                Span::styled(" ebpf-tui ", Style::default().fg(PANEL_ACCENT)),
                Span::styled(
                    format!("│ [1] Network ({attached_mode}:{iface})  "),
                    net_style,
                ),
                Span::styled("[2] Privileged Files & Syscalls  ", priv_style),
                Span::styled("│ Tab switch  q/Ctrl+C quit", Style::default().fg(PANEL_NEUTRAL)),
            ]))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(PANEL_ACCENT)),
            );
            frame.render_widget(title, chunks[0]);

            match active_tab {
                ActiveTab::Network => {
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
                }
                ActiveTab::Privileged => {
                    frame.render_widget(privileged_summary_widget(&privileged), chunks[1]);

                    let body = Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
                        .split(chunks[2]);

                    frame.render_widget(open_fds_widget(&privileged), body[0]);
                    frame.render_widget(syscalls_widget(&privileged), body[1]);
                }
            }
        })?;

        if event::poll(Duration::from_millis(100))? {
            let mut should_quit = false;
            loop {
                if let Event::Key(key) = event::read()? {
                    match dashboard_action_for_key(key) {
                        DashboardAction::Quit => {
                            should_quit = true;
                            break;
                        }
                        DashboardAction::ToggleTab => active_tab = active_tab.toggle(),
                        DashboardAction::SwitchTab(tab) => active_tab = tab,
                        DashboardAction::CycleFdFilter if active_tab == ActiveTab::Privileged => {
                            privileged.cycle_filter();
                        }
                        DashboardAction::ToggleUidScope if active_tab == ActiveTab::Privileged => {
                            privileged.capture_all_uids = !privileged.capture_all_uids;
                            set_priv_filter(&mut ebpf, privileged.capture_all_uids);
                        }
                        DashboardAction::RefreshPrivileged
                            if active_tab == ActiveTab::Privileged =>
                        {
                            privileged.refresh_now();
                        }
                        DashboardAction::ScrollUp if active_tab == ActiveTab::Privileged => {
                            privileged.scroll_up();
                        }
                        DashboardAction::ScrollDown if active_tab == ActiveTab::Privileged => {
                            privileged.scroll_down();
                        }
                        _ => {}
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
        let opts =
            parse_cli_args(["ebpf-tui", "--iface", "eth0", "--skb", "--view", "privileged"])
                .unwrap();
        assert_eq!(
            opts,
            CliOptions {
                iface: Some("eth0".to_string()),
                mode: AttachModePreference::Exact(AttachedXdpMode::Skb),
                initial_tab: ActiveTab::Privileged,
                show_help: false,
            }
        );

        let opts = parse_cli_args(["ebpf-tui", "-i", "veth0", "--mode", "driver"]).unwrap();
        assert_eq!(
            opts,
            CliOptions {
                iface: Some("veth0".to_string()),
                mode: AttachModePreference::Exact(AttachedXdpMode::Driver),
                initial_tab: ActiveTab::Network,
                show_help: false,
            }
        );

        assert!(parse_cli_args(["ebpf-tui", "--mode", "invalid"]).is_err());
        assert!(parse_cli_args(["ebpf-tui", "--view", "invalid"]).is_err());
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
    fn key_handlers_support_ctrl_c_tabs_and_ignore_releases() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(select_action_for_key(ctrl_c), SelectAction::Quit);
        assert_eq!(dashboard_action_for_key(ctrl_c), DashboardAction::Quit);

        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(select_action_for_key(esc), SelectAction::Quit);
        assert_eq!(dashboard_action_for_key(esc), DashboardAction::Quit);

        let tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(dashboard_action_for_key(tab), DashboardAction::ToggleTab);

        let key_2 = KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE);
        assert_eq!(
            dashboard_action_for_key(key_2),
            DashboardAction::SwitchTab(ActiveTab::Privileged)
        );

        let key_f = KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE);
        assert_eq!(
            dashboard_action_for_key(key_f),
            DashboardAction::CycleFdFilter
        );

        let mut release_q = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        release_q.kind = KeyEventKind::Release;
        assert_eq!(select_action_for_key(release_q), SelectAction::None);
        assert_eq!(dashboard_action_for_key(release_q), DashboardAction::None);
    }
}
