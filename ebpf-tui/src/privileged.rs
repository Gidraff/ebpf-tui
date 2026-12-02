use std::{
    collections::{HashMap, VecDeque},
    fs,
    net::{Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

use ebpf_tui_common::{
    SYSCALL_ACCEPT4, SYSCALL_BIND, SYSCALL_CONNECT, SYSCALL_LISTEN, SYSCALL_OPENAT,
    SYSCALL_OPENAT2, SYSCALL_SOCKET, SyscallEvent,
};
use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

use crate::{PANEL_ACCENT, PANEL_NEUTRAL};

const MAX_SYSCALL_HISTORY: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdKind {
    Socket,
    File,
    Device,
    PipeOrFifo,
    AnonInode,
}

impl FdKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Socket => "SOCKET",
            Self::File => "FILE",
            Self::Device => "DEV",
            Self::PipeOrFifo => "PIPE",
            Self::AnonInode => "ANON",
        }
    }

    pub fn is_file_or_device(self) -> bool {
        matches!(self, Self::File | Self::Device)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdFilter {
    All,
    SocketsOnly,
    FilesOnly,
}

impl FdFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::SocketsOnly,
            Self::SocketsOnly => Self::FilesOnly,
            Self::FilesOnly => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::SocketsOnly => "Sockets",
            Self::FilesOnly => "Files/Devices",
        }
    }

    pub fn matches(self, kind: FdKind) -> bool {
        match self {
            Self::All => true,
            Self::SocketsOnly => kind == FdKind::Socket,
            Self::FilesOnly => kind.is_file_or_device(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessPrivilege {
    pub pid: u32,
    pub comm: String,
    pub uid: u32,
    pub euid: u32,
    pub cap_eff: u64,
}

impl ProcessPrivilege {
    pub fn is_high_privilege(&self) -> bool {
        self.uid == 0 || self.euid == 0 || self.cap_eff != 0
    }

    pub fn privilege_label(&self) -> &'static str {
        if self.uid == 0 && self.euid == 0 {
            "root"
        } else if self.euid == 0 {
            "euid=0"
        } else if self.uid == 0 {
            "uid=0"
        } else {
            "caps"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenFdEntry {
    pub pid: u32,
    pub comm: String,
    pub privilege: &'static str,
    pub fd: i32,
    pub kind: FdKind,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallRecord {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub syscall: &'static str,
    pub detail: String,
    pub is_socket: bool,
}

pub struct PrivilegedStore {
    pub self_pid: u32,
    pub privileged_processes: usize,
    pub open_fds: Vec<OpenFdEntry>,
    pub syscalls: VecDeque<SyscallRecord>,
    pub socket_inodes: HashMap<u64, String>,
    pub filter: FdFilter,
    pub scroll_offset: usize,
    pub capture_all_uids: bool,
    last_scan: Instant,
}

impl PrivilegedStore {
    pub fn new(self_pid: u32) -> Self {
        let mut store = Self {
            self_pid,
            privileged_processes: 0,
            open_fds: Vec::new(),
            syscalls: VecDeque::with_capacity(MAX_SYSCALL_HISTORY),
            socket_inodes: HashMap::new(),
            filter: FdFilter::All,
            scroll_offset: 0,
            capture_all_uids: false,
            last_scan: Instant::now() - Duration::from_secs(10),
        };
        store.refresh_now();
        store
    }

    pub fn refresh_if_due(&mut self) {
        if self.last_scan.elapsed() >= Duration::from_secs(2) {
            self.refresh_now();
        }
    }

    pub fn refresh_now(&mut self) {
        self.socket_inodes = read_socket_inodes();
        let (proc_count, entries) = scan_privileged_open_fds(self.self_pid, &self.socket_inodes);
        self.privileged_processes = proc_count;
        self.open_fds = entries;
        self.clamp_scroll();
        self.last_scan = Instant::now();
    }

    pub fn cycle_filter(&mut self) {
        self.filter = self.filter.next();
        self.scroll_offset = 0;
    }

    pub fn scroll_up(&mut self) {
        self.scroll_offset = self.scroll_offset.saturating_sub(1);
    }

    pub fn scroll_down(&mut self) {
        let len = self.filtered_open_fds().len();
        if len > 0 {
            self.scroll_offset = (self.scroll_offset + 1).min(len - 1);
        }
    }

    fn clamp_scroll(&mut self) {
        let len = self.filtered_open_fds().len();
        if len == 0 {
            self.scroll_offset = 0;
        } else if self.scroll_offset >= len {
            self.scroll_offset = len - 1;
        }
    }

    pub fn filtered_open_fds(&self) -> Vec<&OpenFdEntry> {
        self.open_fds
            .iter()
            .filter(|entry| self.filter.matches(entry.kind))
            .collect()
    }

    pub fn record_syscall(&mut self, event: &SyscallEvent) {
        let comm = decode_c_bytes(&event.comm);
        let fd_resolved = if event.fd >= 0
            && matches!(
                event.kind,
                SYSCALL_BIND | SYSCALL_CONNECT | SYSCALL_LISTEN | SYSCALL_ACCEPT4
            ) {
            resolve_proc_fd(event.pid, event.fd, &self.socket_inodes)
        } else {
            None
        };

        let record = build_syscall_record(event, comm, fd_resolved.as_deref());
        if self.syscalls.len() == MAX_SYSCALL_HISTORY {
            self.syscalls.pop_front();
        }
        self.syscalls.push_back(record);
    }
}

pub fn decode_c_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub fn syscall_name(kind: u8) -> &'static str {
    match kind {
        SYSCALL_OPENAT => "openat",
        SYSCALL_OPENAT2 => "openat2",
        SYSCALL_SOCKET => "socket",
        SYSCALL_BIND => "bind",
        SYSCALL_CONNECT => "connect",
        SYSCALL_LISTEN => "listen",
        SYSCALL_ACCEPT4 => "accept4",
        _ => "unknown",
    }
}

pub fn format_open_flags(flags: u64) -> &'static str {
    match flags & 0x3 {
        0 => "RO",
        1 => "WO",
        2 => "RW",
        _ => "?",
    }
}

pub fn format_socket_family(family: u64) -> &'static str {
    match family {
        1 => "AF_UNIX",
        2 => "AF_INET",
        10 => "AF_INET6",
        16 => "AF_NETLINK",
        17 => "AF_PACKET",
        _ => "AF_OTHER",
    }
}

pub fn format_socket_type(sock_type: u64) -> &'static str {
    match sock_type & 0xf {
        1 => "SOCK_STREAM",
        2 => "SOCK_DGRAM",
        3 => "SOCK_RAW",
        5 => "SOCK_SEQPACKET",
        _ => "SOCK_OTHER",
    }
}

pub fn build_syscall_record(
    event: &SyscallEvent,
    comm: String,
    resolved_fd: Option<&str>,
) -> SyscallRecord {
    let syscall = syscall_name(event.kind);
    let (detail, is_socket) = match event.kind {
        SYSCALL_OPENAT => {
            let len = usize::from(event.path_len).min(event.path.len());
            let path = decode_c_bytes(&event.path[..len]);
            let mode = format_open_flags(event.arg1);
            (format!("[{mode}] {path}"), false)
        }
        SYSCALL_OPENAT2 => {
            let len = usize::from(event.path_len).min(event.path.len());
            let path = decode_c_bytes(&event.path[..len]);
            (path, false)
        }
        SYSCALL_SOCKET => (
            format!(
                "{} / {} (proto={})",
                format_socket_family(event.arg1),
                format_socket_type(event.arg2),
                event.arg3
            ),
            true,
        ),
        SYSCALL_BIND | SYSCALL_CONNECT | SYSCALL_ACCEPT4 => {
            let detail = match resolved_fd {
                Some(target) => format!("fd={} ({target})", event.fd),
                None => format!("fd={}", event.fd),
            };
            (detail, true)
        }
        SYSCALL_LISTEN => {
            let detail = match resolved_fd {
                Some(target) => format!("fd={} backlog={} ({target})", event.fd, event.arg1),
                None => format!("fd={} backlog={}", event.fd, event.arg1),
            };
            (detail, true)
        }
        _ => (format!("arg1={}", event.arg1), false),
    };

    SyscallRecord {
        pid: event.pid,
        uid: event.uid,
        comm,
        syscall,
        detail,
        is_socket,
    }
}

pub fn parse_proc_status(pid: u32, contents: &str) -> Option<ProcessPrivilege> {
    let mut comm = None;
    let mut uid = None;
    let mut euid = None;
    let mut cap_eff = None;

    for line in contents.lines() {
        if let Some(value) = line.strip_prefix("Name:") {
            comm = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Uid:") {
            let mut fields = value.split_whitespace();
            uid = fields.next().and_then(|s| s.parse::<u32>().ok());
            euid = fields.next().and_then(|s| s.parse::<u32>().ok());
        } else if let Some(value) = line.strip_prefix("CapEff:") {
            cap_eff = u64::from_str_radix(value.trim(), 16).ok();
        }
    }

    Some(ProcessPrivilege {
        pid,
        comm: comm?,
        uid: uid?,
        euid: euid?,
        cap_eff: cap_eff.unwrap_or(0),
    })
}

fn parse_proc_ip_port(token: &str, is_v6: bool) -> Option<String> {
    let (ip_hex, port_hex) = token.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        return Some(format!("{ip}:{port}"));
    }

    if ip_hex.len() != 32 {
        return None;
    }

    let mut bytes = [0_u8; 16];
    for (idx, chunk) in bytes.chunks_exact_mut(4).enumerate() {
        let start = idx * 8;
        let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    let ip = Ipv6Addr::from(bytes);
    Some(format!("[{ip}]:{port}"))
}

fn proc_tcp_state_name(state: &str) -> &'static str {
    if state.eq_ignore_ascii_case("0A") {
        "LISTEN"
    } else if state.eq_ignore_ascii_case("01") {
        "ESTAB"
    } else if state.eq_ignore_ascii_case("07") {
        "BOUND"
    } else if state.eq_ignore_ascii_case("06") {
        "TIME_WAIT"
    } else {
        "OTHER"
    }
}

pub fn parse_proc_net_sockets(
    contents: &str,
    proto: &str,
    is_v6: bool,
    map: &mut HashMap<u64, String>,
) {
    for line in contents.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 10 {
            continue;
        }
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let local = parse_proc_ip_port(fields[1], is_v6).unwrap_or_else(|| fields[1].to_string());
        let remote = parse_proc_ip_port(fields[2], is_v6).unwrap_or_else(|| fields[2].to_string());
        let state = proc_tcp_state_name(fields[3]);
        map.insert(inode, format!("{proto} {local} -> {remote} ({state})"));
    }
}

pub fn parse_proc_net_unix(contents: &str, map: &mut HashMap<u64, String>) {
    for line in contents.lines().skip(1) {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 7 {
            continue;
        }
        let Ok(inode) = fields[6].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let path = fields.get(7).copied().unwrap_or("(unnamed)");
        map.insert(inode, format!("UNIX {path}"));
    }
}

pub fn read_socket_inodes() -> HashMap<u64, String> {
    let mut map = HashMap::new();

    for (path, proto, is_v6) in [
        ("/proc/net/tcp", "TCP", false),
        ("/proc/net/tcp6", "TCP6", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP6", true),
    ] {
        if let Ok(contents) = fs::read_to_string(path) {
            parse_proc_net_sockets(&contents, proto, is_v6, &mut map);
        }
    }

    if let Ok(contents) = fs::read_to_string("/proc/net/unix") {
        parse_proc_net_unix(&contents, &mut map);
    }

    map
}

pub fn classify_fd_target(
    raw_target: &str,
    socket_inodes: &HashMap<u64, String>,
) -> (FdKind, String) {
    if let Some(inode_str) = raw_target
        .strip_prefix("socket:[")
        .and_then(|s| s.strip_suffix(']'))
    {
        if let Ok(inode) = inode_str.parse::<u64>()
            && let Some(resolved) = socket_inodes.get(&inode)
        {
            return (FdKind::Socket, resolved.clone());
        }
        return (FdKind::Socket, raw_target.to_string());
    }

    if raw_target.starts_with("pipe:[") {
        return (FdKind::PipeOrFifo, raw_target.to_string());
    }

    if raw_target.starts_with("anon_inode:") {
        return (FdKind::AnonInode, raw_target.to_string());
    }

    if raw_target.starts_with("/dev/") {
        return (FdKind::Device, raw_target.to_string());
    }

    (FdKind::File, raw_target.to_string())
}

fn resolve_proc_fd(pid: u32, fd: i64, socket_inodes: &HashMap<u64, String>) -> Option<String> {
    let link = fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()?;
    let raw = link.to_string_lossy();
    let (_, resolved) = classify_fd_target(&raw, socket_inodes);
    Some(resolved)
}

fn scan_privileged_open_fds(
    self_pid: u32,
    socket_inodes: &HashMap<u64, String>,
) -> (usize, Vec<OpenFdEntry>) {
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return (0, Vec::new());
    };

    let mut priv_procs = 0_usize;
    let mut open_fds = Vec::new();

    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }

        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        let Some(proc_priv) = parse_proc_status(pid, &status) else {
            continue;
        };
        if !proc_priv.is_high_privilege() {
            continue;
        }

        priv_procs += 1;
        let privilege = proc_priv.privilege_label();

        let Ok(fd_entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd_entry in fd_entries.flatten() {
            let Ok(fd) = fd_entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let Ok(target_path) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let raw_target = target_path.to_string_lossy();
            let (kind, target) = classify_fd_target(&raw_target, socket_inodes);
            open_fds.push(OpenFdEntry {
                pid,
                comm: proc_priv.comm.clone(),
                privilege,
                fd,
                kind,
                target,
            });
        }
    }

    open_fds.sort_unstable_by(|a, b| a.pid.cmp(&b.pid).then_with(|| a.fd.cmp(&b.fd)));
    (priv_procs, open_fds)
}

pub fn privileged_summary_widget(store: &PrivilegedStore) -> Paragraph<'static> {
    let socket_count = store
        .open_fds
        .iter()
        .filter(|entry| entry.kind == FdKind::Socket)
        .count();
    let uid_scope = if store.capture_all_uids {
        "all UIDs"
    } else {
        "uid=0"
    };

    Paragraph::new(vec![Line::from(vec![
        Span::styled(" Privileged Procs: ", Style::default().fg(PANEL_NEUTRAL)),
        Span::styled(
            store.privileged_processes.to_string(),
            Style::default()
                .fg(PANEL_ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("   Open FDs: ", Style::default().fg(PANEL_NEUTRAL)),
        Span::styled(
            store.open_fds.len().to_string(),
            Style::default().fg(PANEL_ACCENT),
        ),
        Span::styled("   Open Sockets: ", Style::default().fg(PANEL_NEUTRAL)),
        Span::styled(socket_count.to_string(), Style::default().fg(Color::Green)),
        Span::styled("   Filter [f]: ", Style::default().fg(PANEL_NEUTRAL)),
        Span::styled(store.filter.label(), Style::default().fg(PANEL_ACCENT)),
        Span::styled(
            format!("   Syscall Scope [u]: {uid_scope}"),
            Style::default().fg(PANEL_NEUTRAL),
        ),
    ])])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(" Privileged Process & FD Summary ")
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}

pub fn open_fds_widget(store: &PrivilegedStore) -> Paragraph<'static> {
    let filtered = store.filtered_open_fds();
    let lines = filtered
        .into_iter()
        .skip(store.scroll_offset)
        .take(24)
        .map(|entry| {
            let kind_color = match entry.kind {
                FdKind::Socket => Color::Green,
                FdKind::Device | FdKind::File => PANEL_ACCENT,
                FdKind::PipeOrFifo | FdKind::AnonInode => PANEL_NEUTRAL,
            };
            Line::from(vec![
                Span::styled(
                    format!("{:>6} {:<15} {:<6} ", entry.pid, entry.comm, entry.privilege),
                    Style::default().fg(PANEL_NEUTRAL),
                ),
                Span::styled(
                    format!("fd:{:<4} {:<6} ", entry.fd, entry.kind.label()),
                    Style::default().fg(kind_color).add_modifier(Modifier::BOLD),
                ),
                Span::raw(entry.target.clone()),
            ])
        })
        .collect::<Vec<_>>();

    Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(format!(
                " Open Files & Sockets ({}) [j/k scroll, f filter] ",
                store.filter.label()
            ))
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}

pub fn syscalls_widget(store: &PrivilegedStore) -> Paragraph<'static> {
    let lines = store
        .syscalls
        .iter()
        .rev()
        .take(24)
        .map(|record| {
            let syscall_color = if record.is_socket {
                Color::Green
            } else {
                PANEL_ACCENT
            };
            Line::from(vec![
                Span::styled(
                    format!("{:>6} {:<15} uid:{:<5} ", record.pid, record.comm, record.uid),
                    Style::default().fg(PANEL_NEUTRAL),
                ),
                Span::styled(
                    format!("{:<8} ", record.syscall),
                    Style::default()
                        .fg(syscall_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(record.detail.clone()),
            ])
        })
        .collect::<Vec<_>>();

    Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PANEL_ACCENT))
            .title(" Live Syscalls (openat/openat2/socket/bind/connect/listen/accept4) ")
            .title_style(Style::default().fg(PANEL_NEUTRAL)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_status_and_detects_privileges() {
        let root_status = "\
Name:\tsshd
Umask:\t0022
State:\tS (sleeping)
Pid:\t1024
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
CapEff:\t000001ffffffffff
";
        let root_proc = parse_proc_status(1024, root_status).unwrap();
        assert_eq!(root_proc.comm, "sshd");
        assert!(root_proc.is_high_privilege());
        assert_eq!(root_proc.privilege_label(), "root");

        let cap_status = "\
Name:\tping
Uid:\t1000\t1000\t1000\t1000
CapEff:\t0000000000002000
";
        let cap_proc = parse_proc_status(2048, cap_status).unwrap();
        assert!(cap_proc.is_high_privilege());
        assert_eq!(cap_proc.privilege_label(), "caps");

        let user_status = "\
Name:\tbash
Uid:\t1000\t1000\t1000\t1000
CapEff:\t0000000000000000
";
        let user_proc = parse_proc_status(3000, user_status).unwrap();
        assert!(!user_proc.is_high_privilege());
    }

    #[test]
    fn parses_proc_net_tcp_udp_and_unix_inodes() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 42424
";
        let unix = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 99887 /run/systemd/private
";
        let mut map = HashMap::new();
        parse_proc_net_sockets(tcp, "TCP", false, &mut map);
        parse_proc_net_unix(unix, &mut map);

        assert_eq!(
            map.get(&42424).map(String::as_str),
            Some("TCP 127.0.0.1:22 -> 0.0.0.0:0 (LISTEN)")
        );
        assert_eq!(
            map.get(&99887).map(String::as_str),
            Some("UNIX /run/systemd/private")
        );

        let (kind, target) = classify_fd_target("socket:[42424]", &map);
        assert_eq!(kind, FdKind::Socket);
        assert_eq!(target, "TCP 127.0.0.1:22 -> 0.0.0.0:0 (LISTEN)");

        let (dev_kind, dev_target) = classify_fd_target("/dev/null", &map);
        assert_eq!(dev_kind, FdKind::Device);
        assert_eq!(dev_target, "/dev/null");
    }

    #[test]
    fn builds_syscall_records_for_openat_and_sockets() {
        let mut path = [0_u8; ebpf_tui_common::SYSCALL_PATH_MAX];
        let sample = b"/etc/shadow";
        path[..sample.len()].copy_from_slice(sample);

        let open_event = SyscallEvent {
            fd: -100,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            pid: 42,
            tid: 42,
            uid: 0,
            gid: 0,
            kind: SYSCALL_OPENAT,
            path_len: sample.len() as u8,
            _pad: [0; 6],
            comm: *b"cat\0\0\0\0\0\0\0\0\0\0\0\0\0",
            path,
        };
        let open_rec = build_syscall_record(&open_event, "cat".to_string(), None);
        assert_eq!(open_rec.syscall, "openat");
        assert_eq!(open_rec.detail, "[RO] /etc/shadow");
        assert!(!open_rec.is_socket);

        let sock_event = SyscallEvent {
            fd: -1,
            arg1: 2,
            arg2: 1,
            arg3: 6,
            pid: 99,
            tid: 99,
            uid: 0,
            gid: 0,
            kind: SYSCALL_SOCKET,
            path_len: 0,
            _pad: [0; 6],
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
            path: [0; ebpf_tui_common::SYSCALL_PATH_MAX],
        };
        let sock_rec = build_syscall_record(&sock_event, "curl".to_string(), None);
        assert_eq!(sock_rec.syscall, "socket");
        assert_eq!(sock_rec.detail, "AF_INET / SOCK_STREAM (proto=6)");
        assert!(sock_rec.is_socket);
    }

    #[test]
    fn cycles_fd_filter() {
        let filter = FdFilter::All;
        assert_eq!(filter.next(), FdFilter::SocketsOnly);
        assert_eq!(filter.next().next(), FdFilter::FilesOnly);
        assert_eq!(filter.next().next().next(), FdFilter::All);
        assert!(FdFilter::SocketsOnly.matches(FdKind::Socket));
        assert!(!FdFilter::SocketsOnly.matches(FdKind::File));
        assert!(FdFilter::FilesOnly.matches(FdKind::Device));
    }
}
