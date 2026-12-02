#![no_std]

pub const SYSCALL_PATH_MAX: usize = 128;

pub const SYSCALL_OPENAT: u8 = 1;
pub const SYSCALL_OPENAT2: u8 = 2;
pub const SYSCALL_SOCKET: u8 = 3;
pub const SYSCALL_BIND: u8 = 4;
pub const SYSCALL_CONNECT: u8 = 5;
pub const SYSCALL_LISTEN: u8 = 6;
pub const SYSCALL_ACCEPT4: u8 = 7;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketInfo {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_version: u8,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallEvent {
    pub fd: i64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub kind: u8,
    pub path_len: u8,
    pub _pad: [u8; 6],
    pub comm: [u8; 16],
    pub path: [u8; SYSCALL_PATH_MAX],
}
