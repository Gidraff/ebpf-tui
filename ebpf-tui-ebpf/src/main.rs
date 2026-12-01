#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{PerCpuArray, RingBuf},
    programs::XdpContext,
};
use ebpf_tui_common::PacketInfo;

#[map]
static PACKET_COUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map]
static PACKET_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[xdp]
pub fn ebpf_tui(ctx: XdpContext) -> u32 {
    match try_ebpf_tui(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_ebpf_tui(ctx: XdpContext) -> Result<u32, u32> {
    if let Some(count) = unsafe { PACKET_COUNT.get_ptr_mut(0) } {
        unsafe { *count += 1 };
    }

    let data = ctx.data();
    let data_end = ctx.data_end();

    if data + 14 > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    let eth_proto = u16::from_be_bytes([unsafe { *(data as *const u8).add(12) }, unsafe {
        *(data as *const u8).add(13)
    }]);

    let mut packet = PacketInfo {
        src_ip: [0; 16],
        dst_ip: [0; 16],
        src_port: 0,
        dst_port: 0,
        ip_version: 0,
        protocol: 0,
    };

    match eth_proto {
        0x0800 => {
            parse_ipv4(data + 14, data_end, &mut packet)?;
        }
        0x86dd => {
            parse_ipv6(data + 14, data_end, &mut packet)?;
        }
        _ => return Ok(xdp_action::XDP_PASS),
    }

    if let Some(mut entry) = PACKET_EVENTS.reserve::<PacketInfo>(0) {
        entry.write(packet);
        entry.submit(0);
    }

    Ok(xdp_action::XDP_PASS)
}

fn parse_ipv4(ip: usize, data_end: usize, packet: &mut PacketInfo) -> Result<u32, u32> {
    if ip + 20 > data_end {
        return Err(1);
    }

    let version_ihl = unsafe { *(ip as *const u8) };
    if version_ihl >> 4 != 4 {
        return Err(1);
    }

    let ihl = ((version_ihl & 0x0f) as usize) * 4;
    if ihl < 20 || ip + ihl > data_end {
        return Err(1);
    }

    let protocol = unsafe { *((ip + 9) as *const u8) };
    packet.ip_version = 4;
    packet.protocol = protocol;

    for i in 0..4 {
        packet.src_ip[12 + i] = unsafe { *((ip + 12 + i) as *const u8) };
        packet.dst_ip[12 + i] = unsafe { *((ip + 16 + i) as *const u8) };
    }

    let frag_offset = u16::from_be_bytes([unsafe { *((ip + 6) as *const u8) }, unsafe {
        *((ip + 7) as *const u8)
    }]) & 0x1fff;
    if frag_offset != 0 {
        return Ok(xdp_action::XDP_PASS);
    }

    parse_ports(ip + ihl, data_end, protocol, packet)
}

fn parse_ipv6(ip: usize, data_end: usize, packet: &mut PacketInfo) -> Result<u32, u32> {
    if ip + 40 > data_end {
        return Err(1);
    }

    if unsafe { *(ip as *const u8) } >> 4 != 6 {
        return Err(1);
    }

    let next_header = unsafe { *((ip + 6) as *const u8) };
    packet.ip_version = 6;
    packet.protocol = next_header;

    for i in 0..16 {
        packet.src_ip[i] = unsafe { *((ip + 8 + i) as *const u8) };
        packet.dst_ip[i] = unsafe { *((ip + 24 + i) as *const u8) };
    }

    parse_ports(ip + 40, data_end, next_header, packet)
}

fn parse_ports(
    transport: usize,
    data_end: usize,
    protocol: u8,
    packet: &mut PacketInfo,
) -> Result<u32, u32> {
    if protocol != 6 && protocol != 17 {
        return Ok(xdp_action::XDP_PASS);
    }
    if transport + 4 > data_end {
        return Err(1);
    }

    packet.src_port = u16::from_be_bytes([unsafe { *(transport as *const u8) }, unsafe {
        *((transport + 1) as *const u8)
    }]);
    packet.dst_port = u16::from_be_bytes([unsafe { *((transport + 2) as *const u8) }, unsafe {
        *((transport + 3) as *const u8)
    }]);
    Ok(xdp_action::XDP_PASS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_packet() -> PacketInfo {
        PacketInfo {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            src_port: 0,
            dst_port: 0,
            ip_version: 0,
            protocol: 0,
        }
    }

    #[test]
    fn parses_ipv4_udp_addresses_and_ports() {
        let mut bytes = [0_u8; 28];
        bytes[0] = 0x45;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[198, 51, 100, 2]);
        bytes[20..24].copy_from_slice(&[0x1f, 0x90, 0x00, 0x35]);
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Ok(xdp_action::XDP_PASS));
        assert_eq!(packet.ip_version, 4);
        assert_eq!(packet.protocol, 17);
        assert_eq!(&packet.src_ip[12..], &[192, 0, 2, 1]);
        assert_eq!(&packet.dst_ip[12..], &[198, 51, 100, 2]);
        assert_eq!(packet.src_port, 8080);
        assert_eq!(packet.dst_port, 53);
    }

    #[test]
    fn parses_ipv6_tcp_addresses_and_ports() {
        let mut bytes = [0_u8; 60];
        bytes[0] = 0x60;
        bytes[6] = 6;
        bytes[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        bytes[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        bytes[40..44].copy_from_slice(&[0x01, 0xbb, 0xc0, 0x00]);
        let mut packet = empty_packet();

        let result = parse_ipv6(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Ok(xdp_action::XDP_PASS));
        assert_eq!(packet.ip_version, 6);
        assert_eq!(packet.protocol, 6);
        assert_eq!(packet.src_ip, bytes[8..24]);
        assert_eq!(packet.dst_ip, bytes[24..40]);
        assert_eq!(packet.src_port, 443);
        assert_eq!(packet.dst_port, 49152);
    }

    #[test]
    fn non_tcp_udp_ipv4_packet_keeps_ports_zero() {
        let mut bytes = [0_u8; 20];
        bytes[0] = 0x45;
        bytes[9] = 1;
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Ok(xdp_action::XDP_PASS));
        assert_eq!(packet.protocol, 1);
        assert_eq!(packet.src_port, 0);
        assert_eq!(packet.dst_port, 0);
    }

    #[test]
    fn rejects_truncated_ipv4_header() {
        let bytes = [0_u8; 19];
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Err(1));
    }

    #[test]
    fn rejects_invalid_ipv6_version() {
        let bytes = [0_u8; 40];
        let mut packet = empty_packet();

        let result = parse_ipv6(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Err(1));
    }

    #[test]
    fn rejects_truncated_transport_ports() {
        let mut bytes = [0_u8; 22];
        bytes[0] = 0x45;
        bytes[9] = 6;
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Err(1));
    }

    #[test]
    fn skips_port_parsing_for_non_initial_ipv4_fragment() {
        let mut bytes = [0_u8; 22];
        bytes[0] = 0x45;
        bytes[6] = 0x00;
        bytes[7] = 0x01; // non-zero fragment offset
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[198, 51, 100, 2]);
        bytes[20..22].copy_from_slice(&[0x12, 0x34]);
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Ok(xdp_action::XDP_PASS));
        assert_eq!(packet.ip_version, 4);
        assert_eq!(packet.protocol, 6);
        assert_eq!(packet.src_port, 0);
        assert_eq!(packet.dst_port, 0);
    }

    #[test]
    fn parses_ipv4_with_ip_options() {
        let mut bytes = [0_u8; 28];
        bytes[0] = 0x46; // IHL = 6 (24 bytes)
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
        bytes[24..28].copy_from_slice(&[0x00, 0x50, 0xc3, 0x50]);
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Ok(xdp_action::XDP_PASS));
        assert_eq!(packet.src_port, 80);
        assert_eq!(packet.dst_port, 50000);
    }

    #[test]
    fn rejects_ipv4_with_ihl_smaller_than_20() {
        let mut bytes = [0_u8; 20];
        bytes[0] = 0x44; // IHL = 4 (16 bytes)
        let mut packet = empty_packet();

        let result = parse_ipv4(
            bytes.as_ptr() as usize,
            bytes.as_ptr() as usize + bytes.len(),
            &mut packet,
        );

        assert_eq!(result, Err(1));
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
