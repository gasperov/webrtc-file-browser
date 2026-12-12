use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

use socket2::{Domain, Socket, Type};

/// OS buffer size for session sockets. The SCTP sender can burst megabytes;
/// with the small Windows default the receiving socket overflows, packets are
/// dropped, and SCTP stalls in retransmit timeouts.
pub const UDP_BUFFER: usize = 4 << 20;

/// A tokio UDP socket bound to `ip` on a random port, with [`UDP_BUFFER`]-sized
/// OS send and receive buffers.
pub fn udp_socket(ip: IpAddr) -> io::Result<tokio::net::UdpSocket> {
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    socket.set_recv_buffer_size(UDP_BUFFER)?;
    socket.set_send_buffer_size(UDP_BUFFER)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

/// The LAN address the OS would use for outgoing traffic.
///
/// Connecting a UDP socket only looks up the route; no packet is sent.
/// 192.0.2.1 is TEST-NET-1, reserved for documentation, so it always takes the
/// default route. Loopback is refused because Firefox drops 127.0.0.1 candidates.
pub fn lan_ip() -> io::Result<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9))?;
    let ip = socket.local_addr()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return Err(io::Error::other("no LAN address found, pass --ip"));
    }
    Ok(ip)
}
