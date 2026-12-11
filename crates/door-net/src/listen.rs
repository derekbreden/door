//! Opening the listening sockets.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

/// Binds a listener. An IPv6 wildcard address also takes IPv4 connections, which then show up
/// as IPv4-mapped addresses. With `keep_first_packet` the kernel saves each client's first
/// packet for [`crate::kernel::saved_syn`]; where that is unsupported the listener still works
/// and the error is returned alongside it.
pub fn bind(
    addr: SocketAddr,
    keep_first_packet: bool,
) -> io::Result<(TcpListener, Option<io::Error>)> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    let save_error = if keep_first_packet {
        crate::kernel::save_syn(&socket).err()
    } else {
        None
    };
    socket.listen(1024)?;
    let listener = TcpListener::from_std(std::net::TcpListener::from(socket))?;
    Ok((listener, save_error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn accepts_a_connection_and_reads_what_the_kernel_offers() {
        let (listener, _) = bind("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            buf
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let syn = crate::kernel::saved_syn(&stream);
        let handle = crate::kernel::ConnHandle::new(&stream);
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(b"pong").await.unwrap();
        assert_eq!(&client.await.unwrap(), b"pong");
        if cfg!(target_os = "linux") {
            let syn = syn.expect("the kernel kept the first packet");
            assert!(syn.len() >= 40);
            assert!(handle.tcp_stats().is_some());
        } else {
            assert!(syn.is_none());
            assert!(handle.tcp_stats().is_none());
        }
    }
}
