//! What the Linux kernel knows about a connection: the client's first packet and the running
//! counters. On other systems every function here returns nothing.

use std::io;

use door_record::TcpStats;

/// Asks the kernel to keep the first packet of every connection this listener accepts.
pub fn save_syn(listener: &impl AsSocket) -> io::Result<()> {
    imp::save_syn(listener)
}

/// The IP and TCP headers of the client's first packet. The kernel hands them over once per
/// connection, so call this once, straight after accepting.
pub fn saved_syn(stream: &tokio::net::TcpStream) -> Option<Vec<u8>> {
    imp::saved_syn(stream)
}

/// A second handle on a connection's socket, so its counters stay readable while the
/// connection's records are being written, whatever has happened to the stream itself.
#[derive(Debug)]
pub struct ConnHandle {
    inner: imp::Handle,
}

impl ConnHandle {
    pub fn new(stream: &tokio::net::TcpStream) -> ConnHandle {
        ConnHandle {
            inner: imp::Handle::new(stream),
        }
    }

    pub fn tcp_stats(&self) -> Option<TcpStats> {
        self.inner.tcp_stats()
    }
}

/// Reads the counters out of a `struct tcp_info` as the kernel returned it. The struct has
/// grown over kernel versions; fields past the returned length are left at zero.
pub fn parse_tcp_info(info: &[u8]) -> Option<TcpStats> {
    // Offsets from include/uapi/linux/tcp.h. Everything through tcpi_total_retrans (offset
    // 100) has been present since Linux 2.6; the 64-bit counters follow.
    if info.len() < 104 {
        return None;
    }
    let u32_at = |offset: usize| -> u32 {
        info.get(offset..offset + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes)
            .unwrap_or(0)
    };
    let u64_at = |offset: usize| -> u64 {
        info.get(offset..offset + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_ne_bytes)
            .unwrap_or(0)
    };
    Some(TcpStats {
        snd_mss: u32_at(16),
        lost: u32_at(32),
        rtt_us: u32_at(68),
        rttvar_us: u32_at(72),
        snd_cwnd: u32_at(80),
        total_retrans: u32_at(100),
        bytes_acked: u64_at(120),
        bytes_received: u64_at(128),
        min_rtt_us: u32_at(148),
        delivery_rate: u64_at(160),
    })
}

#[cfg(target_os = "linux")]
pub use std::os::fd::AsFd as AsSocket;

#[cfg(not(target_os = "linux"))]
pub trait AsSocket {}
#[cfg(not(target_os = "linux"))]
impl<T> AsSocket for T {}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd};

    use door_record::TcpStats;

    // From include/uapi/linux/tcp.h; present since Linux 4.3.
    const TCP_SAVE_SYN: libc::c_int = 27;
    const TCP_SAVED_SYN: libc::c_int = 28;

    pub fn save_syn(listener: &impl AsFd) -> io::Result<()> {
        let on: libc::c_int = 1;
        // SAFETY: the descriptor is borrowed from a live socket for the length of the call,
        // and the option value points at a c_int on this stack frame whose size is passed.
        let rc = unsafe {
            libc::setsockopt(
                listener.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_SAVE_SYN,
                (&raw const on).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn read_option(fd: &impl AsFd, option: libc::c_int, buf: &mut [u8]) -> Option<usize> {
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: the descriptor is borrowed from a live socket for the length of the call;
        // `buf` is writable for `len` bytes and the kernel writes at most that many, storing
        // the count back into `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                option,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc == 0 {
            Some((len as usize).min(buf.len()))
        } else {
            None
        }
    }

    pub fn saved_syn(stream: &tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = [0u8; 512];
        let len = read_option(stream, TCP_SAVED_SYN, &mut buf)?;
        if len == 0 {
            None
        } else {
            Some(buf[..len].to_vec())
        }
    }

    #[derive(Debug)]
    pub struct Handle(Option<OwnedFd>);

    impl Handle {
        pub fn new(stream: &tokio::net::TcpStream) -> Handle {
            Handle(stream.as_fd().try_clone_to_owned().ok())
        }

        pub fn tcp_stats(&self) -> Option<TcpStats> {
            let fd = self.0.as_ref()?;
            let mut buf = [0u8; 256];
            let len = read_option(fd, libc::TCP_INFO, &mut buf)?;
            super::parse_tcp_info(&buf[..len])
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    use door_record::TcpStats;

    pub fn save_syn<T>(_listener: &T) -> io::Result<()> {
        Ok(())
    }

    pub fn saved_syn(_stream: &tokio::net::TcpStream) -> Option<Vec<u8>> {
        None
    }

    #[derive(Debug)]
    pub struct Handle;

    impl Handle {
        pub fn new(_stream: &tokio::net::TcpStream) -> Handle {
            Handle
        }

        pub fn tcp_stats(&self) -> Option<TcpStats> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_counters_at_their_kernel_offsets() {
        let mut info = vec![0u8; 168];
        info[16..20].copy_from_slice(&1448u32.to_ne_bytes());
        info[32..36].copy_from_slice(&2u32.to_ne_bytes());
        info[68..72].copy_from_slice(&31_000u32.to_ne_bytes());
        info[72..76].copy_from_slice(&4_000u32.to_ne_bytes());
        info[80..84].copy_from_slice(&10u32.to_ne_bytes());
        info[100..104].copy_from_slice(&3u32.to_ne_bytes());
        info[120..128].copy_from_slice(&123_456u64.to_ne_bytes());
        info[128..136].copy_from_slice(&789u64.to_ne_bytes());
        info[148..152].copy_from_slice(&29_500u32.to_ne_bytes());
        info[160..168].copy_from_slice(&2_500_000u64.to_ne_bytes());
        let stats = parse_tcp_info(&info).unwrap();
        assert_eq!(stats.snd_mss, 1448);
        assert_eq!(stats.lost, 2);
        assert_eq!(stats.rtt_us, 31_000);
        assert_eq!(stats.rttvar_us, 4_000);
        assert_eq!(stats.snd_cwnd, 10);
        assert_eq!(stats.total_retrans, 3);
        assert_eq!(stats.bytes_acked, 123_456);
        assert_eq!(stats.bytes_received, 789);
        assert_eq!(stats.min_rtt_us, 29_500);
        assert_eq!(stats.delivery_rate, 2_500_000);
    }

    #[test]
    fn an_old_short_struct_leaves_newer_counters_at_zero() {
        let mut info = vec![0u8; 104];
        info[68..72].copy_from_slice(&9_000u32.to_ne_bytes());
        let stats = parse_tcp_info(&info).unwrap();
        assert_eq!(stats.rtt_us, 9_000);
        assert_eq!(stats.bytes_acked, 0);
        assert_eq!(stats.delivery_rate, 0);
        assert!(parse_tcp_info(&info[..100]).is_none());
    }
}
