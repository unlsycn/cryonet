use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use bytes::Bytes;
use tokio::{io::Interest, net::UdpSocket};

pub(super) const BATCH_SIZE: usize = 64;

pub(crate) struct RecvSlot {
    pub(crate) buf: Vec<u8>,
    pub(crate) len: usize,
    pub(crate) addr: SocketAddr,
    #[cfg(target_os = "linux")]
    source: libc::sockaddr_storage,
}

impl RecvSlot {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            buf: vec![0u8; size],
            len: 0,
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            #[cfg(target_os = "linux")]
            // SAFETY: sockaddr_storage is plain storage for a kernel-written address.
            source: unsafe { std::mem::zeroed() },
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn send_mmsg(
    socket: &UdpSocket,
    remote: SocketAddr,
    packets: &[Bytes],
) -> io::Result<usize> {
    use std::mem::MaybeUninit;

    let packets = &packets[..packets.len().min(BATCH_SIZE)];
    let addr = socket2::SockAddr::from(remote);
    socket
        .async_io(Interest::WRITABLE, || {
            // Only initialize the prefix we send. Keep all raw pointers local
            // to this synchronous syscall, including on WouldBlock retries.
            let mut msgs = [MaybeUninit::<libc::mmsghdr>::uninit(); BATCH_SIZE];
            let mut iovecs = [MaybeUninit::uninit(); BATCH_SIZE];
            for ((msg, iov), data) in msgs.iter_mut().zip(&mut iovecs).zip(packets) {
                // SAFETY: a zeroed msghdr has no ancillary data or flags.
                let header = &mut msg.write(unsafe { std::mem::zeroed() }).msg_hdr;
                header.msg_name = addr.as_ptr().cast_mut().cast();
                header.msg_namelen = addr.len();
                header.msg_iov = iov.write(libc::iovec {
                    iov_base: data.as_ptr().cast_mut().cast(),
                    iov_len: data.len(),
                });
                header.msg_iovlen = 1;
            }
            // SAFETY: each initialized header points to live read-only packet
            // data and the same destination. Only the headers are written back.
            let n = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    msgs.as_mut_ptr().cast(),
                    packets.len() as _,
                    0,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        })
        .await
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn send_mmsg(
    socket: &UdpSocket,
    remote: SocketAddr,
    packets: &[Bytes],
) -> io::Result<usize> {
    for packet in packets {
        socket.send_to(packet, remote).await?;
    }
    Ok(packets.len())
}

#[cfg(target_os = "linux")]
pub(crate) async fn recv_mmsg(socket: &UdpSocket, slots: &mut [RecvSlot]) -> io::Result<usize> {
    if slots.is_empty() {
        return Ok(0);
    }
    let count = slots.len().min(BATCH_SIZE);
    socket
        .async_io(Interest::READABLE, || {
            // SAFETY: zeroed headers have null pointers and zero lengths.
            let mut msgs: [libc::mmsghdr; BATCH_SIZE] = unsafe { std::mem::zeroed() };
            let mut iovecs = [std::mem::MaybeUninit::uninit(); BATCH_SIZE];
            for ((msg, iov), slot) in msgs.iter_mut().zip(&mut iovecs).zip(slots.iter_mut()) {
                msg.msg_hdr.msg_name = std::ptr::from_mut(&mut slot.source).cast();
                msg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
                msg.msg_hdr.msg_iov = iov.write(libc::iovec {
                    iov_base: slot.buf.as_mut_ptr().cast(),
                    iov_len: slot.buf.len(),
                });
                msg.msg_hdr.msg_iovlen = 1;
            }
            // SAFETY: each of the first count headers points to distinct live
            // storage for its payload and source address until the call returns.
            let n = unsafe {
                libc::recvmmsg(
                    socket.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    count as _,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            for (slot, msg) in slots.iter_mut().zip(&msgs[..n as usize]) {
                slot.len = msg.msg_len as usize;
                slot.addr = sockaddr_to_std(&slot.source);
            }
            Ok(n as usize)
        })
        .await
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn recv_mmsg(socket: &UdpSocket, slots: &mut [RecvSlot]) -> io::Result<usize> {
    let Some(slot) = slots.first_mut() else {
        return Ok(0);
    };
    let (len, addr) = socket.recv_from(&mut slot.buf).await?;
    slot.len = len;
    slot.addr = addr;
    Ok(1)
}

#[cfg(target_os = "linux")]
fn sockaddr_to_std(storage: &libc::sockaddr_storage) -> SocketAddr {
    unsafe {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let sa = &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port)))
            }
            libc::AF_INET6 => {
                let sa = &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sa.sin6_port),
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                ))
            }
            _ => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        }
    }
}

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
