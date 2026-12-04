//! Safe wrappers around Linux `epoll`, `eventfd`, `pipe2`/`splice`, and
//! non-blocking TCP/UDP socket syscalls.
#![allow(unsafe_code)]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;

pub const NO_FD: RawFd = -1;

pub const EV_IN: u32 = libc::EPOLLIN as u32;
pub const EV_OUT: u32 = libc::EPOLLOUT as u32;
pub const EV_RDHUP: u32 = libc::EPOLLRDHUP as u32;
pub const EV_ERR: u32 = libc::EPOLLERR as u32;
pub const EV_HUP: u32 = libc::EPOLLHUP as u32;
pub const EV_ET: u32 = libc::EPOLLET as u32;

const PIPE_TARGET_BYTES: libc::c_int = 256 * 1024;
const PIPE_MIN_BYTES: libc::c_int = 64 * 1024;

#[inline(always)]
pub fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[inline(always)]
pub fn would_block(e: i32) -> bool {
    e == libc::EAGAIN || e == libc::EWOULDBLOCK
}

/// Fast coarse monotonic timestamp in milliseconds (zero syscall on Linux vDSO).
#[inline(always)]
pub fn monotonic_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts);
    }
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

pub struct Epoll {
    fd: RawFd,
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    #[inline]
    pub fn add(&self, fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        let rc = unsafe { libc::epoll_ctl(self.fd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn del(&self, fd: RawFd) {
        unsafe {
            libc::epoll_ctl(self.fd, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut());
        }
    }

    #[inline]
    pub fn wait(&self, events: &mut [libc::epoll_event], timeout_ms: i32) -> usize {
        loop {
            let n = unsafe {
                libc::epoll_wait(
                    self.fd,
                    events.as_mut_ptr(),
                    events.len() as libc::c_int,
                    timeout_ms,
                )
            };
            if n >= 0 {
                return n as usize;
            }
            if errno() == libc::EINTR {
                continue;
            }
            return 0;
        }
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        close_fd(self.fd);
    }
}

pub struct EventFd {
    fd: RawFd,
}

impl EventFd {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    #[inline]
    pub fn raw(&self) -> RawFd {
        self.fd
    }

    #[inline]
    pub fn signal(&self) {
        let one: u64 = 1;
        unsafe {
            libc::write(
                self.fd,
                (&one as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
    }

    #[inline]
    pub fn drain(&self) {
        let mut val: u64 = 0;
        unsafe {
            libc::read(
                self.fd,
                (&mut val as *mut u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            );
        }
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        close_fd(self.fd);
    }
}

pub struct SplicePipe {
    pub rfd: RawFd,
    pub wfd: RawFd,
    pub cap: usize,
}

impl SplicePipe {
    pub fn new() -> Option<Self> {
        let mut fds = [-1 as RawFd; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return None;
        }
        let mut cap = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_TARGET_BYTES) };
        if cap < 0 {
            cap = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, 256 * 1024) };
        }
        if cap < 0 {
            cap = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
        }
        if cap < PIPE_MIN_BYTES {
            close_fd(fds[0]);
            close_fd(fds[1]);
            return None;
        }
        Some(Self {
            rfd: fds[0],
            wfd: fds[1],
            cap: cap as usize,
        })
    }
}

impl Drop for SplicePipe {
    fn drop(&mut self) {
        close_fd(self.rfd);
        close_fd(self.wfd);
    }
}

#[inline(always)]
pub fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

/// Abort-close a TCP socket with `SO_LINGER { l_onoff: 1, l_linger: 0 }` so
/// it emits RST and immediately releases its ephemeral port without `TIME_WAIT`.
#[inline(always)]
pub fn close_abort(fd: RawFd) {
    if fd >= 0 {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&l as *const libc::linger).cast::<libc::c_void>(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
            libc::close(fd);
        }
    }
}

#[inline(always)]
pub fn shutdown_write(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            libc::shutdown(fd, libc::SHUT_WR);
        }
    }
}

#[inline]
pub fn set_nonblock(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK == 0
        && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[inline(always)]
pub fn set_nodelay(fd: RawFd) {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[inline]
pub fn tcp_socket_nonblock(ipv4: bool) -> io::Result<RawFd> {
    let domain = if ipv4 { libc::AF_INET } else { libc::AF_INET6 };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    set_nodelay(fd);
    Ok(fd)
}

#[inline]
pub fn udp_socket_nonblock(ipv4: bool) -> io::Result<RawFd> {
    let domain = if ipv4 { libc::AF_INET } else { libc::AF_INET6 };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(Ipv4Addr::octets(v4.ip())),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: Ipv6Addr::octets(v6.ip()),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin6);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

/// Start a non-blocking `connect(2)`. Returns `Ok(true)` if connected
/// immediately, `Ok(false)` if `EINPROGRESS`, or `Err(errno)` on failure.
#[inline]
pub fn connect_nonblock(fd: RawFd, addr: SocketAddr) -> Result<bool, i32> {
    let (storage, len) = to_sockaddr(addr);
    let rc = unsafe {
        libc::connect(
            fd,
            (&storage as *const libc::sockaddr_storage).cast::<libc::sockaddr>(),
            len,
        )
    };
    if rc == 0 {
        Ok(true)
    } else {
        let e = errno();
        if e == libc::EINPROGRESS {
            Ok(false)
        } else {
            Err(e)
        }
    }
}

#[inline]
pub fn so_error(fd: RawFd) -> i32 {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        errno()
    } else {
        err
    }
}

#[inline(always)]
pub fn send_raw(fd: RawFd, buf: &[u8], more: bool) -> isize {
    if more {
        unsafe {
            libc::send(
                fd,
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT | libc::MSG_MORE,
            )
        }
    } else {
        unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) }
    }
}

/// Vectored non-blocking write of `(offset, len)` slices inside `base`.
/// Uses `write(2)` for a single span and `writev(2)` for batched spans.
#[inline(always)]
pub fn sendv_slices(fd: RawFd, base: &[u8], spans: &[(usize, usize)]) -> isize {
    if spans.is_empty() {
        return 0;
    }
    if spans.len() == 1 {
        let (off, len) = spans[0];
        let ptr = unsafe { base.as_ptr().add(off) };
        return unsafe { libc::write(fd, ptr.cast::<libc::c_void>(), len) };
    }
    let mut iovs = [std::mem::MaybeUninit::<libc::iovec>::uninit(); 64];
    let count = spans.len().min(64);
    let base_ptr = base.as_ptr();
    for (dst, &(off, len)) in iovs[..count].iter_mut().zip(&spans[..count]) {
        debug_assert!(off + len <= base.len());
        dst.write(libc::iovec {
            iov_base: unsafe { base_ptr.add(off) as *mut libc::c_void },
            iov_len: len,
        });
    }
    unsafe {
        libc::writev(
            fd,
            iovs.as_ptr().cast::<libc::iovec>(),
            count as libc::c_int,
        )
    }
}

/// Read up to `max_len` bytes directly into `dst`'s spare capacity starting at
/// `dst.len() + head_reserve`. On `n > 0`, advances `dst.len()` by
/// `head_reserve + n` (caller must initialize `dst[old_len..old_len + head_reserve]`).
#[inline(always)]
pub fn recv_into_vec(fd: RawFd, dst: &mut Vec<u8>, head_reserve: usize, max_len: usize) -> isize {
    let old_len = dst.len();
    dst.reserve(head_reserve + max_len);
    let ptr = unsafe { dst.as_mut_ptr().add(old_len + head_reserve) };
    let n = unsafe { libc::read(fd, ptr.cast::<libc::c_void>(), max_len) };
    if n > 0 {
        unsafe {
            dst.set_len(old_len + head_reserve + n as usize);
        }
    }
    n
}

#[inline(always)]
pub fn recv_into_slice(fd: RawFd, dst: &mut [u8]) -> isize {
    unsafe { libc::read(fd, dst.as_mut_ptr().cast::<libc::c_void>(), dst.len()) }
}

/// Query kernel unsent TCP send-queue bytes (`TIOCOUTQ` / `SIOCOUTQ`).
/// Returns `0` when all written bytes have been ACKed by the peer.
#[inline(always)]
pub fn tcp_outq(fd: RawFd) -> i32 {
    let mut queued: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut queued) };
    if rc < 0 {
        -1
    } else {
        queued
    }
}

#[inline(always)]
pub fn splice_raw(from_fd: RawFd, to_fd: RawFd, len: usize, more: bool) -> isize {
    let mut flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    if more {
        flags |= libc::SPLICE_F_MORE;
    }
    unsafe {
        libc::splice(
            from_fd,
            std::ptr::null_mut(),
            to_fd,
            std::ptr::null_mut(),
            len,
            flags,
        )
    }
}

pub fn drain_pipe(rfd: RawFd, mut pending: usize) {
    let mut scratch = [0u8; 4096];
    while pending > 0 {
        let ask = pending.min(scratch.len());
        let n = unsafe { libc::read(rfd, scratch.as_mut_ptr().cast::<libc::c_void>(), ask) };
        if n <= 0 {
            break;
        }
        pending = pending.saturating_sub(n as usize);
    }
}
