//! The connection: openrsync `socket.c` (`rsync_connect`, `rsync_socket`, `protocol_line`) for the daemon
//! handshake and `io.c` (`io_read_flush`, `io_read_buf`, `io_read_int`, `io_read_ulong`) for the multiplexed
//! stream the server sends afterwards. The client's own output is never multiplexed in protocol 27.
//!
//! Everything read is bounded before it is stored: lines, out-of-band messages, the total byte count of the
//! session. Reads poll the socket in short slices so that `cancel` is seen promptly; `io_timeout` counts the
//! time without any byte from the server (rsync `--timeout`).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{Error, Limits};

/// openrsync `extern.h` `RSYNC_PROTOCOL`.
pub(crate) const PROTOCOL: i32 = 27;
/// `rsync.h` `MPLEX_BASE` (openrsync `IOTAG_OFFSET`).
const MPLEX_BASE: u8 = 7;
/// `rsync.h` message codes (openrsync `enum iotag`).
const MSG_DATA: u8 = 0;
const MSG_ERROR_XFER: u8 = 1;
const MSG_INFO: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_WARNING: u8 = 4;
const MSG_ERROR_SOCKET: u8 = 5;
const MSG_LOG: u8 = 6;
const MSG_ERROR_UTF8: u8 = 8;
/// Longest out-of-band message accepted (ours; openrsync refuses at `BIGPATH_MAX`, rsync's messages are
/// a path and some text).
const MAX_MESSAGE: usize = 32 * 1024;
/// Longest daemon greeting line (openrsync reads into a `BUFSIZ` buffer).
const MAX_LINE: usize = 8192;
/// All greeting and MOTD bytes before `@RSYNCD: OK` (ours: rsync has no bound).
const MAX_GREETING: usize = 64 * 1024;
/// Polling slice for reads, so that `cancel` is seen within this time.
const SLICE: Duration = Duration::from_millis(100);

pub(crate) struct Conn<'a> {
    stream: TcpStream,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    /// Reads are demultiplexed (after the seed).
    pub(crate) mplex: bool,
    /// Data bytes left in the current `MSG_DATA` frame.
    remain: usize,
    /// Bytes read from the socket in this session.
    pub(crate) total: u64,
    max_total: u64,
    io_timeout: Duration,
    cancel: &'a AtomicBool,
}

fn net(what: &str, e: std::io::Error) -> Error {
    Error::Net(format!("{what}: {e}"))
}

/// Printable form of text from the server, for logs and error messages.
fn printable(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    s.trim_end_matches(['\n', '\r']).chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// `rsync_connect` / `inet_connect`: try every address of `host` in turn, each within `conn_timeout`.
pub(crate) fn connect(host: &str, port: u16, limits: &Limits) -> Result<TcpStream, Error> {
    let addrs = (host, port).to_socket_addrs().map_err(|e| Error::Connect(format!("{host}: {e}")))?;
    let mut last = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, limits.conn_timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(format!("{a}: {e}")),
        }
    }
    Err(Error::Connect(last.unwrap_or_else(|| format!("{host}: no address"))))
}

impl<'a> Conn<'a> {
    pub(crate) fn new(stream: TcpStream, limits: &Limits, cancel: &'a AtomicBool) -> Result<Conn<'a>, Error> {
        stream.set_read_timeout(Some(SLICE.min(limits.io_timeout))).map_err(|e| net("socket", e))?;
        stream.set_write_timeout(Some(limits.io_timeout)).map_err(|e| net("socket", e))?;
        let _ = stream.set_nodelay(true);
        Ok(Conn {
            stream,
            buf: vec![0; 64 * 1024].into_boxed_slice(),
            start: 0,
            end: 0,
            mplex: false,
            remain: 0,
            total: 0,
            max_total: limits.max_total_bytes,
            io_timeout: limits.io_timeout,
            cancel,
        })
    }

    /// A second handle for the generator's writes.
    pub(crate) fn writer(&self) -> Result<TcpStream, Error> {
        self.stream.try_clone().map_err(|e| net("socket", e))
    }

    /// Stop both directions (unblocks the generator when the session fails).
    pub(crate) fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub(crate) fn write_all(&mut self, b: &[u8]) -> Result<(), Error> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        self.stream.write_all(b).map_err(|e| write_err(&e))
    }

    /// Read more bytes from the socket into the buffer (which must be drained).
    fn fill(&mut self) -> Result<(), Error> {
        debug_assert_eq!(self.start, self.end);
        self.start = 0;
        self.end = 0;
        let since = Instant::now();
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            match self.stream.read(&mut self.buf) {
                Ok(0) => return Err(Error::Net("connection closed by the server".into())),
                Ok(n) => {
                    self.total += n as u64;
                    if self.total > self.max_total {
                        return Err(Error::TooLarge(format!("session exceeds {} bytes", self.max_total)));
                    }
                    self.end = n;
                    return Ok(());
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if since.elapsed() >= self.io_timeout {
                        return Err(Error::Timeout(format!("no data for {:?}", self.io_timeout)));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(net("read", e)),
            }
        }
    }

    /// Unmultiplexed bytes.
    fn raw(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < out.len() {
            if self.start == self.end {
                self.fill()?;
            }
            let n = (self.end - self.start).min(out.len() - done);
            out[done..done + n].copy_from_slice(&self.buf[self.start..self.start + n]);
            self.start += n;
            done += n;
        }
        Ok(())
    }

    /// `io_read_buf`: data bytes, through the multiplexer once it is on.
    pub(crate) fn read(&mut self, out: &mut [u8]) -> Result<(), Error> {
        if !self.mplex {
            return self.raw(out);
        }
        let mut done = 0;
        while done < out.len() {
            if self.remain == 0 {
                self.frame()?;
                continue;
            }
            let n = self.remain.min(out.len() - done);
            self.raw(&mut out[done..done + n])?;
            self.remain -= n;
            done += n;
        }
        Ok(())
    }

    /// `io_read_flush`: one multiplex header, and the message it carries if it is not data.
    fn frame(&mut self) -> Result<(), Error> {
        let mut h = [0u8; 4];
        self.raw(&mut h)?;
        let h = u32::from_le_bytes(h);
        let len = (h & 0x00ff_ffff) as usize;
        let tag = (h >> 24) as u8;
        let Some(tag) = tag.checked_sub(MPLEX_BASE) else {
            return Err(Error::Protocol(format!("multiplex tag {tag} below the base {MPLEX_BASE}")));
        };
        if tag == MSG_DATA {
            self.remain = len;
            return Ok(());
        }
        if !matches!(
            tag,
            MSG_ERROR_XFER | MSG_INFO | MSG_ERROR | MSG_WARNING | MSG_ERROR_SOCKET | MSG_LOG | MSG_ERROR_UTF8
        ) {
            return Err(Error::Protocol(format!("unexpected multiplex tag {tag} (length {len})")));
        }
        if len > MAX_MESSAGE {
            return Err(Error::Protocol(format!("out-of-band message of {len} bytes (tag {tag})")));
        }
        let mut msg = vec![0u8; len];
        self.raw(&mut msg)?;
        let text = printable(&msg);
        match tag {
            MSG_INFO | MSG_LOG => tracing::info!("rsync server: {text}"),
            MSG_WARNING => tracing::warn!("rsync server: {text}"),
            // Every error makes rsync exit non-zero, and rpki-client treats that as a failed sync.
            _ => return Err(Error::Remote(text)),
        }
        Ok(())
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, Error> {
        let mut b = [0u8];
        self.read(&mut b)?;
        Ok(b[0])
    }

    /// `io_read_int`.
    pub(crate) fn read_i32(&mut self) -> Result<i32, Error> {
        let mut b = [0u8; 4];
        self.read(&mut b)?;
        Ok(i32::from_le_bytes(b))
    }

    /// `io_read_ulong` / rsync `read_longint`: an int, or -1 followed by an int64. Negative values are
    /// refused (openrsync `io_read_long`).
    pub(crate) fn read_long(&mut self, what: &str) -> Result<u64, Error> {
        let v = match self.read_i32()? {
            -1 => {
                let mut b = [0u8; 8];
                self.read(&mut b)?;
                i64::from_le_bytes(b)
            }
            v => i64::from(v),
        };
        u64::try_from(v).map_err(|_| Error::Protocol(format!("negative {what} {v}")))
    }

    /// A greeting line (before multiplexing), without its `\n` and an optional `\r`.
    fn line(&mut self, budget: &mut usize) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        loop {
            let mut b = [0u8];
            self.raw(&mut b)?;
            *budget = budget.checked_sub(1).ok_or_else(|| Error::Daemon("greeting too long".into()))?;
            if b[0] == b'\n' {
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                return Ok(out);
            }
            if out.len() == MAX_LINE {
                return Err(Error::Daemon("greeting line too long".into()));
            }
            out.push(b[0]);
        }
    }

    /// `rsync_socket` up to the seed: version, module, greeting lines until `@RSYNCD: OK`, the arguments,
    /// the seed. Returns the seed.
    pub(crate) fn handshake(&mut self, module: &str, args: &[&str]) -> Result<i32, Error> {
        self.write_all(format!("@RSYNCD: {PROTOCOL}\n{module}\n").as_bytes())?;
        let mut budget = MAX_GREETING;
        let mut remote = None;
        loop {
            let l = self.line(&mut budget)?;
            if l.starts_with(b"@ERROR") {
                return Err(Error::Daemon(printable(&l)));
            }
            let Some(cmd) = l.strip_prefix(b"@RSYNCD: ") else {
                // the message of the day: --no-motd
                continue;
            };
            let cmd = cmd.trim_ascii_start();
            if cmd == b"OK" {
                break;
            }
            // "x.y" with an optional digest list, or "x": protocol_line's sscanf
            let digits = cmd.iter().take_while(|b| b.is_ascii_digit()).count();
            match std::str::from_utf8(&cmd[..digits]).ok().and_then(|d| d.parse::<i32>().ok()) {
                Some(v) => remote = Some(v),
                None => return Err(Error::Daemon(printable(&l))),
            }
        }
        match remote {
            None => return Err(Error::Daemon("no protocol version from the server".into())),
            Some(v) if v < PROTOCOL => {
                return Err(Error::Daemon(format!("remote protocol {v} is older than our own {PROTOCOL}")));
            }
            Some(_) => {}
        }
        let mut out = Vec::new();
        for a in args {
            out.extend_from_slice(a.as_bytes());
            out.push(b'\n');
        }
        out.push(b'\n');
        self.write_all(&out)?;
        let mut seed = [0u8; 4];
        self.raw(&mut seed)?;
        if &seed == b"@ERR" {
            // the daemon refused the arguments with a text line
            let rest = self.line(&mut budget)?;
            return Err(Error::Daemon(printable(&[&seed[..], &rest].concat())));
        }
        Ok(i32::from_le_bytes(seed))
    }
}

pub(crate) fn write_err(e: &std::io::Error) -> Error {
    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
        Error::Timeout(format!("write: {e}"))
    } else {
        Error::Net(format!("write: {e}"))
    }
}
