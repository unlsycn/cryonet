//! One request and one response per Unix stream, each a line of compact JSON.
use std::{
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

use socket2::{Domain, SockAddr, Socket, Type};

use crate::CryonetUapi;

/// Limits count JSON bytes, excluding the terminating LF.
pub const MAX_REQUEST: usize = 1024;
pub const MAX_RESPONSE: usize = 1 << 20;

pub fn encode(message: &CryonetUapi, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(message)?;
    if line.len() > limit {
        return Err(io::Error::other("UAPI frame too large"));
    }
    line.push(b'\n');
    Ok(line)
}

pub fn decode(line: &[u8], limit: usize) -> io::Result<CryonetUapi> {
    match line.strip_suffix(b"\n") {
        Some(json) if json.len() <= limit => Ok(serde_json::from_slice(json)?),
        _ if line.len() > limit => Err(io::Error::other("UAPI frame too large")),
        _ => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete UAPI frame",
        )),
    }
}

/// Use one deadline across connect, send and all fragments of the reply.
pub fn request(path: &Path, message: &CryonetUapi, timeout: Duration) -> io::Result<CryonetUapi> {
    let start = Instant::now();
    let remaining = || {
        timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    };
    let mut socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&SockAddr::unix(path)?, remaining()?)?;
    socket.set_write_timeout(Some(remaining()?))?;
    socket.write_all(&encode(message, MAX_REQUEST)?)?;

    let mut line = Vec::new();
    let mut buf = [0; 8192];
    while line.len() <= MAX_RESPONSE {
        socket.set_read_timeout(Some(remaining()?))?;
        let n = socket.read(&mut buf)?;
        let chunk = &buf[..n];
        if let Some(end) = chunk.iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&chunk[..=end]);
            break;
        }
        if n == 0 {
            break;
        }
        line.extend_from_slice(chunk);
    }
    decode(&line, MAX_RESPONSE)
}
