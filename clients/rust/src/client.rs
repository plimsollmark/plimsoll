//! A call to a daemon: one Connect unary call in JSON over HTTP/1.1, written on the
//! standard library's `TcpStream`.
//!
//! Built as it is by default, this client speaks plain HTTP only, and an `https://` address
//! is refused before anything is sent. Built with the `tls` feature it also speaks
//! `https://`, with the server's certificate always checked ([`crate::tls`] says how).
//! Either way, as the Go client's `New` does, a plain `http://` address is taken only for
//! this machine (`localhost`, `127.0.0.0/8`, `::1`) unless the caller asks for cleartext to
//! another machine by name ([`Client::new_insecure_http`]): the token and the code would
//! cross that network unencrypted.
//!
//! Every call sends a fresh random request ID and believes nothing on an answer that
//! does not echo it back exactly once; every answered run's record is recomputed and
//! checked before the result is returned.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::answer::{CallError, error_from_wire};
use crate::json;
use crate::record::{self, Refused, valid_trace_id};
use crate::tables::{MAX_RESPONSE_BYTES, NOT_DISPATCHED_HEADER, PROTOCOL, REQUEST_ID_HEADER};
use crate::wire::{Malformed, Request, Response};

/// Why a call failed, and whether anything may have run.
#[derive(Debug)]
// More reasons may be added in a minor release; a match on it needs an arm for the rest.
#[non_exhaustive]
pub enum Error {
    /// The daemon answered with an error. `CallError::not_dispatched` says whether
    /// nothing ran.
    Call(CallError),
    /// The answer's run record does not check: the run may have executed, and the result
    /// is not returned.
    Record(Refused),
    /// The answer could not be read (its body, its framing, or the shape of its JSON). The
    /// call may have run.
    Malformed(String),
    /// The connection could not be opened, or (over TLS) its handshake failed or did not end
    /// in time, so nothing of the request was sent and nothing ran.
    NotSent(io::Error),
    /// The connection failed after the request was written: the call may have run.
    Transport(io::Error),
    /// The call was refused here, before anything was sent.
    Usage(String),
    /// An `http://` address to a host that is not this machine, refused before anything was
    /// sent (the Go client's `ErrInsecureHTTP`): the token and the code would cross the
    /// network unencrypted. [`Client::new_insecure_http`] takes it.
    InsecureHttp(String),
    /// A session call or close refused here, before anything was sent, because the session
    /// stopped: an earlier call ended without an answer this client could check (it may
    /// have run), or another worker owns the session now. Open a new session.
    Stopped(String),
    /// A call on a session recovering from a call whose answer was lost (taken over across
    /// an explained gap, or from a checkpoint saved while recovering): refused here, nothing
    /// sent, until the application has read the lost call and resolved it
    /// ([`crate::session::Session::resolve_lost_call`]).
    Recovering,
    /// A session call that may have run but ended in an error. Its record, checked against
    /// the call sent and the chain, is in the session's chain, so the session goes on and
    /// the call is not hidden. Its outcome is unknown: never a retry signal.
    Unanswered { record: Box<crate::wire::Record>, error: Box<CallError> },
}

impl Error {
    /// True only when this client knows no code ran: a refusal the daemon marked, one made
    /// here before sending, or a connection never opened.
    pub fn nothing_ran(&self) -> bool {
        match self {
            Error::Call(e) => e.not_dispatched.is_some(),
            Error::NotSent(_) | Error::Usage(_) | Error::InsecureHttp(_) | Error::Stopped(_) | Error::Recovering => {
                true
            }
            Error::Record(_) | Error::Malformed(_) | Error::Transport(_) | Error::Unanswered { .. } => false,
        }
    }

    /// The Connect code of this error, as the Go client's `connect.CodeOf` and the Python
    /// and TypeScript clients' `code` name it: the daemon's for an answered error, `data_loss`
    /// for an answer that does not check or cannot be read, `unavailable` for a connection
    /// that failed, `invalid_argument` and `failed_precondition` for a call refused here.
    pub fn code(&self) -> &str {
        match self {
            Error::Call(e) => &e.code,
            Error::Unanswered { error, .. } => &error.code,
            Error::Record(_) | Error::Malformed(_) => "data_loss",
            Error::NotSent(_) | Error::Transport(_) => "unavailable",
            Error::Usage(_) | Error::InsecureHttp(_) => "invalid_argument",
            Error::Stopped(_) | Error::Recovering => "failed_precondition",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Call(e) => write!(f, "{e}"),
            Error::Record(e) => write!(f, "data_loss: {e}"),
            Error::Malformed(m) => write!(f, "data_loss: {m}; the call may have run"),
            Error::NotSent(e) => write!(f, "unavailable: no connection opened ({e}); nothing was sent"),
            Error::Transport(e) => write!(f, "unavailable: {e}; the call may have run"),
            Error::Usage(m) => write!(f, "invalid_argument: {m}; nothing was sent"),
            Error::InsecureHttp(base) => write!(
                f,
                "invalid_argument: {base:?}: cleartext HTTP to a plimsoll that is not on this machine requires \
                 Client::new_insecure_http; nothing was sent"
            ),
            Error::Stopped(m) => write!(f, "failed_precondition: {m}; nothing was sent"),
            Error::Recovering => {
                write!(f, "failed_precondition: {}; nothing was sent", crate::tables::RECOVERING_TEXT)
            }
            Error::Unanswered { record, error } => write!(
                f,
                "session call {} may have run but ended without a result ({}): {error}",
                record.sequence, record.unanswered
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<Malformed> for Error {
    fn from(m: Malformed) -> Self {
        Error::Malformed(m.0)
    }
}

/// A run's answer whose record checked. Only this crate makes one, after the check, so a
/// value of this type is the evidence that the check ran; its parts are read through
/// [`Checked::response`], [`Checked::record`] and [`Checked::into_parts`].
#[derive(Debug, Clone)]
pub struct Checked {
    pub(crate) response: Response,
    pub(crate) record: crate::wire::Record,
}

impl Checked {
    /// The answer.
    pub fn response(&self) -> &Response {
        &self.response
    }

    /// The answer's run record, as checked.
    pub fn record(&self) -> &crate::wire::Record {
        &self.record
    }

    /// The answer and its record, taken apart.
    pub fn into_parts(self) -> (Response, crate::wire::Record) {
        (self.response, self.record)
    }
}

/// A client of one daemon.
#[derive(Clone)]
pub struct Client {
    host: String,
    port: u16,
    /// The host and port as the address wrote them, for the `Host` header (as Go sends it).
    authority: String,
    pub(crate) token: Option<String>,
    timeout: Duration,
    /// `with_rate_limit_retries`: how many more sends, and the most waiting in all.
    rate_retries: u32,
    rate_max_wait: Duration,
    pub(crate) daemon_name: Option<String>,
    /// The name lookup: the system's, which a test replaces.
    lookup: Lookup,
    /// Set for an `https://` daemon: the name its certificate must carry and the roots.
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::Tls>,
}

impl std::fmt::Debug for Client {
    // The token is a credential: it is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("daemon_name", &self.daemon_name)
            .field("https", &self.https())
            .finish_non_exhaustive()
    }
}

/// One HTTP answer, as read.
struct HttpAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpAnswer {
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }

    /// Whether the answer is JSON as connect-go v1.20.0 takes it, for a success and for an
    /// error's body alike (`connectValidateUnaryResponseContentType`): one Content-Type of
    /// exactly `application/json` or `application/json; charset=utf-8`. Go reads the first of
    /// several Content-Type headers; two are refused here, which refuses more than Go, never
    /// less.
    fn json(&self) -> bool {
        matches!(self.values("Content-Type").as_slice(), [c] if JSON_CONTENT_TYPES.contains(c))
    }
}

/// The content types connect-go v1.20.0 reads as JSON, exactly (case included).
const JSON_CONTENT_TYPES: [&str; 2] = ["application/json", "application/json; charset=utf-8"];

fn fresh_request_id() -> io::Result<String> {
    // Sixteen bytes from the kernel's random source: the standard library has no portable
    // random number source, so this slice runs on Unix-like systems (the design names the
    // one package that would make it portable).
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(crate::sha256::hex(&b))
}

/// The connection, read and written against one deadline for the whole call: each read and
/// write waits at most the time left, and none starts once it has passed. A daemon that
/// sends one byte at a time cannot hold the call past it.
pub(crate) struct Deadline {
    stream: TcpStream,
    pub(crate) until: Instant,
}

impl Deadline {
    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the call's deadline passed"));
        }
        Ok(left)
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        self.stream.set_write_timeout(Some(left))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A read that failed: past the deadline, or the connection failed or closed before the end
/// its framing states, so the call may have run and the transport failed (Go's client reads
/// an answer cut short as `unavailable`, internal/clientsuite/testdata/cut-answers.json);
/// any other failure leaves the answer unreadable.
fn read_failed(e: &io::Error, what: &str) -> Error {
    match e.kind() {
        io::ErrorKind::TimedOut
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::UnexpectedEof => Error::Transport(io::Error::new(e.kind(), format!("{what}: {e}"))),
        _ => Error::Malformed(what.into()),
    }
}

/// The longest header line, chunk size line or trailer line read: Go's reader allows one
/// line of its whole header budget; 8 KiB is far past any line plimsolld writes.
const MAX_LINE_BYTES: u64 = 8192;

/// What an answer over its size limit is refused with.
const OVER_LIMIT: &str = "the answer is over the size limit";

fn read_line(r: &mut impl BufRead, limit: &mut usize) -> Result<String, Error> {
    let mut line = Vec::new();
    let n = r.by_ref().take(MAX_LINE_BYTES).read_until(b'\n', &mut line).map_err(Error::Transport)?;
    *limit = limit.checked_sub(n).ok_or_else(|| Error::Malformed(OVER_LIMIT.into()))?;
    if !line.ends_with(b"\n") && (line.len() as u64) < MAX_LINE_BYTES {
        // The connection closed inside a line: the answer was cut short on the way.
        return Err(Error::Transport(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the answer ends before its framing says it does",
        )));
    }
    if !line.ends_with(b"\r\n") {
        return Err(Error::Malformed("a line over 8 KiB, or one that ends without a carriage return".into()));
    }
    line.truncate(line.len() - 2);
    String::from_utf8(line).map_err(|_| Error::Malformed("a header line that is not UTF-8".into()))
}

/// A header's name: an RFC 9110 token, so no space before the colon (Go's reader refuses one).
fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Space and tab, the only whitespace HTTP trims around a header's value.
fn trim_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// The informational answers (1xx) a daemon may send before its answer, at most, as Go's
/// client allows.
const MAX_INFORMATIONAL: usize = 5;

/// The most bytes one answer's head (its status line and headers) may take, and the most
/// header lines it may hold. Kept as two strings each, a header costs far more in memory
/// than on the wire (32 MiB of four-byte lines once took 640 MiB), so the head has a budget
/// of its own, far under the answer's: plimsolld's heads are a few hundred bytes and under
/// ten headers, and Go's client allows 10 MiB of them (`Transport.MaxResponseHeaderBytes`).
const MAX_HEAD_BYTES: usize = 64 << 10;
const MAX_HEADERS: usize = 128;

/// One answer's head, as read: its status, whether its status line says HTTP/1.0, and its
/// headers in order.
struct Head {
    status: u16,
    http10: bool,
    headers: Vec<(String, String)>,
}

fn read_head(r: &mut impl BufRead, left: &mut usize) -> Result<Head, Error> {
    let budget = MAX_HEAD_BYTES.min(*left);
    let mut head = budget;
    let result = read_head_within(r, &mut head);
    *left -= budget - head;
    result
}

fn read_head_within(r: &mut impl BufRead, left: &mut usize) -> Result<Head, Error> {
    let over = |e: Error| match e {
        Error::Malformed(m) if m == OVER_LIMIT => {
            Error::Malformed(format!("the answer's headers are over {} KiB", MAX_HEAD_BYTES >> 10))
        }
        e => e,
    };
    let status_line = read_line(r, left).map_err(over)?;
    let mut parts = status_line.splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(Error::Malformed(format!("not an HTTP status line: {status_line:?}")));
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Error::Malformed(format!("not an HTTP/1 answer: {version:?}")));
    }
    if code.len() != 3 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Malformed(format!("not an HTTP status: {code:?}")));
    }
    let status: u16 = code.parse().expect("three digits");
    let mut headers = Vec::new();
    loop {
        let line = read_line(r, left).map_err(over)?;
        if line.is_empty() {
            break;
        }
        if headers.len() == MAX_HEADERS {
            return Err(Error::Malformed(format!("the answer has more than {MAX_HEADERS} header lines")));
        }
        // An obsolete folded line continues the header before it; it is refused, not joined.
        if line.starts_with([' ', '\t']) {
            return Err(Error::Malformed("a folded header line".into()));
        }
        let Some((k, v)) = line.split_once(':').filter(|(k, _)| token(k)) else {
            return Err(Error::Malformed(format!("not a header: {line:?}")));
        };
        headers.push((k.to_owned(), trim_ows(v).to_owned()));
    }
    Ok(Head { status, http10: version == "HTTP/1.0", headers })
}

/// The connection a call is written to and read from: the socket itself, or TLS over it.
/// Either way every byte goes through the call's one deadline.
enum Wire {
    Plain(Deadline),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, Deadline>>),
    #[cfg(feature = "tls")]
    TlsReadOnly(crate::tls::ReadOnly),
}

impl Wire {
    /// The connection after a write to it failed: what had arrived can still be read.
    fn after_failed_write(self) -> Wire {
        match self {
            #[cfg(feature = "tls")]
            Wire::Tls(s) => Wire::TlsReadOnly(crate::tls::ReadOnly(s)),
            wire => wire,
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Wire::Tls(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Wire::TlsReadOnly(s) => s.read(buf),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Wire::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Wire::Tls(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Wire::TlsReadOnly(_) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Wire::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Wire::Tls(s) => s.flush(),
            #[cfg(feature = "tls")]
            Wire::TlsReadOnly(_) => Ok(()),
        }
    }
}

/// Whether a write failed because the other side closed the connection.
fn closed_by_peer(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)
}

fn read_answer(stream: impl Read) -> Result<HttpAnswer, Error> {
    let mut r = BufReader::new(stream);
    let mut left = MAX_RESPONSE_BYTES;
    let mut informational = 0;
    let (status, http10, headers) = loop {
        let Head { status, http10, headers } = read_head(&mut r, &mut left)?;
        match status {
            101 => return Err(Error::Malformed("the daemon switched protocols".into())),
            100..=199 if informational < MAX_INFORMATIONAL => informational += 1,
            100..=199 => return Err(Error::Malformed("too many informational answers".into())),
            _ => break (status, http10, headers),
        }
    };
    let answer = HttpAnswer { status, headers, body: Vec::new() };
    let codings = answer.values("Transfer-Encoding");
    let lengths = answer.values("Content-Length");
    let chunked = match codings.as_slice() {
        [] => false,
        // Go ignores Transfer-Encoding on HTTP/1.0 and reads such a body another way, so it
        // is refused here rather than read as chunks (finding rust-client-11).
        _ if http10 => return Err(Error::Malformed("an HTTP/1.0 answer with a transfer coding".into())),
        // Chunks are the only transfer coding this client reads, as Go's.
        [c] if c.eq_ignore_ascii_case("chunked") => true,
        _ => return Err(Error::Malformed(format!("a transfer coding this client does not read: {codings:?}"))),
    };
    if chunked && !lengths.is_empty() {
        return Err(Error::Malformed("an answer framed both by chunks and by a length".into()));
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let size_line = read_line(&mut r, &mut left)?;
            let size_text = size_line.split(';').next().unwrap_or("").trim_end_matches([' ', '\t']);
            if size_text.is_empty() || size_text.len() > 16 || !size_text.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Malformed("a bad chunk size".into()));
            }
            let size = usize::from_str_radix(size_text, 16).map_err(|_| Error::Malformed("a bad chunk size".into()))?;
            if size == 0 {
                // Trailers, then the empty line that ends the answer cleanly.
                while !read_line(&mut r, &mut left)?.is_empty() {}
                break;
            }
            left = left.checked_sub(size).ok_or_else(|| Error::Malformed(OVER_LIMIT.into()))?;
            let start = body.len();
            body.resize(start + size, 0);
            r.read_exact(&mut body[start..]).map_err(|e| read_failed(&e, "the answer ends inside a chunk"))?;
            if !read_line(&mut r, &mut left)?.is_empty() {
                return Err(Error::Malformed("a chunk without its line end".into()));
            }
        }
    } else if let [length] = lengths.as_slice() {
        if length.is_empty() || !length.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Error::Malformed("a bad Content-Length".into()));
        }
        let n: usize = length.parse().map_err(|_| Error::Malformed("a bad Content-Length".into()))?;
        if n > left {
            return Err(Error::Malformed(OVER_LIMIT.into()));
        }
        body.resize(n, 0);
        r.read_exact(&mut body).map_err(|e| read_failed(&e, "the answer is shorter than its Content-Length"))?;
    } else {
        // An end shown only by the connection closing cannot be told from an answer cut
        // off on the way, and two lengths cannot both be right, so neither is believed.
        return Err(Error::Malformed("the answer states neither one length nor chunks".into()));
    }
    Ok(HttpAnswer { body, ..answer })
}

/// Whether `host` names this machine, by the Go client's rule (`isLoopbackHost`):
/// `localhost` in any case, or an IP address `net.IP.IsLoopback` takes, which is any IPv4
/// address in `127.0.0.0/8`, `::1`, and an IPv4 loopback address written as `::ffff:a.b.c.d`.
/// A name that only starts like one (`127.0.0.1.example`) is another machine's.
fn this_machine(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_loopback(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        Err(_) => false,
    }
}

/// A credential or host that could not be written into a request head as it is: a byte
/// below 0x21 (a space, a tab, a line break, a control) or 0x7f. A line break would add
/// headers of its own; Go's HTTP client refuses such a value before sending.
fn header_safe(s: &str) -> bool {
    s.bytes().all(|c| c > 0x20 && c != 0x7f)
}

impl Client {
    /// A client of the daemon at `base`: `http://host:port`, or, built with the `tls`
    /// feature, `https://host:port`. Without a port (or with an empty one), `http://` takes 80
    /// and `https://` 443, as the Go and Python clients do; an IPv6 address is written in
    /// brackets (`[::1]`). A path, a query, a fragment or a user name is refused.
    ///
    /// An `http://` address must name this machine: `localhost` (in any case), an address in
    /// `127.0.0.0/8`, `::1`, or `::ffff:` before an address in `127.0.0.0/8` (the Go client's
    /// rule, `net.IP.IsLoopback`). Any other host is refused with [`Error::InsecureHttp`]
    /// before anything is sent; [`Client::new_insecure_http`] takes it.
    pub fn new(base: &str) -> Result<Client, Error> {
        Client::build(base, false)
    }

    /// As [`Client::new`], and also takes an `http://` address to a host that is not this
    /// machine (the Go client's `WithInsecureHTTP`, the Python client's `insecure_http`).
    /// The token and the code then cross that network unencrypted; use it only on a network
    /// where nothing else can read or change them.
    pub fn new_insecure_http(base: &str) -> Result<Client, Error> {
        Client::build(base, true)
    }

    fn build(base: &str, insecure_http: bool) -> Result<Client, Error> {
        // The scheme in any case, as Go's URL parser reads it.
        let lower = base.get(..8).unwrap_or(base).to_ascii_lowercase();
        let (https, rest) = if lower.starts_with("http://") {
            (false, &base[7..])
        } else if lower.starts_with("https://") {
            if !cfg!(feature = "tls") {
                return Err(Error::Usage(format!(
                    "{base:?}: this client was built without its tls feature, so it speaks plain http:// only"
                )));
            }
            (true, &base[8..])
        } else {
            return Err(Error::Usage(format!("{base:?}: the address starts with http:// or https://")));
        };
        let authority = rest.trim_end_matches('/');
        if authority.contains('/') {
            return Err(Error::Usage(format!(
                "{base:?}: an address with a path after its host is not taken; give the host and port only"
            )));
        }
        let bad = || Error::Usage(format!("{base:?}: not a host and port"));
        // A bracketed IPv6 address, or a name or IPv4 address of letters, digits, `.`, `-`
        // and `_`; a colon outside brackets starts the port, so an IPv6 address must be
        // bracketed. Go's URL parser takes more (`!$&'()*+,;=~<>"` in a name, an IPv6 zone,
        // percent escapes, names it turns into punycode); none of them names a daemon here,
        // and testdata/limits-refused-beyond-go.txt lists each one refused.
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(bad)?;
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(bad());
            }
            match after {
                "" => (host, None),
                _ => (host, Some(after.strip_prefix(':').ok_or_else(bad)?)),
            }
        } else {
            let (host, port) = match authority.split_once(':') {
                None => (authority, None),
                Some((host, port)) => (host, Some(port)),
            };
            if !host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')) {
                return Err(bad());
            }
            (host, port)
        };
        // An empty port (`host:`) is no port, as Go's URL parser reads it.
        let port: u16 = match port.filter(|p| !p.is_empty()) {
            None if https => 443,
            None => 80,
            Some(p) if p.bytes().all(|c| c.is_ascii_digit()) => {
                p.parse().map_err(|_| Error::Usage(format!("{base:?}: the port is not a number up to 65535")))?
            }
            Some(_) => return Err(Error::Usage(format!("{base:?}: the port is not a number"))),
        };
        if host.is_empty() {
            return Err(bad());
        }
        if !https && !insecure_http && !this_machine(host) {
            return Err(Error::InsecureHttp(base.to_owned()));
        }
        #[cfg(feature = "tls")]
        let tls = if https {
            Some(crate::tls::Tls::new(host).map_err(|e| Error::Usage(format!("{base:?}: {e}")))?)
        } else {
            None
        };
        Ok(Client {
            host: host.to_owned(),
            port,
            // An empty port is dropped from the Host header, as Go's client drops it.
            authority: authority.strip_suffix(':').unwrap_or(authority).to_owned(),
            token: None,
            // Seven minutes, as the Go, Python and TypeScript clients: the daemon's five-minute ceiling
            // on a run, plus 30 s to start a provider's sandbox and 38 s to read its artifacts and delete
            // it (6 min 8 s), with margin.
            timeout: Duration::from_secs(420),
            rate_retries: DEFAULT_RATE_LIMIT_RETRIES,
            rate_max_wait: DEFAULT_RATE_LIMIT_MAX_WAIT,
            daemon_name: None,
            lookup: system_lookup,
            #[cfg(feature = "tls")]
            tls,
        })
    }

    /// The host calls connect to, as the address wrote it (an IPv6 address without its
    /// brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port calls connect to: the address's, or 80 for `http://` and 443 for `https://`
    /// when it names none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether calls go over TLS (an `https://` address).
    pub fn https(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    /// Trusts every certificate in the PEM file at `path` as a root, beside the system's: for
    /// a daemon whose certificate an operator's own certificate authority issued. It adds
    /// roots and removes no check: the certificate must still chain to a root, carry the
    /// host's name and be within its dates. Refused for an `http://` client, and for a file
    /// that holds no certificate or one that cannot be a root. Built only with the `tls` feature.
    #[cfg(feature = "tls")]
    pub fn with_root_certificate_file(mut self, path: impl AsRef<std::path::Path>) -> Result<Client, Error> {
        let Some(tls) = &self.tls else {
            return Err(Error::Usage("a root certificate is for an https:// daemon; this one is http://".into()));
        };
        self.tls = Some(tls.add_roots(path.as_ref()).map_err(Error::Usage)?);
        Ok(self)
    }

    /// Sends `token` as a bearer credential on every call. Refused, as Go's client refuses
    /// it, when it holds a byte that cannot stand in a request head as it is (a space, a
    /// line break, a control character): a token read from a file with its newline would
    /// otherwise end the headers early.
    pub fn with_token(mut self, token: &str) -> Result<Client, Error> {
        if token.is_empty() || !header_safe(token) {
            return Err(Error::Usage(
                "the token is empty or holds a space, a line break or a control character".into(),
            ));
        }
        self.token = Some(token.to_owned());
        Ok(self)
    }

    /// Names the daemon for session checkpoints: the application's own short name for it
    /// (1 to 64 of `[A-Za-z0-9._-]`), never a URL, so a checkpoint read back from a store
    /// can only reach a client the application configured. Without it, sessions cannot be
    /// checkpointed or attached.
    pub fn with_daemon_name(mut self, name: &str) -> Result<Client, Error> {
        if !crate::session::valid_daemon_name(name) {
            return Err(Error::Usage(format!("{name:?} is not a daemon name: 1 to 64 of [A-Za-z0-9._-]")));
        }
        self.daemon_name = Some(name.to_owned());
        Ok(self)
    }

    /// The longest one call may take, from looking up the host's name to the last byte of its
    /// answer: a deadline for the whole call, not a limit on each read. It covers every send
    /// and wait of a call that is sent again after a rate refusal
    /// ([`Client::with_rate_limit_retries`]) together. A lookup that has not
    /// ended by then is given up (nothing was sent); its thread ends when the resolver answers.
    /// A timeout over a year (`Duration::MAX` for "never") is a year: a deadline the clock
    /// can hold, longer than any call.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Client {
        self.timeout = timeout.min(Duration::from_hours(365 * 24));
        self
    }

    /// How a refusal marked not dispatched, reason capacity, that states a wait (a daemon's
    /// rate states the time until the caller's next token, as a `google.rpc.RetryInfo`
    /// detail) is answered: waited out (the stated wait plus up to a fifth more at random)
    /// and sent again, as a new request with a fresh ID, up to `retries` more times and
    /// `max_wait` of waiting in all. A wait that would pass `max_wait` or the call's deadline
    /// is not begun, and the refusal is returned with its [`CallError::retry_after`].
    /// `retries` 0 turns it off. Nothing else is sent again: an error without the mark may
    /// have run. Default: [`DEFAULT_RATE_LIMIT_RETRIES`] and [`DEFAULT_RATE_LIMIT_MAX_WAIT`]
    /// (Go: `client.WithRateLimitRetries`).
    #[must_use]
    pub fn with_rate_limit_retries(mut self, retries: u32, max_wait: Duration) -> Client {
        self.rate_retries = retries;
        self.rate_max_wait = max_wait;
        self
    }

    /// Runs `req` and returns its answer once its record checks. The protocol number is
    /// this client's, whatever `req` states.
    pub fn run(&self, req: &Request) -> Result<Checked, Error> {
        if req.session_id.is_some() {
            return Err(Error::Usage("a session call is not a Run request (use Session::call)".into()));
        }
        // Go's own checks before sending (sandbox.Validate*): the floor, the code, the
        // files, the steps and the artifacts, and no module run or empty payload.
        crate::validate::request(req).map_err(Error::Usage)?;
        if !req.trace_id.is_empty() && !valid_trace_id(&req.trace_id) {
            return Err(Error::Usage("the trace ID is outside [A-Za-z0-9._:-]{1,64}".into()));
        }
        if let Err(why) = record::validate_software_rule(&req.software_rule) {
            return Err(Error::Usage(why));
        }
        let mut req = req.clone();
        req.protocol = PROTOCOL;
        let response = Response::from_json(&self.call("Run", &req.to_json())?)?;
        let record = record::check_run(&req, &response).map_err(Error::Record)?;
        Ok(Checked { response, record })
    }

    /// What the daemon says it offers: its protocol number, provider, tier and whether it
    /// keeps sessions. A statement of configuration, not evidence of a run: every run's
    /// record is what this client checks.
    pub fn describe(&self) -> Result<crate::wire::Describe, Error> {
        Ok(crate::wire::Describe::from_json(&self.call("Describe", "{}")?)?)
    }

    /// Sends one call of the service and returns the JSON body of its bound success, sent
    /// again after a rate refusal's stated wait (`with_rate_limit_retries`).
    pub(crate) fn call(&self, method: &str, body: &str) -> Result<json::Value, Error> {
        self.call_within(method, body, self.timeout)
    }

    /// [`Client::call`], given up after `budget` when that is shorter than the timeout. Every
    /// call goes through here, so here the token is taken out of what an error quotes.
    pub(crate) fn call_within(&self, method: &str, body: &str, budget: Duration) -> Result<json::Value, Error> {
        self.send_within(method, body, budget).map_err(|e| without_token(e, self.token.as_deref()))
    }

    fn send_within(&self, method: &str, body: &str, budget: Duration) -> Result<json::Value, Error> {
        let until = Instant::now() + budget.min(self.timeout);
        let mut waited = Duration::ZERO;
        let mut attempt = 0;
        loop {
            let answer = self.post(method, body, until)?;
            let err = match ok_body(&answer.0, &answer.1) {
                Err(Error::Call(e)) => e,
                other => return other,
            };
            let Some(hint) = err.retry_after().filter(|_| attempt < self.rate_retries) else {
                return Err(Error::Call(err));
            };
            // At least the stated wait, as RetryInfo asks, and up to a fifth more, so callers
            // refused together do not all come back in the same instant.
            let wait = hint + hint.mul_f64(jitter() / 5.0);
            if waited + wait > self.rate_max_wait || wait >= until.saturating_duration_since(Instant::now()) {
                return Err(Error::Call(err));
            }
            std::thread::sleep(wait);
            waited += wait;
            attempt += 1;
        }
    }
}

/// An error with the bearer token taken out of its text: an answer can repeat the token it was
/// sent, and an error quotes what it could not read and a refusal's own message (Go:
/// `withoutToken`).
fn without_token(e: Error, token: Option<&str>) -> Error {
    let clean = |s: String| match token {
        Some(t) if s.contains(t) => s.replace(t, "<redacted>"),
        _ => s,
    };
    match e {
        Error::Malformed(m) => Error::Malformed(clean(m)),
        Error::Call(mut e) => {
            e.message = clean(e.message);
            Error::Call(e)
        }
        e => e,
    }
}

/// The default of [`Client::with_rate_limit_retries`]'s `retries`: two more sends, three in
/// all, as the `anthropic` and `openai` Python packages' default of two retries (Go:
/// `client.DefaultRateLimitRetries`).
pub const DEFAULT_RATE_LIMIT_RETRIES: u32 = 2;
/// The default of [`Client::with_rate_limit_retries`]'s `max_wait` (Go:
/// `client.DefaultRateLimitMaxWait`).
pub const DEFAULT_RATE_LIMIT_MAX_WAIT: Duration = Duration::from_secs(30);

/// A number in [0, 1) for a wait's jitter, from the standard library's per-process random
/// hash keys: no random number crate, and nothing secret rides on it.
fn jitter() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(u64::from(std::process::id()));
    #[allow(clippy::cast_precision_loss)]
    let x = (h.finish() >> 11) as f64;
    x / 9_007_199_254_740_992.0 // 2^53, exactly representable
}

/// The JSON body of a bound success, or the error the answer states.
fn ok_body(answer: &HttpAnswer, id: &str) -> Result<json::Value, Error> {
    let echo = answer.values(REQUEST_ID_HEADER);
    let bound = echo.len() == 1 && echo[0] == id;
    if answer.status != 200 {
        let mark = answer.values(NOT_DISPATCHED_HEADER).first().copied();
        // connect-go reads an error's body only when it is JSON; of any other content type
        // the code is the HTTP status's and no detail is read, which an empty body gives
        // (status-answers.json, finding rust-client-5).
        let body: &[u8] = if answer.json() { &answer.body } else { b"" };
        return Err(Error::Call(error_from_wire(answer.status, body, bound, mark)));
    }
    if !bound {
        return Err(Error::Call(CallError {
            code: "data_loss".into(),
            message: "the answer does not carry this request's ID back".into(),
            not_dispatched: None,
            session_ended: None,
            answer_not_bound: true,
            unanswered: None,
            extra: None,
        }));
    }
    // A Connect success is a 200 of JSON and nothing else: a 200 of another content type (or
    // none) is an answer this client cannot read, sent after the request, so the call may
    // have run (data_loss, no mark), as the Go, Python and TypeScript clients read it
    // (internal/clientsuite/testdata/status-answers.json).
    if !answer.json() {
        let ctype = answer.values("Content-Type").join(", ");
        return Err(Error::Call(CallError {
            code: "data_loss".into(),
            message: format!(
                "the answer's content type is {:?}, not application/json; the call may have run",
                if ctype.is_empty() { "none" } else { &ctype }
            ),
            not_dispatched: None,
            session_ended: None,
            answer_not_bound: false,
            unanswered: None,
            extra: None,
        }));
    }
    json::parse_bytes(&answer.body).map_err(|e| Error::Malformed(format!("the answer's body is not JSON: {e}")))
}

/// A name lookup: the addresses of a host name at a port, in the order to try them.
type Lookup = fn(&str, u16) -> io::Result<Vec<SocketAddr>>;

fn system_lookup(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    (name, port).to_socket_addrs().map(Iterator::collect)
}

/// The addresses of `host`, looked up within the call's deadline. An IP address needs no
/// lookup. A name is looked up on a thread of its own, since the standard library's lookup
/// (`getaddrinfo`) takes no timeout: past the deadline the call gives up with nothing sent,
/// as Go's dialer does, and the thread ends when the system's resolver answers.
fn resolve(host: &str, port: u16, until: Instant, lookup: Lookup) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (tx, rx) = mpsc::channel();
    let name = host.to_owned();
    std::thread::Builder::new()
        .name("plimsoll-lookup".into())
        .spawn(move || {
            let _ = tx.send(lookup(&name, port));
        })
        .map_err(Error::NotSent)?;
    match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        Ok(found) => found.map_err(Error::NotSent),
        Err(_) => Err(Error::NotSent(io::Error::new(
            io::ErrorKind::TimedOut,
            "the host name lookup did not end before the call's deadline",
        ))),
    }
}

/// The longest each address of the daemon's name is given to accept a connection, within the
/// call's deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A connection to the first of `addrs` that accepts one, made by `connect` before `until`.
fn connect_one<T>(
    addrs: &[SocketAddr],
    until: Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<T>,
) -> io::Result<T> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the host has no address");
    for a in addrs {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the call's deadline passed before a connection opened",
            ));
        }
        match connect(a, left.min(CONNECT_TIMEOUT)) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A connection to `addr`. The request goes out as it is written: with the system's default
/// its body would wait for the daemon's word that its headers came, a round trip on each call.
fn connect(addr: &SocketAddr, within: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(addr, within)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

impl Client {
    fn post(&self, method: &str, body: &str, until: Instant) -> Result<(HttpAnswer, String), Error> {
        let path = format!("/plimsoll.v1.SandboxService/{method}");
        let id = fresh_request_id().map_err(|e| Error::Usage(format!("no random request ID: {e}")))?;
        let addrs = resolve(&self.host, self.port, until, self.lookup)?;
        let stream = connect_one(&addrs, until, connect).map_err(Error::NotSent)?;
        let stream = Deadline { stream, until };
        // Over TLS, the whole handshake first, within the deadline: until it has succeeded
        // nothing of the request is written, so a refusal here sent nothing.
        #[cfg(feature = "tls")]
        let mut stream = match &self.tls {
            Some(tls) => Wire::Tls(Box::new(tls.handshake(stream).map_err(Error::NotSent)?)),
            None => Wire::Plain(stream),
        };
        #[cfg(not(feature = "tls"))]
        let mut stream = Wire::Plain(stream);
        let host = &self.authority;
        let auth = self.token.as_ref().map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nConnect-Protocol-Version: 1\r\n\
             {REQUEST_ID_HEADER}: {id}\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // From the first byte written, the call may have run.
        let written = stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body.as_bytes()))
            .and_then(|()| stream.flush());
        match written {
            Ok(()) => Ok((read_answer(stream)?, id)),
            // The daemon can answer before the whole request is sent (a refusal needs no body)
            // and close its end; its answer, which may say nothing ran, is read instead of being
            // lost to the write. With no whole answer there, the write's failure is the error.
            Err(e) if closed_by_peer(&e) => match read_answer(stream.after_failed_write()) {
                Ok(answer) => Ok((answer, id)),
                Err(Error::Transport(_)) => Err(Error::Transport(e)),
                Err(other) => Err(other),
            },
            Err(e) => Err(Error::Transport(e)),
        }
    }
}

#[cfg(test)]
mod tests;
