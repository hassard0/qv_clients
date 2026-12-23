//! Loopback WebSocket service used by the Quantum Ready page.
//!
//! /v1/control   hello (this computer's networks), sweep (which TLS ports are open),
//!               rdns (reverse names), verdict (what the page's engine concluded, shown in the window)
//! /v1/probe     one TCP connection that carries ClientHello records out and the answer back

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

pub const PORTS: [u16; 3] = [47613, 47614, 47615];
/// Pages allowed to use the connector. The second entry is the local test build.
const ORIGINS: [&str; 2] = ["https://qvigilant.com", "http://localhost:8787"];
const TLS_PORTS: &[u16] = &[443, 8443, 9443, 4443, 10443, 2083, 2087, 2096, 6443, 8006, 465, 636, 853, 989, 990, 992, 993, 995, 5061, 1012, 10250, 2379, 2376, 9200, 9093, 8883, 5671, 6380, 27017, 5986, 5989, 3269, 8200];
/// Every port the connector will open. Must match ALL_PORTS in shared/proto.ts.
const ALL_PORTS: &[u16] = &[443, 8443, 9443, 4443, 10443, 2083, 2087, 2096, 6443, 8006, 465, 636, 853, 989, 990, 992, 993, 995, 5061, 1012, 10250, 2379, 2376, 9200, 9093, 8883, 5671, 6380, 27017, 5986, 5989, 3269, 8200, 22, 2222, 25, 587, 2525, 143, 110, 389, 5432, 3306, 1433, 3389];
/// IKEv2, over UDP.
const IKE_PORTS: &[u16] = &[500, 4500];

/// Ports each protocol may be asked for, and the exact frames a client sends before its
/// ClientHello. Must match PROTO_PORTS and PREAMBLE in shared/proto.ts.
fn proto_ports(proto: &str) -> &'static [u16] {
    match proto {
        "tls" => TLS_PORTS,
        "ssh" => &[22, 2222],
        "smtp" => &[25, 587, 2525],
        "imap" => &[143],
        "pop3" => &[110],
        "ldap" => &[389],
        "postgres" => &[5432],
        "mysql" => &[3306],
        "mssql" => &[1433],
        "rdp" => &[3389],
        _ => &[],
    }
}
fn preamble(proto: &str) -> &'static [&'static [u8]] {
    match proto {
        "ssh" => &[b"SSH-2.0-QuantumReady_1.0\r\n"],
        "smtp" => &[b"EHLO quantum-ready.invalid\r\n", b"STARTTLS\r\n"],
        "imap" => &[b"a1 STARTTLS\r\n"],
        "pop3" => &[b"STLS\r\n"],
        "ldap" => &[b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"],
        "postgres" => &[&[0, 0, 0, 8, 4, 0xd2, 0x16, 0x2f]],
        "rdp" => &[&[3, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]],
        "mysql" => &[&[0x20, 0, 0, 1, 0x01, 0x8a, 0x08, 0x00, 0, 0, 0, 1, 0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
        "mssql" => &[&[0x12, 0x01, 0x00, 0x2f, 0, 0, 1, 0, 0, 0x00, 0x1a, 0x00, 0x06, 1, 0x00, 0x20, 0x00, 0x01, 2, 0x00, 0x21, 0x00, 0x01, 3, 0x00, 0x22, 0x00, 0x04, 4, 0x00, 0x26, 0x00, 0x01, 0xff, 0x10, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0, 0x00]],
        _ => &[],
    }
}
fn max_frames(proto: &str) -> usize {
    preamble(proto).len() + if proto == "ssh" { 0 } else { 2 }
}
/// `index` counts the client's frames from zero.
pub fn frame_allowed(proto: &str, index: usize, b: &[u8]) -> bool {
    let pre = preamble(proto);
    if index < pre.len() {
        return b == pre[index];
    }
    if proto == "ssh" {
        return false;
    }
    let n = index - pre.len();
    if n >= 2 {
        return false;
    }
    if proto == "mssql" {
        // One TDS pre-login packet whose whole body is the TLS flight.
        if b.len() < 9 || b[0] != 0x12 || b[1] != 0x01 || (((b[2] as usize) << 8) | b[3] as usize) != b.len() {
            return false;
        }
        return client_frame_allowed(&b[8..], n == 0);
    }
    client_frame_allowed(b, n == 0)
}
fn proto_label(proto: &str) -> &'static str {
    match proto {
        "ssh" => "SSH",
        "smtp" => "SMTP",
        "imap" => "IMAP",
        "pop3" => "POP3",
        "ldap" => "LDAP",
        "postgres" => "PostgreSQL",
        "mysql" => "MySQL",
        "mssql" => "SQL Server",
        "rdp" => "Remote Desktop",
        _ => "TLS",
    }
}
const MAX_CLIENT_BYTES: usize = 6000;
const MAX_SERVER_BYTES: usize = 128 * 1024;
const FEED_MAX: usize = 250;

#[derive(Clone, Serialize)]
pub struct Entry {
    pub id: u64,
    pub at: u64,
    /// page | sweep | probe | note
    pub kind: &'static str,
    pub title: String,
    pub detail: String,
    /// working | ok | hybrid | classical | failed | quiet
    pub state: String,
}

#[derive(Default)]
struct Inner {
    feed: VecDeque<Entry>,
    listening: Option<u16>,
    error: Option<String>,
    pages: i64,
    active: i64,
    handshakes: u64,
    open_services: u64,
    swept: u64,
    bytes_out: u64,
    bytes_in: u64,
    hybrid: u64,
    classical: u64,
    networks: Vec<String>,
    /// Ports that devices advertised in this session's discovery. The engine may shake hands with these too.
    advertised: HashSet<(Ipv4Addr, u16)>,
}

#[derive(Serialize)]
pub struct Snapshot {
    listening: Option<u16>,
    error: Option<String>,
    pages: i64,
    active: i64,
    handshakes: u64,
    open_services: u64,
    swept: u64,
    bytes_out: u64,
    bytes_in: u64,
    hybrid: u64,
    classical: u64,
    networks: Vec<String>,
    feed: Vec<Entry>,
    version: &'static str,
}

pub struct Shared {
    inner: Mutex<Inner>,
    next: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Shared {
    pub fn new() -> Self {
        Shared { inner: Mutex::new(Inner::default()), next: AtomicU64::new(1) }
    }
    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }
    fn push(&self, kind: &'static str, title: String, detail: String, state: &str) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.with(|i| {
            i.feed.push_front(Entry { id, at: now_ms(), kind, title, detail, state: state.to_string() });
            i.feed.truncate(FEED_MAX);
        });
        id
    }
    fn update(&self, id: u64, detail: Option<String>, state: Option<&str>) {
        self.with(|i| {
            if let Some(e) = i.feed.iter_mut().find(|e| e.id == id) {
                if let Some(d) = detail {
                    e.detail = d;
                }
                if let Some(s) = state {
                    e.state = s.to_string();
                }
            }
        });
    }
    pub fn snapshot(&self) -> Snapshot {
        self.with(|i| Snapshot {
            listening: i.listening,
            error: i.error.clone(),
            pages: i.pages,
            active: i.active,
            handshakes: i.handshakes,
            open_services: i.open_services,
            swept: i.swept,
            bytes_out: i.bytes_out,
            bytes_in: i.bytes_in,
            hybrid: i.hybrid,
            classical: i.classical,
            networks: i.networks.clone(),
            feed: i.feed.iter().cloned().collect(),
            version: env!("CARGO_PKG_VERSION"),
        })
    }
    pub fn clear(&self) {
        self.with(|i| i.feed.clear());
    }
}

/// IPv4 networks this computer is attached to, as (address, prefix length).
fn networks() -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    if let Ok(list) = if_addrs::get_if_addrs() {
        for i in list {
            if i.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = i.addr {
                if v4.ip.is_link_local() {
                    continue;
                }
                let prefix = u32::from(v4.netmask).leading_ones() as u8;
                out.push((v4.ip, prefix));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn network_text(ip: Ipv4Addr, prefix: u8) -> String {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
    format!("{}/{}", Ipv4Addr::from(u32::from(ip) & mask), prefix)
}

pub async fn run(shared: Arc<Shared>) {
    shared.with(|i| i.networks = networks().into_iter().map(|(ip, p)| network_text(ip, p)).collect());
    let mut listener = None;
    for port in PORTS {
        if let Ok(l) = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await {
            listener = Some((l, port));
            break;
        }
    }
    let Some((listener, port)) = listener else {
        shared.with(|i| i.error = Some("Another program is using the connector's ports. Close the other copy of the connector and start this one again.".into()));
        return;
    };
    shared.with(|i| i.listening = Some(port));
    shared.push("note", "Ready".into(), "Open the Quantum Ready page in your browser. It finds this connector by itself.".into(), "quiet");
    loop {
        let Ok((stream, peer)) = listener.accept().await else { continue };
        if !peer.ip().is_loopback() {
            continue;
        }
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = serve(stream, shared).await;
        });
    }
}

async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Result<(), ()> {
    let _ = stream.set_nodelay(true);
    let mut path = String::new();
    let check = |req: &Request, res: Response| -> Result<Response, ErrorResponse> {
        let origin = req.headers().get("origin").and_then(|v| v.to_str().ok()).unwrap_or("");
        if !ORIGINS.contains(&origin) {
            let mut r = ErrorResponse::new(Some("This connector only talks to the Quantum Ready page.".into()));
            *r.status_mut() = StatusCode::FORBIDDEN;
            return Err(r);
        }
        path = req.uri().path().to_string();
        Ok(res)
    };
    let ws = tokio_tungstenite::accept_hdr_async(stream, check).await.map_err(|_| ())?;
    match path.as_str() {
        "/v1/control" => control(ws, shared).await,
        "/v1/probe" => probe(ws, shared).await,
        "/v1/udp" => udp(ws, shared).await,
        _ => Err(()),
    }
}

type Ws = tokio_tungstenite::WebSocketStream<TcpStream>;

fn text(v: Value) -> Message {
    Message::Text(v.to_string().into())
}

// ---------------------------------------------------------------------------
// Control channel
// ---------------------------------------------------------------------------

async fn control(mut ws: Ws, shared: Arc<Shared>) -> Result<(), ()> {
    shared.with(|i| i.pages += 1);
    let entry = shared.push("page", "Quantum Ready page connected".into(), "Scans you start in the browser now run from this computer.".into(), "ok");
    let result = control_loop(&mut ws, &shared).await;
    shared.with(|i| i.pages -= 1);
    shared.update(entry, Some("The browser page was closed or reloaded.".into()), Some("quiet"));
    result
}

async fn control_loop(ws: &mut Ws, shared: &Arc<Shared>) -> Result<(), ()> {
    while let Some(msg) = ws.next().await {
        let msg = msg.map_err(|_| ())?;
        let Message::Text(t) = msg else { continue };
        if t.len() > 64 * 1024 {
            return Err(());
        }
        let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
        match v.get("t").and_then(Value::as_str).unwrap_or("") {
            "hello" => {
                let nets = networks();
                shared.with(|i| i.networks = nets.iter().map(|(ip, p)| network_text(*ip, *p)).collect());
                let list: Vec<Value> = nets.iter().map(|(ip, p)| json!({ "address": ip.to_string(), "prefix": p, "network": network_text(*ip, *p) })).collect();
                ws.send(text(json!({ "t": "hello", "version": env!("CARGO_PKG_VERSION"), "os": std::env::consts::OS, "networks": list, "ports": ALL_PORTS, "udp": IKE_PORTS, "scope": true, "discover": true }))).await.map_err(|_| ())?;
            }
            "discover" => {
                let id = v.get("id").cloned().unwrap_or(Value::Null);
                let entry = shared.push("sweep", "Asking the network who is here".into(), "mDNS, SSDP and NetBIOS \u{00b7} listening for three seconds".into(), "working");
                let devices = crate::discover::run(&networks(), Duration::from_millis(3000)).await;
                shared.with(|i| {
                    for d in &devices {
                        let Ok(ip) = d.ip.parse::<Ipv4Addr>() else { continue };
                        for s in &d.services {
                            if i.advertised.len() < 4096 && s.port >= 20 {
                                i.advertised.insert((ip, s.port));
                            }
                        }
                    }
                });
                let named = devices.iter().filter(|d| d.name.is_some()).count();
                shared.update(entry, Some(format!("{} devices answered \u{00b7} {} gave a name", devices.len(), named)), Some(if devices.is_empty() { "quiet" } else { "ok" }));
                ws.send(text(json!({ "t": "discover", "id": id, "devices": devices }))).await.map_err(|_| ())?;
            }
            "sweep" => sweep(ws, shared, &v).await?,
            "rdns" => {
                let id = v.get("id").cloned().unwrap_or(Value::Null);
                let ips: Vec<Ipv4Addr> = v.get("ips").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).take(256).collect()).unwrap_or_default();
                let names = reverse(ips).await;
                ws.send(text(json!({ "t": "rdns", "id": id, "names": names }))).await.map_err(|_| ())?;
            }
            "verdict" => {
                // What the engine in the browser concluded, so this window can show it.
                let target = v.get("target").and_then(Value::as_str).unwrap_or("");
                let title = v.get("title").and_then(Value::as_str).unwrap_or("");
                let cls = v.get("cls").and_then(Value::as_str).unwrap_or("");
                if target.len() <= 300 && title.len() <= 120 {
                    let state = match cls { "hybrid" => "hybrid", "classical" => "classical", "failed" => "failed", _ => "quiet" };
                    shared.with(|i| {
                        match state { "hybrid" => i.hybrid += 1, "classical" => i.classical += 1, _ => {} }
                        if let Some(e) = i.feed.iter_mut().find(|e| e.kind == "probe" && e.title == target) {
                            e.detail = title.to_string();
                            e.state = state.to_string();
                        }
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

async fn reverse(ips: Vec<Ipv4Addr>) -> serde_json::Map<String, Value> {
    let mut tasks = Vec::new();
    for ip in ips {
        tasks.push(tokio::spawn(async move {
            let name = tokio::time::timeout(Duration::from_millis(2500), tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok())).await.ok().and_then(|r| r.ok()).flatten();
            (ip, name)
        }));
    }
    let mut out = serde_json::Map::new();
    for t in tasks {
        if let Ok((ip, Some(name))) = t.await {
            let name = name.trim_end_matches('.').to_lowercase();
            // The resolver hands the address back when there is no name.
            if name != ip.to_string() && !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') {
                out.insert(ip.to_string(), Value::String(name));
            }
        }
    }
    out
}

/// Find which TLS ports accept a connection. Nothing is sent to them here.
async fn sweep(ws: &mut Ws, shared: &Arc<Shared>, v: &Value) -> Result<(), ()> {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let label = v.get("label").and_then(Value::as_str).unwrap_or("network").chars().take(60).collect::<String>();
    let ips: Vec<Ipv4Addr> = v.get("ips").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).filter(|ip: &Ipv4Addr| internal_addr(&std::net::IpAddr::V4(*ip))).take(1024).collect()).unwrap_or_default();
    let ports: Vec<u16> = v.get("ports").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_u64()).map(|p| p as u16).filter(|p| ALL_PORTS.contains(p)).collect()).unwrap_or_default();
    let total = ips.len() * ports.len();
    let entry = shared.push("sweep", format!("Sweeping {label}"), format!("{} addresses \u{00b7} {} ports each", ips.len(), ports.len()), "working");
    let gate = Arc::new(Semaphore::new(256));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Option<(Ipv4Addr, u16)>>(512);
    for ip in &ips {
        for port in &ports {
            let (ip, port, gate, tx) = (*ip, *port, gate.clone(), tx.clone());
            tokio::spawn(async move {
                let _permit = gate.acquire().await;
                let open = matches!(tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(SocketAddr::from((ip, port)))).await, Ok(Ok(_)));
                let _ = tx.send(if open { Some((ip, port)) } else { None }).await;
            });
        }
    }
    drop(tx);
    let (mut done, mut open, mut last) = (0usize, 0usize, Instant::now());
    while let Some(hit) = rx.recv().await {
        done += 1;
        shared.with(|i| i.swept += 1);
        if let Some((ip, port)) = hit {
            open += 1;
            shared.with(|i| i.open_services += 1);
            ws.send(text(json!({ "t": "open", "id": id, "ip": ip.to_string(), "port": port }))).await.map_err(|_| ())?;
        }
        if last.elapsed() > Duration::from_millis(200) || done == total {
            last = Instant::now();
            shared.update(entry, Some(format!("{done} of {total} ports tried \u{00b7} {open} open")), None);
            ws.send(text(json!({ "t": "progress", "id": id, "done": done, "total": total, "open": open }))).await.map_err(|_| ())?;
        }
    }
    shared.update(entry, Some(format!("{total} ports tried \u{00b7} {open} open")), Some(if open > 0 { "ok" } else { "quiet" }));
    ws.send(text(json!({ "t": "swept", "id": id, "total": total, "open": open }))).await.map_err(|_| ())
}

// ---------------------------------------------------------------------------
// Handshake transport
// ---------------------------------------------------------------------------

/// True when every record in the frame is a ClientHello handshake record or a change_cipher_spec.
pub fn client_frame_allowed(b: &[u8], first: bool) -> bool {
    let (mut i, mut hellos) = (0usize, 0usize);
    while i < b.len() {
        if b.len() - i < 5 {
            return false;
        }
        let kind = b[i];
        let len = ((b[i + 3] as usize) << 8) | b[i + 4] as usize;
        if b[i + 1] != 3 || len == 0 || len > 16384 || i + 5 + len > b.len() {
            return false;
        }
        match kind {
            22 => {
                if hellos == 0 && b[i + 5] != 1 {
                    return false;
                }
                hellos += 1;
            }
            20 => {
                if first || len != 1 {
                    return false;
                }
            }
            _ => return false,
        }
        i += 5 + len;
    }
    hellos > 0
}

/// Addresses that belong to the network this computer sits on: private ranges, link-local,
/// carrier-grade NAT (used by mesh VPNs) and this computer itself. Anything else is public.
fn internal_addr(a: &std::net::IpAddr) -> bool {
    match a {
        std::net::IpAddr::V4(ip) => {
            let o = ip.octets();
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        std::net::IpAddr::V6(ip) => {
            let s = ip.segments()[0];
            ip.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// A public service is reached only by a name the page has proved control of. A public
/// address typed as a literal is never carried.
fn refuse_public(literal: bool, addr: &SocketAddr, verified: bool) -> Option<&'static str> {
    if internal_addr(&addr.ip()) {
        None
    } else if literal {
        Some("public_address")
    } else if !verified {
        Some("unverified")
    } else {
        None
    }
}

fn host_ok(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

async fn fail(ws: &mut Ws, shared: &Arc<Shared>, entry: Option<u64>, code: &str, detail: &str) -> Result<(), ()> {
    if let Some(id) = entry {
        shared.update(id, Some(detail.to_string()), Some("quiet"));
    }
    let _ = ws.send(text(json!({ "t": "error", "code": code }))).await;
    let _ = ws.close(None).await;
    Ok(())
}

/// Header checks for an IKEv2 IKE_SA_INIT request. Nothing else leaves over UDP.
pub fn is_sa_init_request(b: &[u8]) -> bool {
    if b.len() < 28 || b.len() > 1400 {
        return false;
    }
    let len = u32::from_be_bytes([b[24], b[25], b[26], b[27]]) as usize;
    len == b.len() && b[0..8].iter().any(|x| *x != 0) && b[8..16].iter().all(|x| *x == 0) && b[17] == 0x20 && b[18] == 34 && b[19] == 0x08 && b[20..24] == [0, 0, 0, 0]
}

/// `/v1/udp`: one IKE_SA_INIT question to a VPN gateway, and whatever comes back for three seconds.
async fn udp(mut ws: Ws, shared: Arc<Shared>) -> Result<(), ()> {
    let first = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.map_err(|_| ())?.ok_or(())?.map_err(|_| ())?;
    let Message::Text(t) = first else { return fail(&mut ws, &shared, None, "invalid_target", "").await };
    let v: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
    let host = v.get("host").and_then(Value::as_str).unwrap_or("").to_lowercase();
    let port = v.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    let quiet = v.get("quiet").and_then(Value::as_bool).unwrap_or(false);
    let wait = Duration::from_millis(if v.get("fast").and_then(Value::as_bool).unwrap_or(false) { 500 } else { 3000 });
    let verified = v.get("verified").and_then(Value::as_bool).unwrap_or(false);
    if !IKE_PORTS.contains(&port) {
        return fail(&mut ws, &shared, None, "port_not_allowed", "").await;
    }
    if !host_ok(&host) {
        return fail(&mut ws, &shared, None, "invalid_target", "").await;
    }
    let addr: SocketAddr = match host.parse::<Ipv4Addr>() {
        Ok(ip) => SocketAddr::from((ip, port)),
        Err(_) => {
            let found = tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((host.as_str(), port))).await;
            match found.ok().and_then(|r| r.ok()).and_then(|it| it.filter(|a| a.is_ipv4()).next()) {
                Some(a) => a,
                None => return fail(&mut ws, &shared, None, "no_such_name", "").await,
            }
        }
    };
    if let Some(code) = refuse_public(host.parse::<Ipv4Addr>().is_ok(), &addr, verified) {
        return fail(&mut ws, &shared, None, code, "").await;
    }
    let sock = match tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(_) => return fail(&mut ws, &shared, None, "unavailable", "").await,
    };
    if sock.connect(addr).await.is_err() {
        return fail(&mut ws, &shared, None, "connect_failed", "").await;
    }
    let entry = if quiet { None } else { Some(shared.push("probe", format!("{host}:{port}"), "IKEv2 VPN \u{00b7} asking which key exchanges it accepts".into(), "working")) };
    ws.send(text(json!({ "t": "open", "ms": 0 }))).await.map_err(|_| ())?;
    shared.with(|i| i.active += 1);
    let deadline = tokio::time::sleep(wait);
    tokio::pin!(deadline);
    let (mut frames, mut got) = (0usize, 0usize);
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            msg = ws.next() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    frames += 1;
                    // The first question, and the same one again if the gateway asks for a cookie or another group.
                    if frames > 3 || !is_sa_init_request(&b) {
                        let _ = ws.send(text(json!({ "t": "error", "code": "not_a_client_hello" }))).await;
                        break;
                    }
                    // Port 4500 expects four zero bytes in front of the IKE message.
                    let sent = if port == 4500 { let mut d = vec![0u8; 4]; d.extend_from_slice(&b); sock.send(&d).await } else { sock.send(&b).await };
                    if sent.is_err() {
                        break;
                    }
                    shared.with(|i| { i.handshakes += 1; i.bytes_out += b.len() as u64; });
                    deadline.as_mut().reset(tokio::time::Instant::now() + wait);
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
            n = sock.recv(&mut buf) => match n {
                Ok(n) if n > 0 => {
                    got += 1;
                    shared.with(|i| i.bytes_in += n as u64);
                    let data = if port == 4500 && n > 4 && buf[..4] == [0, 0, 0, 0] { &buf[4..n] } else { &buf[..n] };
                    if got > 4 || ws.send(Message::Binary(data.to_vec().into())).await.is_err() {
                        break;
                    }
                }
                // An ICMP "port unreachable" surfaces here: nothing is listening.
                _ => break,
            },
        }
    }
    shared.with(|i| i.active -= 1);
    if let Some(id) = entry {
        shared.update(id, Some(if got > 0 { "IKEv2 VPN \u{00b7} answered".to_string() } else { "IKEv2 VPN \u{00b7} no answer".to_string() }), Some(if got > 0 { "ok" } else { "quiet" }));
    }
    let _ = ws.send(text(json!({ "t": "eof" }))).await;
    let _ = ws.close(None).await;
    Ok(())
}

async fn probe(mut ws: Ws, shared: Arc<Shared>) -> Result<(), ()> {
    let first = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.map_err(|_| ())?.ok_or(())?.map_err(|_| ())?;
    let Message::Text(t) = first else { return fail(&mut ws, &shared, None, "not_a_client_hello", "").await };
    let v: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
    let host = v.get("host").and_then(Value::as_str).unwrap_or("").to_lowercase();
    let port = v.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
    let fast = v.get("fast").and_then(Value::as_bool).unwrap_or(false);
    let quiet = v.get("quiet").and_then(Value::as_bool).unwrap_or(false);
    let proto = v.get("proto").and_then(Value::as_str).unwrap_or("tls").to_string();
    let verified = v.get("verified").and_then(Value::as_bool).unwrap_or(false);
    // A port outside the fixed list is carried only if that device advertised it during discovery.
    let advertised = (proto == "tls" || proto == "ssh") && host.parse::<Ipv4Addr>().map(|ip| shared.with(|i| i.advertised.contains(&(ip, port)))).unwrap_or(false);
    if !proto_ports(&proto).contains(&port) && !advertised {
        return fail(&mut ws, &shared, None, "port_not_allowed", "").await;
    }
    if !host_ok(&host) {
        return fail(&mut ws, &shared, None, "invalid_target", "").await;
    }
    let target = if port == 443 { host.clone() } else { format!("{host}:{port}") };
    // Follow-up handshakes for a target already in the list reuse its line.
    let entry = if quiet { None } else { Some(shared.push("probe", target.clone(), "Opening a connection".into(), "working")) };
    shared.with(|i| i.active += 1);
    let result = relay(&mut ws, &shared, entry, &host, port, fast, &proto, verified).await;
    shared.with(|i| i.active -= 1);
    result
}

async fn relay(ws: &mut Ws, shared: &Arc<Shared>, entry: Option<u64>, host: &str, port: u16, fast: bool, proto: &str, verified: bool) -> Result<(), ()> {
    let started = Instant::now();
    let addr: SocketAddr = match host.parse::<Ipv4Addr>() {
        Ok(ip) => SocketAddr::from((ip, port)),
        Err(_) => {
            let found = tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((host, port))).await;
            let mut list: Vec<SocketAddr> = match found {
                Ok(Ok(it)) => it.collect(),
                _ => Vec::new(),
            };
            list.sort_by_key(|a| !a.is_ipv4());
            match list.first() {
                Some(a) => *a,
                None => return fail(ws, shared, entry, "no_such_name", "This name does not resolve on this network").await,
            }
        }
    };
    if let Some(code) = refuse_public(host.parse::<Ipv4Addr>().is_ok(), &addr, verified) {
        let why = if code == "unverified" { "A public service: prove control of its domain on the page first" } else { "Public addresses are not scanned" };
        return fail(ws, shared, entry, code, why).await;
    }
    let connect = tokio::time::timeout(Duration::from_millis(if fast { 1500 } else { 5000 }), TcpStream::connect(addr)).await;
    let mut tcp = match connect {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return fail(ws, shared, entry, "connect_failed", "Nothing is listening on this port").await,
        Err(_) => return fail(ws, shared, entry, "connect_timeout", "No answer from this address").await,
    };
    let _ = tcp.set_nodelay(true);
    let connect_ms = started.elapsed().as_millis() as u64;
    ws.send(text(json!({ "t": "open", "ms": connect_ms }))).await.map_err(|_| ())?;
    if let Some(id) = entry {
        shared.update(id, Some(format!("{} \u{00b7} connected in {connect_ms} ms", proto_label(proto))), None);
    }
    shared.with(|i| i.handshakes += 1);

    let deadline = tokio::time::sleep(Duration::from_secs(if fast { 7 } else { 12 }));
    tokio::pin!(deadline);
    let (mut frames, mut sent, mut got) = (0usize, 0usize, 0usize);
    let mut buf = vec![0u8; 16 * 1024];
    let outcome: &str = loop {
        tokio::select! {
            _ = &mut deadline => break "timeout",
            msg = ws.next() => {
                match msg {
                    Some(Ok(Message::Binary(b))) => {
                        frames += 1;
                        sent += b.len();
                        if frames > max_frames(proto) || sent > MAX_CLIENT_BYTES || !frame_allowed(proto, frames - 1, &b) {
                            let _ = ws.send(text(json!({ "t": "error", "code": "not_a_client_hello" }))).await;
                            break "refused";
                        }
                        if tcp.write_all(&b).await.is_err() {
                            break "eof";
                        }
                        shared.with(|i| i.bytes_out += b.len() as u64);
                        if let Some(id) = entry {
                            let what = if proto == "ssh" { "Asked for its key exchange list" } else if frames <= preamble(proto).len() { "Asking the service to switch to TLS" } else { "ClientHello sent" };
                            shared.update(id, Some(format!("{} \u{00b7} {what} \u{00b7} {} bytes", proto_label(proto), sent)), None);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break "closed",
                    Some(Ok(_)) => {}
                }
            }
            n = tcp.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => break "eof",
                    Ok(n) => {
                        got += n;
                        shared.with(|i| i.bytes_in += n as u64);
                        if got > MAX_SERVER_BYTES {
                            break "eof";
                        }
                        if ws.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                            break "closed";
                        }
                        if let Some(id) = entry {
                            shared.update(id, Some(format!("Answer received \u{00b7} {:.1} KB \u{00b7} the browser is reading it", got as f64 / 1024.0)), None);
                        }
                    }
                }
            }
        }
    };
    match outcome {
        "eof" => { let _ = ws.send(text(json!({ "t": "eof" }))).await; }
        "timeout" => { let _ = ws.send(text(json!({ "t": "error", "code": "timeout" }))).await; }
        _ => {}
    }
    let _ = ws.close(None).await;
    if let Some(id) = entry {
        let ms = started.elapsed().as_millis();
        // The page reports its verdict a moment later; until then say what was carried.
        shared.with(|i| {
            if let Some(e) = i.feed.iter_mut().find(|e| e.id == id) {
                if e.state == "working" {
                    e.state = if got > 0 { "ok".into() } else { "quiet".into() };
                    e.detail = if got > 0 { format!("{:.1} KB answer \u{00b7} {} ms", got as f64 / 1024.0, ms) } else { "Connected, but no TLS answer".into() };
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_services_need_a_verified_name() {
        let at = |s: &str| SocketAddr::new(s.parse().unwrap(), 443);
        for ip in ["10.1.2.3", "172.16.0.9", "192.168.1.20", "169.254.1.1", "100.64.0.7", "127.0.0.1", "fd00::1", "fe80::1"] {
            assert_eq!(refuse_public(true, &at(ip), false), None, "{ip}");
            assert_eq!(refuse_public(false, &at(ip), false), None, "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "192.169.0.1", "2606:4700::1111"] {
            assert_eq!(refuse_public(true, &at(ip), true), Some("public_address"), "{ip}");
            assert_eq!(refuse_public(false, &at(ip), false), Some("unverified"), "{ip}");
            assert_eq!(refuse_public(false, &at(ip), true), None, "{ip}");
        }
    }

    fn rec(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![kind, 3, 1, (body.len() >> 8) as u8, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn udp_carries_only_an_ike_sa_init_question() {
        let mut m = vec![0u8; 28];
        m[0] = 9;
        m[17] = 0x20;
        m[18] = 34;
        m[19] = 0x08;
        m[27] = 28;
        assert!(is_sa_init_request(&m));
        let mut bad = m.clone();
        bad[18] = 35;
        assert!(!is_sa_init_request(&bad));
        let mut bad = m.clone();
        bad[8] = 1;
        assert!(!is_sa_init_request(&bad));
        let mut bad = m.clone();
        bad[0] = 0;
        assert!(!is_sa_init_request(&bad));
        let mut bad = m.clone();
        bad[27] = 29;
        assert!(!is_sa_init_request(&bad));
        assert!(!is_sa_init_request(b"\x00\x01 some dns-ish datagram"));
        assert!(proto_ports("ike").is_empty());
        let hello = [22u8, 3, 1, 0, 5, 1, 0, 0, 1, 0];
        let mut tds = vec![0x12, 0x01, 0, 18, 0, 0, 0, 0];
        tds.extend_from_slice(&hello);
        assert!(frame_allowed("mssql", 1, &tds));
        assert!(!frame_allowed("mssql", 1, &hello));
        assert_eq!(preamble("mssql")[0].len(), 47);
        assert_eq!(preamble("mysql")[0].len(), 36);
    }

    #[test]
    fn only_fixed_openings_are_carried() {
        assert!(frame_allowed("ssh", 0, b"SSH-2.0-QuantumReady_1.0\r\n"));
        assert!(!frame_allowed("ssh", 0, b"SSH-2.0-OpenSSH_9.9\r\n"));
        assert!(!frame_allowed("ssh", 1, b"SSH-2.0-QuantumReady_1.0\r\n"));
        assert!(frame_allowed("smtp", 0, b"EHLO quantum-ready.invalid\r\n"));
        assert!(frame_allowed("smtp", 1, b"STARTTLS\r\n"));
        assert!(!frame_allowed("smtp", 1, b"MAIL FROM:<a@b>\r\n"));
        assert!(!frame_allowed("smtp", 2, b"MAIL FROM:<a@b>\r\n"));
        assert_eq!(preamble("ldap")[0].len(), 31);
        assert_eq!(max_frames("tls"), 2);
        assert_eq!(max_frames("smtp"), 4);
        assert!(proto_ports("rdp").contains(&3389) && !proto_ports("ssh").contains(&443) && proto_ports("nope").is_empty());
        for p in ["ssh", "smtp", "imap", "pop3", "ldap", "postgres", "rdp", "tls"] {
            for port in proto_ports(p) {
                assert!(ALL_PORTS.contains(port));
            }
        }
    }

    #[test]
    fn carries_client_hello_records_only() {
        let hello = rec(22, &[1, 0, 0, 1, 0]);
        assert!(client_frame_allowed(&hello, true));
        let mut second = rec(20, &[1]);
        second.extend_from_slice(&hello);
        assert!(client_frame_allowed(&second, false));
        assert!(!client_frame_allowed(&second, true));
        assert!(!client_frame_allowed(&rec(23, &[1, 2, 3]), true));
        assert!(!client_frame_allowed(&rec(22, &[16, 0, 0, 1, 0]), true));
        assert!(!client_frame_allowed(b"GET / HTTP/1.1\r\n\r\n", true));
        assert!(!client_frame_allowed(&hello[..7], true));
        assert!(!client_frame_allowed(&[], true));
    }

    #[test]
    fn names_a_network() {
        assert_eq!(network_text(Ipv4Addr::new(192, 168, 1, 77), 24), "192.168.1.0/24");
        assert_eq!(network_text(Ipv4Addr::new(10, 1, 2, 3), 8), "10.0.0.0/8");
        assert!(host_ok("payroll") && host_ok("a.b-c.example") && !host_ok("a b") && !host_ok(""));
    }
}
