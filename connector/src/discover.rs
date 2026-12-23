//! Who is on the local network. Three fixed questions go out over UDP (mDNS, SSDP and a
//! NetBIOS name status), and whatever answers within a few seconds is collected. Nothing else
//! is sent, nothing is fetched from the devices, and nothing is stored.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::time::Instant;

#[derive(Serialize, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Service {
    /// The advertised service type without its underscore, for example `https` or `ipp`.
    pub kind: String,
    pub port: u16,
}

#[derive(Serialize, Clone, Debug)]
pub struct Device {
    pub ip: String,
    pub name: Option<String>,
    pub model: Option<String>,
    pub services: Vec<Service>,
    /// Which questions this device answered: mdns, ssdp, netbios.
    pub via: Vec<&'static str>,
}

#[derive(Default)]
struct Acc {
    /// (priority, name): a friendly name beats a host name beats a NetBIOS name.
    name: Option<(u8, String)>,
    model: Option<String>,
    services: BTreeSet<Service>,
    via: BTreeSet<&'static str>,
}
type Found = BTreeMap<Ipv4Addr, Acc>;

const MDNS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const SSDP_SEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
/// Service types asked for by name, as well as whatever the network lists itself.
const COMMON: &[&str] = &[
    "_https._tcp", "_http._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_ipps._tcp", "_ipp._tcp", "_printer._tcp", "_smb._tcp", "_device-info._tcp",
    "_workstation._tcp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_hap._tcp", "_rfb._tcp", "_mqtt._tcp", "_secure-mqtt._tcp",
    "_companion-link._tcp", "_homekit._tcp", "_nfs._tcp", "_afpovertcp._tcp",
];

fn clean(s: &str, max: usize) -> Option<String> {
    let t: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    let t = t.trim().to_string();
    if t.is_empty() { None } else { Some(t) }
}

fn set_name(a: &mut Acc, prio: u8, name: &str) {
    if let Some(n) = clean(name, 64) {
        if a.name.as_ref().map(|(p, _)| *p < prio).unwrap_or(true) {
            a.name = Some((prio, n));
        }
    }
}

// --- DNS wire format ---------------------------------------------------------------------

/// One PTR question per name, each asking for a unicast answer.
pub fn mdns_query(names: &[String]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
    for n in names {
        for label in n.split('.').filter(|l| !l.is_empty()) {
            let b = label.as_bytes();
            out.push(b.len().min(63) as u8);
            out.extend_from_slice(&b[..b.len().min(63)]);
        }
        out.extend_from_slice(&[0, 0, 12, 0x80, 0x01]);
    }
    out
}

/// A possibly compressed name starting at `*pos`; leaves `*pos` after it.
fn read_name(p: &[u8], pos: &mut usize) -> Option<Vec<String>> {
    let mut labels = Vec::new();
    let mut at = *pos;
    let mut jumped = false;
    for _ in 0..64 {
        let len = *p.get(at)? as usize;
        if len == 0 {
            if !jumped {
                *pos = at + 1;
            }
            return Some(labels);
        }
        if len & 0xc0 == 0xc0 {
            let to = ((len & 0x3f) << 8) | *p.get(at + 1)? as usize;
            if !jumped {
                *pos = at + 2;
            }
            jumped = true;
            if to >= at {
                return None;
            }
            at = to;
            continue;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(p.get(at + 1..at + 1 + len)?).into_owned());
        at += 1 + len;
    }
    None
}

/// `["Kitchen", "_ipp", "_tcp", "local"]` gives `Some("ipp")`. TCP services only.
fn service_kind(labels: &[String]) -> Option<String> {
    let i = labels.iter().position(|l| l.eq_ignore_ascii_case("_tcp"))?;
    let k = labels.get(i.checked_sub(1)?)?;
    let k = k.strip_prefix('_')?;
    if k.is_empty() || k.len() > 32 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    Some(k.to_ascii_lowercase())
}

/// Read one mDNS answer from `from`. New service types it lists are added to `types`.
fn mdns_parse(p: &[u8], from: Ipv4Addr, found: &mut Found, types: &mut BTreeSet<String>) {
    if p.len() < 12 || p[2] & 0x80 == 0 {
        return;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let rr = u16::from_be_bytes([p[6], p[7]]) as usize + u16::from_be_bytes([p[8], p[9]]) as usize + u16::from_be_bytes([p[10], p[11]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        if read_name(p, &mut pos).is_none() {
            return;
        }
        pos += 4;
    }
    let mut touched = false;
    for _ in 0..rr.min(200) {
        let Some(name) = read_name(p, &mut pos) else { break };
        let Some(h) = p.get(pos..pos + 10) else { break };
        let kind = u16::from_be_bytes([h[0], h[1]]);
        let len = u16::from_be_bytes([h[8], h[9]]) as usize;
        let start = pos + 10;
        if start + len > p.len() {
            break;
        }
        pos = start + len;
        match kind {
            12 => {
                let mut at = start;
                let Some(target) = read_name(p, &mut at) else { continue };
                if name.first().map(|l| l == "_services").unwrap_or(false) {
                    // The network's own list of service types.
                    if target.len() >= 2 && target[1].eq_ignore_ascii_case("_tcp") && service_kind(&target).is_some() && types.len() < 64 {
                        types.insert(format!("{}._tcp", target[0]));
                    }
                }
                touched = true;
            }
            33 if len >= 7 => {
                let port = u16::from_be_bytes([p[start + 4], p[start + 5]]);
                let mut at = start + 6;
                let host = read_name(p, &mut at);
                let a = found.entry(from).or_default();
                if let (Some(k), true) = (service_kind(&name), port != 0) {
                    if a.services.len() < 24 {
                        a.services.insert(Service { kind: k, port });
                    }
                }
                if let Some(first) = host.as_ref().and_then(|h| h.first()) {
                    set_name(a, 2, first);
                }
                touched = true;
            }
            16 => {
                // TXT: length-prefixed key=value strings.
                let a = found.entry(from).or_default();
                let mut at = start;
                while at < start + len {
                    let n = p[at] as usize;
                    let Some(kv) = p.get(at + 1..at + 1 + n) else { break };
                    at += 1 + n;
                    let kv = String::from_utf8_lossy(kv);
                    let Some((k, v)) = kv.split_once('=') else { continue };
                    match k.to_ascii_lowercase().as_str() {
                        "fn" => set_name(a, 3, v),
                        "md" | "ty" | "model" | "am" | "usb_mdl" if a.model.is_none() => a.model = clean(v, 80),
                        _ => {}
                    }
                }
                touched = true;
            }
            _ => {}
        }
    }
    if touched {
        found.entry(from).or_default().via.insert("mdns");
    }
}

// --- SSDP --------------------------------------------------------------------------------

fn ssdp_parse(p: &[u8], from: Ipv4Addr, found: &mut Found) {
    let text = String::from_utf8_lossy(p);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("NOTIFY ") {
        return;
    }
    let a = found.entry(from).or_default();
    a.via.insert("ssdp");
    for line in text.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "server" if a.model.is_none() => a.model = clean(v, 80),
            "location" => {
                // Only the port is read. The description it points at is never fetched.
                let (kind, rest) = if let Some(r) = v.strip_prefix("https://") { ("https", r) } else if let Some(r) = v.strip_prefix("http://") { ("upnp", r) } else { continue };
                let authority = rest.split('/').next().unwrap_or("");
                let Some((host, port)) = authority.rsplit_once(':') else { continue };
                if host.parse::<Ipv4Addr>().ok() != Some(from) {
                    continue;
                }
                if let Ok(port) = port.parse::<u16>() {
                    if port != 0 && a.services.len() < 24 {
                        a.services.insert(Service { kind: kind.to_string(), port });
                    }
                }
            }
            _ => {}
        }
    }
}

// --- NetBIOS -----------------------------------------------------------------------------

/// Node status request for the wildcard name: "what are you called?"
pub fn nbns_query() -> Vec<u8> {
    let mut out = vec![0x51, 0x52, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, b'C', b'K'];
    out.extend_from_slice(&[b'A'; 30]);
    out.extend_from_slice(&[0, 0, 0x21, 0, 1]);
    out
}

fn nbns_parse(p: &[u8], from: Ipv4Addr, found: &mut Found) {
    if p.len() < 12 || p[2] & 0x80 == 0 || u16::from_be_bytes([p[6], p[7]]) == 0 {
        return;
    }
    let mut pos = 12;
    if read_name(p, &mut pos).is_none() {
        return;
    }
    let Some(h) = p.get(pos..pos + 11) else { return };
    if u16::from_be_bytes([h[0], h[1]]) != 0x21 {
        return;
    }
    let count = h[10] as usize;
    let mut at = pos + 11;
    for _ in 0..count.min(32) {
        let Some(e) = p.get(at..at + 18) else { break };
        at += 18;
        // Suffix 0x00 and not a group: the computer's own name.
        if e[15] == 0x00 && e[16] & 0x80 == 0 {
            let a = found.entry(from).or_default();
            set_name(a, 1, &String::from_utf8_lossy(&e[..15]));
            a.via.insert("netbios");
            return;
        }
    }
}

// --- The pass ----------------------------------------------------------------------------

fn socket(local: Ipv4Addr) -> Option<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    s.bind(&SocketAddr::V4(SocketAddrV4::new(local, 0)).into()).ok()?;
    // Send the multicast questions out of this interface, and keep them on the local link.
    let _ = s.set_multicast_if_v4(&local);
    let _ = s.set_multicast_ttl_v4(2);
    s.set_nonblocking(true).ok()?;
    UdpSocket::from_std(s.into()).ok()
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32) as u32) }
}

/// The addresses asked by name status: the whole network up to a /24, else the /24 around this computer.
fn neighbours(local: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let p = prefix.clamp(24, 30);
    let base = u32::from(local) & mask(p);
    let size = 1u32 << (32 - p as u32);
    (1..size.saturating_sub(1)).map(|i| Ipv4Addr::from(base + i)).filter(|ip| *ip != local).collect()
}

async fn one(local: Ipv4Addr, prefix: u8, wait: Duration) -> Found {
    let mut found = Found::new();
    let (Some(m), Some(s), Some(n)) = (socket(local), socket(local), socket(local)) else { return found };
    let mut asked: BTreeSet<String> = COMMON.iter().map(|t| t.to_string()).collect();
    let mut first: Vec<String> = vec!["_services._dns-sd._udp.local".to_string()];
    first.extend(asked.iter().map(|t| format!("{t}.local")));
    let _ = m.send_to(&mdns_query(&first), MDNS).await;
    let _ = s.send_to(SSDP_SEARCH, SSDP).await;
    let q = nbns_query();
    for (i, ip) in neighbours(local, prefix).into_iter().enumerate() {
        let _ = n.send_to(&q, SocketAddrV4::new(ip, 137)).await;
        if i % 32 == 31 {
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    }
    let end = Instant::now() + wait;
    let again = Instant::now() + wait.min(Duration::from_millis(900));
    let mut second = false;
    let mut types: BTreeSet<String> = BTreeSet::new();
    let (mut b1, mut b2, mut b3) = (vec![0u8; 9000], vec![0u8; 4096], vec![0u8; 2048]);
    let inside = |ip: &Ipv4Addr| u32::from(*ip) & mask(prefix) == u32::from(local) & mask(prefix) && *ip != local;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(end) => break,
            _ = tokio::time::sleep_until(again), if !second => {
                second = true;
                // Ask about the service types the network listed that were not already asked.
                let new: Vec<String> = types.iter().filter(|t| !asked.contains(*t)).take(24).map(|t| format!("{t}.local")).collect();
                if !new.is_empty() {
                    asked.extend(types.iter().cloned());
                    let _ = m.send_to(&mdns_query(&new), MDNS).await;
                }
            }
            r = m.recv_from(&mut b1) => if let Ok((len, SocketAddr::V4(from))) = r {
                if inside(from.ip()) { mdns_parse(&b1[..len], *from.ip(), &mut found, &mut types); }
            },
            r = s.recv_from(&mut b2) => if let Ok((len, SocketAddr::V4(from))) = r {
                if inside(from.ip()) { ssdp_parse(&b2[..len], *from.ip(), &mut found); }
            },
            r = n.recv_from(&mut b3) => if let Ok((len, SocketAddr::V4(from))) = r {
                if inside(from.ip()) { nbns_parse(&b3[..len], *from.ip(), &mut found); }
            },
        }
        if found.len() > 512 {
            break;
        }
    }
    found
}

/// Ask every attached network who is there and listen for `wait`.
pub async fn run(nets: &[(Ipv4Addr, u8)], wait: Duration) -> Vec<Device> {
    let tasks: Vec<_> = nets.iter().filter(|(ip, _)| ip.is_private()).take(4).map(|(ip, p)| tokio::spawn(one(*ip, *p, wait))).collect();
    let mut all = Found::new();
    for t in tasks {
        if let Ok(f) = t.await {
            for (ip, a) in f {
                all.entry(ip).or_insert(a);
            }
        }
    }
    all.into_iter()
        .filter(|(_, a)| !a.via.is_empty())
        .map(|(ip, a)| Device { ip: ip.to_string(), name: a.name.map(|n| n.1), model: a.model, services: a.services.into_iter().collect(), via: a.via.into_iter().collect() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(out: &mut Vec<u8>, n: &str) {
        for l in n.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
    }
    fn rr(out: &mut Vec<u8>, n: &str, kind: u16, data: &[u8]) {
        name(out, n);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 120]);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }

    #[test]
    fn reads_a_printer_from_mdns() {
        let from = Ipv4Addr::new(192, 168, 1, 40);
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];
        let mut ptr = Vec::new();
        name(&mut ptr, "_ipps._tcp.local");
        rr(&mut p, "_services._dns-sd._udp.local", 12, &ptr);
        let mut srv = vec![0, 0, 0, 0, 0x02, 0x77];
        name(&mut srv, "office-printer.local");
        rr(&mut p, "Office Printer._ipps._tcp.local", 33, &srv);
        rr(&mut p, "Office Printer._ipps._tcp.local", 16, b"\x0bty=Laser 42\x05x=one");
        // A compressed name pointing back at the first record's owner.
        p.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 2, 0xc0, 12]);
        let mut found = Found::new();
        let mut types = BTreeSet::new();
        mdns_parse(&p, from, &mut found, &mut types);
        let a = &found[&from];
        assert_eq!(a.name.as_ref().unwrap().1, "office-printer");
        assert_eq!(a.model.as_deref(), Some("Laser 42"));
        assert!(a.services.contains(&Service { kind: "ipps".into(), port: 631 }));
        assert!(types.contains("_ipps._tcp"));
        assert!(a.via.contains("mdns"));
    }

    #[test]
    fn reads_ssdp_and_netbios_and_survives_rubbish() {
        let from = Ipv4Addr::new(10, 0, 0, 7);
        let mut found = Found::new();
        ssdp_parse(b"HTTP/1.1 200 OK\r\nSERVER: Linux/5 UPnP/1.0 Router/2\r\nLOCATION: http://10.0.0.7:49152/desc.xml\r\nST: upnp:rootdevice\r\n\r\n", from, &mut found);
        ssdp_parse(b"HTTP/1.1 200 OK\r\nLOCATION: http://10.9.9.9:80/other.xml\r\n\r\n", from, &mut found);
        let a = &found[&from];
        assert_eq!(a.model.as_deref(), Some("Linux/5 UPnP/1.0 Router/2"));
        assert_eq!(a.services.iter().cloned().collect::<Vec<_>>(), vec![Service { kind: "upnp".into(), port: 49152 }]);

        let mut r = vec![0x51, 0x52, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x20, b'C', b'K'];
        r.extend_from_slice(&[b'A'; 30]);
        r.extend_from_slice(&[0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 37, 2]);
        r.extend_from_slice(b"WORKGROUP      \x00\x84\x00");
        r.extend_from_slice(b"FILESERVER     \x00\x04\x00");
        let pc = Ipv4Addr::new(10, 0, 0, 9);
        nbns_parse(&r, pc, &mut found);
        assert_eq!(found[&pc].name.as_ref().unwrap().1, "FILESERVER");

        let mut types = BTreeSet::new();
        let mut junk = Found::new();
        let mut seed = 7u32;
        for len in 0..300usize {
            let b: Vec<u8> = (0..len).map(|_| { seed = seed.wrapping_mul(1664525).wrapping_add(1013904223); (seed >> 24) as u8 }).collect();
            mdns_parse(&b, from, &mut junk, &mut types);
            nbns_parse(&b, from, &mut junk);
            ssdp_parse(&b, from, &mut junk);
        }
        // A pointer loop must end.
        mdns_parse(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0], from, &mut junk, &mut types);
    }

    #[test]
    fn questions_are_fixed_and_local() {
        let q = mdns_query(&["_services._dns-sd._udp.local".to_string()]);
        assert_eq!(&q[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[q.len() - 4..], &[0, 12, 0x80, 0x01]);
        assert_eq!(nbns_query().len(), 50);
        assert_eq!(neighbours(Ipv4Addr::new(192, 168, 4, 20), 24).len(), 253);
        assert_eq!(neighbours(Ipv4Addr::new(10, 1, 2, 3), 8).len(), 253);
        assert!(neighbours(Ipv4Addr::new(10, 1, 2, 3), 8).iter().all(|ip| ip.octets()[..3] == [10, 1, 2]));
    }
}
