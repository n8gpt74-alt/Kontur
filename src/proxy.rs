#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;
use url::Url;

use crate::security::{is_local_or_private_host, is_private_ip, SharedAdBlocker};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct ProxyState {
    pub adblocker: SharedAdBlocker,
    pub shield_disabled_hosts: Arc<RwLock<HashSet<String>>>,
    pub active_page_host: Arc<RwLock<Option<String>>>,
}

pub struct ProxyHandle {
    pub port: u16,
}

#[derive(Debug, PartialEq, Eq)]
enum ProxyDecision {
    Allow,
    BlockAd,
    BlockSsrf,
}

pub fn start_local_proxy(state: ProxyState) -> Result<ProxyHandle> {
    let listener =
        TcpListener::bind("127.0.0.1:0").context("Не удалось запустить локальный прокси")?;
    let port = listener
        .local_addr()
        .context("Не удалось получить порт локального прокси")?
        .port();

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = state.clone();
            thread::spawn(move || {
                let _ = handle_client(stream, st);
            });
        }
    });

    Ok(ProxyHandle { port })
}

fn is_shield_disabled_for(
    state: &ProxyState,
    target_host: &str,
    page_host: Option<&str>,
) -> bool {
    let Ok(disabled) = state.shield_disabled_hosts.read() else {
        return false;
    };
    let t_lower = target_host.to_ascii_lowercase();
    if disabled.contains(&t_lower) {
        return true;
    }
    if let Some(ph) = page_host {
        if disabled.contains(&ph.to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

fn evaluate_connect_decision(state: &ProxyState, target_host: &str) -> ProxyDecision {
    if is_local_or_private_host(target_host) {
        return ProxyDecision::BlockSsrf;
    }

    let page_host = state
        .active_page_host
        .read()
        .ok()
        .and_then(|g| g.clone());

    if is_shield_disabled_for(state, target_host, page_host.as_deref()) {
        return ProxyDecision::Allow;
    }

    if let Ok(mut blocker) = state.adblocker.write() {
        if blocker.should_block_host(target_host, page_host.as_deref()) {
            return ProxyDecision::BlockAd;
        }
    }

    ProxyDecision::Allow
}

fn evaluate_http_decision(state: &ProxyState, full_url: &str, target_host: &str) -> ProxyDecision {
    if is_local_or_private_host(target_host) {
        return ProxyDecision::BlockSsrf;
    }

    let page_host = state
        .active_page_host
        .read()
        .ok()
        .and_then(|g| g.clone());

    if is_shield_disabled_for(state, target_host, page_host.as_deref()) {
        return ProxyDecision::Allow;
    }

    if let Ok(mut blocker) = state.adblocker.write() {
        if blocker.should_block_request(full_url, page_host.as_deref()) {
            return ProxyDecision::BlockAd;
        }
    }

    ProxyDecision::Allow
}

fn resolve_public_addr(host: &str, port: u16) -> Result<Option<SocketAddr>, ()> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| ())?
        .collect();
    if addrs.is_empty() {
        return Err(());
    }
    if addrs.iter().any(|a| is_private_ip(a.ip())) {
        return Ok(None);
    }
    Ok(addrs.into_iter().next())
}

fn write_error_response(stream: &mut TcpStream, status: &str, blocked_header: bool) {
    let extra = if blocked_header {
        "X-Kontur-Blocked: AdBlock\r\n"
    } else {
        ""
    };
    let resp = format!("HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_client(mut client: TcpStream, state: ProxyState) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = client.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let (head_bytes, leftover) = match read_http_head(&mut client) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };

    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("").trim();
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        write_error_response(&mut client, "400 Bad Request", false);
        return Ok(());
    };
    let Some(target) = parts.next() else {
        write_error_response(&mut client, "400 Bad Request", false);
        return Ok(());
    };
    let version = parts.next().unwrap_or("HTTP/1.1");
    let header_lines: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, target, &state)
    } else {
        handle_plain_http(client, method, target, version, &header_lines, &leftover, &state)
    }
}

fn handle_connect(mut client: TcpStream, target: &str, state: &ProxyState) -> io::Result<()> {
    let Some((host, port)) = parse_host_port(target, 443) else {
        write_error_response(&mut client, "400 Bad Request", false);
        return Ok(());
    };

    match evaluate_connect_decision(state, &host) {
        ProxyDecision::BlockSsrf => {
            let page_host = state
                .active_page_host
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Ok(mut b) = state.adblocker.write() {
                b.record_ssrf_block(&host, page_host.as_deref());
            }
            write_error_response(&mut client, "403 Forbidden", false);
            return Ok(());
        }
        ProxyDecision::BlockAd => {
            write_error_response(&mut client, "403 Forbidden", true);
            return Ok(());
        }
        ProxyDecision::Allow => {}
    }

    let addr = match resolve_public_addr(&host, port) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let page_host = state
                .active_page_host
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Ok(mut b) = state.adblocker.write() {
                b.record_ssrf_block(&host, page_host.as_deref());
            }
            write_error_response(&mut client, "403 Forbidden", false);
            return Ok(());
        }
        Err(()) => {
            write_error_response(&mut client, "502 Bad Gateway", false);
            return Ok(());
        }
    };

    let Ok(upstream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
        write_error_response(&mut client, "502 Bad Gateway", false);
        return Ok(());
    };

    let _ = client.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = client.set_write_timeout(Some(TUNNEL_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(TUNNEL_TIMEOUT));

    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    relay_bidirectional(client, upstream);
    Ok(())
}

fn handle_plain_http(
    mut client: TcpStream,
    method: &str,
    target: &str,
    version: &str,
    header_lines: &[&str],
    leftover: &[u8],
    state: &ProxyState,
) -> io::Result<()> {
    let parsed_url = if target.starts_with("http://") || target.starts_with("https://") {
        Url::parse(target).ok()
    } else {
        let host_hdr = header_lines
            .iter()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim())
                } else {
                    None
                }
            })
            .unwrap_or("");
        if host_hdr.is_empty() {
            None
        } else {
            let path = if target.starts_with('/') {
                target.to_string()
            } else {
                format!("/{target}")
            };
            Url::parse(&format!("http://{host_hdr}{path}")).ok()
        }
    };

    let Some(url) = parsed_url else {
        write_error_response(&mut client, "400 Bad Request", false);
        return Ok(());
    };

    let Some(host) = url.host_str().map(|h| h.to_ascii_lowercase()) else {
        write_error_response(&mut client, "400 Bad Request", false);
        return Ok(());
    };
    let port = url.port_or_known_default().unwrap_or(80);

    match evaluate_http_decision(state, url.as_str(), &host) {
        ProxyDecision::BlockSsrf => {
            let page_host = state
                .active_page_host
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Ok(mut b) = state.adblocker.write() {
                b.record_ssrf_block(&host, page_host.as_deref());
            }
            write_error_response(&mut client, "403 Forbidden", false);
            return Ok(());
        }
        ProxyDecision::BlockAd => {
            write_error_response(&mut client, "403 Forbidden", true);
            return Ok(());
        }
        ProxyDecision::Allow => {}
    }

    let addr = match resolve_public_addr(&host, port) {
        Ok(Some(a)) => a,
        Ok(None) => {
            let page_host = state
                .active_page_host
                .read()
                .ok()
                .and_then(|g| g.clone());
            if let Ok(mut b) = state.adblocker.write() {
                b.record_ssrf_block(&host, page_host.as_deref());
            }
            write_error_response(&mut client, "403 Forbidden", false);
            return Ok(());
        }
        Err(()) => {
            write_error_response(&mut client, "502 Bad Gateway", false);
            return Ok(());
        }
    };

    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
        write_error_response(&mut client, "502 Bad Gateway", false);
        return Ok(());
    };
    let _ = upstream.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(TUNNEL_TIMEOUT));
    let _ = client.set_read_timeout(Some(TUNNEL_TIMEOUT));
    let _ = client.set_write_timeout(Some(TUNNEL_TIMEOUT));

    let mut path_and_query = url.path().to_string();
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut out_head = format!("{method} {path_and_query} {version}\r\n");
    let mut has_host = false;
    let mut content_length: usize = 0;

    for line in header_lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        if key.eq_ignore_ascii_case("proxy-connection") || key.eq_ignore_ascii_case("connection") {
            continue;
        }
        if key.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if key.eq_ignore_ascii_case("content-length") {
            content_length = val.trim().parse::<usize>().unwrap_or(0);
        }
        out_head.push_str(line);
        out_head.push_str("\r\n");
    }

    if !has_host {
        if let Some(p) = url.port() {
            out_head.push_str(&format!("Host: {host}:{p}\r\n"));
        } else {
            out_head.push_str(&format!("Host: {host}\r\n"));
        }
    }
    out_head.push_str("Connection: close\r\n\r\n");

    upstream.write_all(out_head.as_bytes())?;
    if !leftover.is_empty() {
        let send_now = if content_length > 0 {
            leftover.len().min(content_length)
        } else {
            leftover.len()
        };
        upstream.write_all(&leftover[..send_now])?;
        if content_length > send_now {
            let mut remaining = (content_length - send_now) as u64;
            let mut limited = (&mut client).take(remaining);
            let _ = io::copy(&mut limited, &mut upstream);
            remaining = limited.limit();
            let _ = remaining;
        }
    } else if content_length > 0 {
        let mut limited = (&mut client).take(content_length as u64);
        let _ = io::copy(&mut limited, &mut upstream);
    }
    upstream.flush()?;

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.flush();
    let _ = upstream.shutdown(Shutdown::Both);
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

fn relay_bidirectional(client: TcpStream, upstream: TcpStream) {
    let Ok(mut c_read) = client.try_clone() else {
        return;
    };
    let Ok(mut u_write) = upstream.try_clone() else {
        return;
    };
    let mut u_read = upstream;
    let mut c_write = client;

    let t1 = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(Shutdown::Write);
    let _ = t1.join();
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];

    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            if !host.is_empty() {
                return Some((host.to_ascii_lowercase(), port));
            }
        }
    }
    Some((trimmed.to_ascii_lowercase(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::AdBlocker;
    use std::path::PathBuf;

    fn test_proxy_state() -> ProxyState {
        ProxyState {
            adblocker: Arc::new(RwLock::new(AdBlocker::new(PathBuf::from("unused")))),
            shield_disabled_hosts: Arc::new(RwLock::new(HashSet::new())),
            active_page_host: Arc::new(RwLock::new(None)),
        }
    }

    fn send_proxy_raw(port: u16, req: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set timeout");
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn test_proxy_blocks_ad_domain_connect() {
        let state = test_proxy_state();
        let handle = start_local_proxy(state.clone()).expect("start proxy");
        let resp = send_proxy_raw(
            handle.port,
            "CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");
        assert!(resp.contains("X-Kontur-Blocked: AdBlock"));
        let count = state.adblocker.read().unwrap().blocked_count;
        assert_eq!(count, 1);
    }

    #[test]
    fn test_proxy_blocks_ssrf_loopback() {
        let state = test_proxy_state();
        let handle = start_local_proxy(state).expect("start proxy");
        let resp = send_proxy_raw(
            handle.port,
            "CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");
        assert!(!resp.contains("X-Kontur-Blocked: AdBlock"));
    }

    #[test]
    fn test_proxy_blocks_http_ad_request() {
        let state = test_proxy_state();
        let handle = start_local_proxy(state.clone()).expect("start proxy");
        let resp = send_proxy_raw(
            handle.port,
            "GET http://an.yandex.ru/banner.js HTTP/1.1\r\nHost: an.yandex.ru\r\n\r\n",
        );
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");
        assert!(resp.contains("X-Kontur-Blocked: AdBlock"));
        let count = state.adblocker.read().unwrap().blocked_count;
        assert_eq!(count, 1);
    }

    #[test]
    fn test_proxy_respects_shield_disabled_and_bank_whitelist() {
        let state = test_proxy_state();
        assert_eq!(
            evaluate_connect_decision(&state, "sberbank.ru"),
            ProxyDecision::Allow
        );
        {
            let mut active = state.active_page_host.write().unwrap();
            *active = Some("example.com".to_string());
        }
        {
            let mut dis = state.shield_disabled_hosts.write().unwrap();
            dis.insert("example.com".to_string());
        }
        assert_eq!(
            evaluate_connect_decision(&state, "doubleclick.net"),
            ProxyDecision::Allow
        );
        assert_eq!(
            evaluate_connect_decision(&state, "192.168.1.10"),
            ProxyDecision::BlockSsrf
        );
    }
}
