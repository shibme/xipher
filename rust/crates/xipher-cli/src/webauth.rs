use std::io::{self, Read, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use xipher_runtime as rt;

const WEB_AUTH_TIMEOUT: Duration = Duration::from_secs(180);
const XIPHER_WEB_BASE_DEFAULT: &str = "https://xipher.org";
const XIPHER_APP_URL: &str = "https://xipher.org";

fn random_web_auth_token(n: usize) -> Result<String, String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(hex::encode(b))
}

pub(crate) fn get_secret_key_from_web_auth(base_url: &str) -> Result<String, String> {
    let base_url = if base_url.is_empty() {
        XIPHER_WEB_BASE_DEFAULT
    } else {
        base_url
    };
    let base_url = base_url.trim_end_matches('/');
    let sk = xipher::SecretKey::new().map_err(|e| format!("generating ephemeral key: {e}"))?;
    let ephemeral_secret = sk
        .try_to_string()
        .map_err(|e| format!("encoding ephemeral key: {e}"))?;
    let (ephemeral_pub_key, _) = rt::get_public_key(&ephemeral_secret, false)
        .map_err(|e| format!("deriving ephemeral public key: {e}"))?;
    let state = random_web_auth_token(8).map_err(|e| format!("generating state token: {e}"))?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("starting local server: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let cb_url = format!("http://127.0.0.1:{port}");
    let allowed_origin = base_url.to_string();
    let state_for_server = state.clone();
    let ephemeral_for_server = ephemeral_secret.clone();
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let tx_thread = tx.clone();

    std::thread::spawn(move || {
        serve_web_auth(
            &listener,
            &allowed_origin,
            &state_for_server,
            &ephemeral_for_server,
            &tx_thread,
            &stop_thread,
        );
    });

    let browser_url = format!(
        "{base_url}/web-auth/?xwa={}&state={}&cb={}&appName={}&appURL={}",
        enc_query(&ephemeral_pub_key),
        enc_query(&state),
        cb_url,
        enc_query("Xipher"),
        enc_query(XIPHER_APP_URL),
    );
    eprintln!("Opening browser for web authentication...");
    eprintln!("If the browser doesn't open, visit:\n  {browser_url}");
    eprintln!("\nVerification code: {state}");
    eprintln!("Make sure this matches the code shown in the browser before approving.");
    if let Err(e) = open_browser(&browser_url) {
        eprintln!("Could not open browser automatically: {e}");
    }
    let result = match rx.recv_timeout(WEB_AUTH_TIMEOUT) {
        Ok(Ok(xsk)) => Ok(xsk),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("web auth timed out after 3m0s".to_string()),
    };
    stop.store(true, Ordering::Relaxed);
    result
}

/// Answers the browser until there is a result or the time is up.
fn serve_web_auth(
    listener: &std::net::TcpListener,
    allowed_origin: &str,
    state: &str,
    ephemeral_secret: &str,
    tx: &mpsc::Sender<Result<String, String>>,
    stop: &Arc<AtomicBool>,
) {
    let answer = |mut stream: std::net::TcpStream| {
        // Except on Linux, the stream inherits from the listener that reads don't wait. A request that
        // arrives a moment after its connection would then be dropped.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let _ = handle_webauth_conn(
            &mut stream,
            allowed_origin,
            state,
            ephemeral_secret,
            tx,
            stop,
        );
    };
    std::thread::scope(|threads| {
        let start = Instant::now();
        while !stop.load(Ordering::Relaxed) && start.elapsed() < WEB_AUTH_TIMEOUT {
            match listener.accept() {
                // Browsers open spare connections. Those must not hold up the one with the request.
                Ok((stream, _)) => {
                    threads.spawn(|| answer(stream));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
}

fn enc_query(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn handle_webauth_conn(
    stream: &mut std::net::TcpStream,
    allowed_origin: &str,
    state: &str,
    ephemeral_secret: &str,
    tx: &mpsc::Sender<Result<String, String>>,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 1024 * 1024 {
            return Ok(());
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[header_end..(header_end + content_length).min(buf.len())];
    let cors = [
        ("Access-Control-Allow-Origin", allowed_origin),
        ("Vary", "Origin"),
        ("Access-Control-Allow-Methods", "POST, OPTIONS"),
        ("Access-Control-Allow-Headers", "Content-Type"),
    ];
    match path {
        "/deliver" => {
            if method == "OPTIONS" {
                write_http_response(stream, 204, "No Content", "text/plain", b"", &cors)?;
                return Ok(());
            }
            if method != "POST" {
                write_http_response(
                    stream,
                    405,
                    "Method Not Allowed",
                    "text/plain; charset=utf-8",
                    b"method not allowed\n",
                    &cors,
                )?;
                return Ok(());
            }
            let mut form = std::collections::HashMap::new();
            for (k, v) in url::form_urlencoded::parse(body) {
                form.insert(k.to_string(), v.to_string());
            }
            if form.get("state").map(|s| s.as_str()) != Some(state) {
                write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    b"invalid state\n",
                    &cors,
                )?;
                let _ = tx.send(Err("state mismatch - possible CSRF".into()));
                return Ok(());
            }
            let Some(sealed_key) = form.get("xck").filter(|v| !v.is_empty()) else {
                write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    b"missing key\n",
                    &cors,
                )?;
                let _ = tx.send(Err("no key delivered".into()));
                return Ok(());
            };
            match rt::decrypt_data(ephemeral_secret, sealed_key) {
                Ok(plaintext) => {
                    let xsk = String::from_utf8_lossy(&plaintext).trim().to_string();
                    write_http_response(stream, 204, "No Content", "text/plain", b"", &cors)?;
                    let _ = tx.send(Ok(xsk));
                    stop.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    write_http_response(
                        stream,
                        400,
                        "Bad Request",
                        "text/plain; charset=utf-8",
                        b"decryption failed\n",
                        &cors,
                    )?;
                    let _ = tx.send(Err(format!("decrypting delivered key: {e}")));
                    stop.store(true, Ordering::Relaxed);
                }
            }
        }
        "/cancel" => {
            if method == "OPTIONS" {
                write_http_response(stream, 204, "No Content", "text/plain", b"", &cors)?;
                return Ok(());
            }
            if method != "POST" {
                write_http_response(
                    stream,
                    405,
                    "Method Not Allowed",
                    "text/plain; charset=utf-8",
                    b"method not allowed\n",
                    &cors,
                )?;
                return Ok(());
            }
            let mut form = std::collections::HashMap::new();
            for (k, v) in url::form_urlencoded::parse(body) {
                form.insert(k.to_string(), v.to_string());
            }
            if form.get("state").map(|s| s.as_str()) != Some(state) {
                write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "text/plain; charset=utf-8",
                    b"invalid state\n",
                    &cors,
                )?;
                return Ok(());
            }
            write_http_response(stream, 204, "No Content", "text/plain", b"", &cors)?;
            let _ = tx.send(Err("web auth request declined".into()));
            stop.store(true, Ordering::Relaxed);
        }
        "/" => {
            write_http_response(
                stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                web_auth_waiting_page().as_bytes(),
                &[],
            )?;
        }
        _ => {
            write_http_response(
                stream,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"404 page not found\n",
                &[],
            )?;
        }
    }
    Ok(())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_http_response(
    stream: &mut std::net::TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn open_browser(url: &str) -> Result<(), String> {
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(url);
        c
    } else if cfg!(target_os = "windows") {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn web_auth_waiting_page() -> &'static str {
    r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Xipher · Authenticating</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;
justify-content:center;min-height:100vh;background:#0a0a0a;color:#e5e5e5}
.card{text-align:center;padding:2.5rem 2rem;border-radius:14px;background:#141414;
border:1px solid #2a2a2a;max-width:380px;width:90%}
h1{font-size:1.3rem;font-weight:600;margin-bottom:.6rem}
p{color:#888;font-size:.9rem;line-height:1.5}
</style></head><body>
<div class="card">
  <h1>Xipher Web Auth</h1>
  <p>Waiting for authentication in your browser&hellip;</p>
</div></body></html>"#
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn answers_a_request_that_arrives_after_its_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        std::thread::spawn(move || {
            serve_web_auth(&listener, "https://xipher.org", "code", "", &tx, &stop);
        });

        // Like a browser: one connection to spare, and one that is only used a moment later.
        let _spare = TcpStream::connect(address).unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        stream
            .write_all(b"POST /cancel HTTP/1.1\r\nContent-Length: 10\r\n\r\nstate=code")
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();

        assert!(response.starts_with("HTTP/1.1 204 "), "{response:?}");
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err("web auth request declined".to_string())
        );
    }
}
