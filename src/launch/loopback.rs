use crate::error::AuthError;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const REBIND_FOR: Duration = Duration::from_secs(1);

type Slot = Mutex<Option<TcpListener>>;

struct Holder {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    slot: Weak<Slot>,
}

static HOLDERS: Mutex<Vec<Holder>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn release(address: SocketAddr) -> bool {
    let mut holders = lock(&HOLDERS);
    let Some(index) = holders.iter().position(|h| h.address == address) else {
        return false;
    };
    let holder = holders.swap_remove(index);
    holder.stop.store(true, Ordering::SeqCst);
    if let Some(slot) = holder.slot.upgrade() {
        lock(&slot).take();
    }
    true
}

fn bind(address: SocketAddr) -> std::io::Result<TcpListener> {
    let ours = release(address);
    let deadline = Instant::now() + REBIND_FOR;
    loop {
        match TcpListener::bind(address) {
            Err(error)
                if ours && error.kind() == ErrorKind::AddrInUse && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

const PAGE: &str = "<!doctype html><meta charset=\"utf-8\"><title>Signed in</title><p>Sign-in finished. You can close this window.</p>";

pub(crate) struct Loopback {
    redirect_uri: url::Url,
    listener: Arc<Slot>,
    stop: Arc<AtomicBool>,
}

fn failed(what: &str, error: impl std::fmt::Display) -> AuthError {
    AuthError::Unknown(format!("loopback listener: {what}: {error}"))
}

impl Loopback {
    pub(crate) fn listen(redirect_uri: &str) -> Result<Self, AuthError> {
        let mut url = url::Url::parse(redirect_uri).map_err(|e| failed("redirect_uri", e))?;
        let address: IpAddr = match url.host() {
            Some(url::Host::Ipv4(a)) if a.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some(url::Host::Ipv6(a)) if a.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => return Err(failed("redirect_uri", "not a loopback address")),
        };
        let fixed = url.port().map(|port| SocketAddr::new(address, port));
        let listener = bind(fixed.unwrap_or_else(|| SocketAddr::new(address, 0)))
            .map_err(|e| failed("bind", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| failed("configure", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| failed("address", e))?
            .port();
        url.set_port(Some(port))
            .map_err(|()| failed("port", "not settable"))?;
        let listener = Arc::new(Mutex::new(Some(listener)));
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(address) = fixed {
            lock(&HOLDERS).push(Holder {
                address,
                stop: Arc::clone(&stop),
                slot: Arc::downgrade(&listener),
            });
        }
        Ok(Self {
            redirect_uri: url,
            listener,
            stop,
        })
    }

    pub(crate) fn redirect_uri(&self) -> String {
        self.redirect_uri.to_string()
    }

    pub(crate) async fn wait(self, state: String) -> Result<String, AuthError> {
        let listener = lock(&self.listener)
            .take()
            .ok_or_else(|| failed("accept", "the listener stopped"))?;
        let (done, callback) = oneshot::channel();
        let done = Arc::new(Mutex::new(Some(done)));
        let stop = Arc::clone(&self.stop);
        let expected = self.redirect_uri.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let done = Arc::clone(&done);
                        let stop = Arc::clone(&stop);
                        let expected = expected.clone();
                        let state = state.clone();
                        std::thread::spawn(move || {
                            let Some(url) = answer(stream, &expected, &state) else {
                                return;
                            };
                            let sender = lock(&done).take();
                            if let Some(sender) = sender {
                                stop.store(true, Ordering::SeqCst);
                                let _ = sender.send(url);
                            }
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        callback
            .await
            .map_err(|_| failed("accept", "the listener stopped"))
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn answer(mut stream: TcpStream, expected: &url::Url, state: &str) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 || request.len() + read > MAX_REQUEST_BYTES {
            return None;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&request);
    let mut parts = text.lines().next()?.split(' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let callback = expected
        .join(target)
        .ok()
        .filter(|url| method == "GET" && target.starts_with('/') && url.path() == expected.path())
        .filter(|url| url.query_pairs().any(|(k, v)| k == "state" && v == state));
    let (status, body) = match callback {
        Some(_) => ("200 OK", PAGE),
        None => ("404 Not Found", ""),
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
    callback.map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(redirect_uri: &str, target: &str) -> String {
        let url = url::Url::parse(redirect_uri).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap())).unwrap();
        write!(stream, "GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    }

    #[tokio::test]
    async fn only_the_callback_with_the_state_is_accepted() {
        let listener = Loopback::listen("http://127.0.0.1/callback").unwrap();
        let redirect = listener.redirect_uri();
        assert_ne!(url::Url::parse(&redirect).unwrap().port(), None);
        let base = redirect.clone();
        let browser = std::thread::spawn(move || {
            assert!(get(&base, "/favicon.ico").starts_with("HTTP/1.1 404"));
            assert!(get(&base, "/callback?code=c&state=forged").starts_with("HTTP/1.1 404"));
            assert!(get(&base, "/other?code=c&state=s1").starts_with("HTTP/1.1 404"));
            get(&base, "/callback?code=c&state=s1")
        });
        let callback = listener.wait("s1".to_owned()).await.unwrap();
        assert_eq!(callback, format!("{redirect}?code=c&state=s1"));
        let page = browser.join().unwrap();
        assert!(page.starts_with("HTTP/1.1 200"));
        assert!(page.contains("Cache-Control: no-store"));
    }

    fn fixed_redirect() -> String {
        let free = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        format!("http://127.0.0.1:{port}/callback")
    }

    #[tokio::test]
    async fn a_new_listener_takes_a_fixed_port_over_from_a_waiting_one() {
        let redirect = fixed_redirect();
        let first = Loopback::listen(&redirect).unwrap();
        let first = tokio::spawn(first.wait("s1".to_owned()));
        tokio::task::yield_now().await;
        let second = Loopback::listen(&redirect).unwrap();
        assert!(first.await.unwrap().is_err());
        let base = redirect.clone();
        let browser = std::thread::spawn(move || get(&base, "/callback?code=c&state=s2"));
        let callback = second.wait("s2".to_owned()).await.unwrap();
        assert_eq!(callback, format!("{redirect}?code=c&state=s2"));
        assert!(browser.join().unwrap().starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn a_new_listener_takes_a_fixed_port_over_from_an_unopened_one() {
        let redirect = fixed_redirect();
        let first = Loopback::listen(&redirect).unwrap();
        let second = Loopback::listen(&redirect).unwrap();
        assert_eq!(first.redirect_uri(), second.redirect_uri());
    }

    #[test]
    fn only_loopback_addresses_are_listened_on() {
        assert!(Loopback::listen("http://192.0.2.1/callback").is_err());
        assert!(Loopback::listen("http://example.test/callback").is_err());
    }
}
