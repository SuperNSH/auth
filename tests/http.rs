use nsh_auth::{AuthError, Http, ReqwestHttp};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[tokio::test]
async fn requests_carry_a_user_agent() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://{}/user", listener.local_addr().unwrap());
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        sent.send(String::from_utf8_lossy(&request).to_lowercase())
            .unwrap();
    });
    let reply = ReqwestHttp::new()
        .unwrap()
        .get_json(&url, Some("token"))
        .await
        .expect("reply");
    assert_eq!(reply.status, 200);
    let request = received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(request.contains("user-agent: nsh-auth/"), "{request}");
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let held: Vec<_> = listener.incoming().take(1).collect();
        std::thread::sleep(Duration::from_secs(10));
        drop(held);
    });
    let started = Instant::now();
    let error = ReqwestHttp::with_timeout(Duration::from_millis(300))
        .unwrap()
        .get_json(&url, None)
        .await
        .expect_err("no answer");
    assert!(matches!(error, AuthError::Network(_)), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(8));
}
