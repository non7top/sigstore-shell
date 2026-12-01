use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_REDIRECTS: usize = 5;
pub const USER_AGENT: &str = concat!(
    "sigstore-shell/",
    env!("SIGSTORE_SHELL_VERSION"),
    " (commit ",
    env!("SIGSTORE_SHELL_COMMIT"),
    ")"
);

pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    client_builder_with_timeout(TIMEOUT)
}

pub(crate) fn client_builder_with_timeout(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn client_sends_user_agent_header() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            req
        });

        let client = client_builder().build().unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/")).send(),
        )
        .await
        .expect("request timed out")
        .unwrap();
        assert_eq!(resp.text().await.unwrap(), "ok");
        let raw_req = handle.join().unwrap();
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains(&format!("user-agent: {}", USER_AGENT.to_ascii_lowercase())),
            "missing User-Agent in request:\n{raw_req}"
        );
    }

    #[tokio::test]
    async fn client_stops_after_max_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = done.clone();
        let handle = std::thread::spawn(move || {
            while !done_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/next\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let client = client_builder().build().unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/start")).send(),
        )
        .await
        .expect("redirect test timed out");
        done.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let err = res.unwrap_err();
        assert!(err.is_redirect(), "expected redirect error, got: {err}");
    }

    #[tokio::test]
    async fn client_enforces_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = done.clone();
        let handle = std::thread::spawn(move || {
            while !done_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((_stream, _)) => {
                        for _ in 0..200 {
                            if done_srv.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let client = client_builder_with_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/hang")).send(),
        )
        .await
        .expect("timeout test hung");
        done.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let err = res.unwrap_err();
        assert!(err.is_timeout(), "expected timeout error, got: {err}");
    }
}
