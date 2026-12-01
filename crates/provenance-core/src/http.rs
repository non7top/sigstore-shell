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

    #[tokio::test]
    async fn client_sends_user_agent_header() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            req
        });

        let client = client_builder().build().unwrap();
        let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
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
        let addr = listener.local_addr().unwrap();
        let _handle = std::thread::spawn(move || {
            for _ in 0..=MAX_REDIRECTS {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/next\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let client = client_builder().build().unwrap();
        let err = client
            .get(format!("http://{addr}/start"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_redirect(), "expected redirect error, got: {err}");
    }

    #[tokio::test]
    async fn client_enforces_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _handle = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(2));
            }
        });

        let client = client_builder_with_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let err = client
            .get(format!("http://{addr}/hang"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_timeout(), "expected timeout error, got: {err}");
    }
}
