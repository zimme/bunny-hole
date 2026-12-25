#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::identity::descriptor::Descriptor;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command},
    time::{Duration, Instant},
};

struct Host(Child);
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

fn request(addr: SocketAddr, host: &str, path: &str) -> Vec<u8> {
    send(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    )
}

fn send(addr: SocketAddr, message: &str) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut socket = loop {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            break stream;
        }
        assert!(Instant::now() < deadline, "host did not start");
        std::thread::sleep(Duration::from_millis(20));
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket.write_all(message.as_bytes()).unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn discovery_is_signed_persistent_and_management_only() {
    let dir = std::env::temp_dir().join(format!("ch-control-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut pin = None;
    for signal in ["-TERM", "-INT"] {
        let sockets = [0, 1].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let [management, application] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        drop(sockets);
        let mut process = Host(
            Command::new(env!("CARGO_BIN_EXE_carrothole-host"))
                .env_clear()
                .env("CARROTHOLE_DOMAIN", "example.com")
                .env("CARROTHOLE_STATE_DIR", &dir)
                .env("CARROTHOLE_MANAGEMENT_LISTEN", management.to_string())
                .env("CARROTHOLE_APPLICATION_LISTEN", application.to_string())
                .env(
                    "CARROTHOLE_OWNER_PUBLIC_KEY",
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                )
                .spawn()
                .unwrap(),
        );
        let name = "carrothole.example.com";
        let path = "/.well-known/carrothole";
        let reply = request(management, name, path);
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        let split = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&reply[..split]).unwrap();
        assert!(headers.contains("cache-control: no-store"));
        assert!(headers.contains("application/vnd.carrothole.descriptor"));
        let descriptor = Descriptor::verify(
            &reply[split + 4..],
            "https://carrothole.example.com",
            pin.as_ref(),
        )
        .unwrap();
        check_registration(management, application, &descriptor, pin.is_none());
        pin = Some(descriptor.host_key);
        for (addr, host, url) in [
            (application, name, path),
            (application, name, "/healthz"),
            (application, name, "/livez"),
            (application, name, "/readyz"),
            (application, "127.0.0.1:8081", "/healthz"),
            (management, "example.com", "/healthz"),
            (management, "example.com", "/readyz"),
            (management, "127.0.0.1:8080", "/readyz"),
            (management, "127.0.0.1:8080", path),
            (management, "example.com", path),
            (
                management,
                "example.com\r\nX-Forwarded-Host: carrothole.example.com",
                path,
            ),
            (
                management,
                "carrothole.example.com\r\nHost: other.example.com",
                path,
            ),
            (management, name, "/.well-known/carrothole?bad"),
            (
                management,
                name,
                "https://other.example.com/.well-known/carrothole",
            ),
        ] {
            let denied = request(addr, host, url);
            assert!(denied.starts_with(b"HTTP/1.1 4"));
        }
        assert!(request(management, name, "/readyz").ends_with(br#"{"ready":true}"#));
        assert!(request(management, name, "/livez").ends_with(b"ok\n"));
        assert!(request(management, name, "/healthz").ends_with(b"ok\n"));
        assert!(request(management, "127.0.0.1:8080", "/healthz").ends_with(b"ok\n"));
        assert!(request(management, "127.0.0.1:8080", "/livez").ends_with(b"ok\n"));
        assert!(
            Command::new("sh")
                .args([
                    "-c",
                    r#"kill "$1" "$2""#,
                    "signal-host",
                    signal,
                    &process.0.id().to_string()
                ])
                .status()
                .unwrap()
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "host shutdown timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn check_registration(
    management: SocketAddr,
    application: SocketAddr,
    descriptor: &Descriptor,
    first: bool,
) {
    use carrothole::identity::{
        HostIdentity, SEED_LEN, enrollment_request_message, verification_phrase,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    let device = HostIdentity::from_seed(&zeroize::Zeroizing::new([29; SEED_LEN])).unwrap();
    let key = device.public_key();
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join("")
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = device.sign(&enrollment_request_message(
        &descriptor.host_key,
        &key,
        "laptop",
        now,
    ));
    let payload=serde_json::json!({"devicePublicKey":hex(key.as_bytes()),"label":"laptop","issuedAt":now,"signature":hex(signature.as_bytes())}).to_string();
    let send_post = |addr, path: &str, body: &str| {
        let reply = send(
            addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: carrothole.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        let reply = String::from_utf8(reply).unwrap();
        let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
        (headers[9..12].parse::<u16>().unwrap(), body.to_owned())
    };
    let post = |addr, body: &str| send_post(addr, "/api/v1/enrollments", body);
    assert_eq!(post(application, &payload).0, 404);
    for malformed in [
        payload.replace("laptop", "secret"),
        payload.replacen('{', "{\"label\":\"secret\",", 1),
        payload.replacen('{', "{\"extra\":\"secret\",", 1),
        " ".repeat(16385),
    ] {
        let (status, error) = post(management, &malformed);
        assert_eq!(status, 400);
        assert!(!error.contains("secret"));
    }
    let (status, body) = post(management, &payload);
    assert_eq!(status, if first { 201 } else { 200 });
    let view: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(view["status"], "pending");
    assert_eq!(
        view["verificationPhrase"],
        verification_phrase(&descriptor.host_key, &key).as_str()
    );
    use carrothole::identity::{EnrollmentId, status_request_message};
    let id = EnrollmentId::parse(view["id"].as_str().unwrap()).unwrap();
    let path = format!("/api/v1/enrollments/{id}/status");
    let proof = |signer: &HostIdentity, id: &EnrollmentId| {
        let pubkey = signer.public_key();
        let sig = signer.sign(&status_request_message(
            &descriptor.host_key,
            &pubkey,
            id,
            now,
        ));
        serde_json::json!({"devicePublicKey":hex(pubkey.as_bytes()),"issuedAt":now,"signature":hex(sig.as_bytes())}).to_string()
    };
    assert_eq!(
        send_post(management, &path, &proof(&device, &id)),
        (200, body.clone())
    );
    let foreign = HostIdentity::from_seed(&zeroize::Zeroizing::new([30; SEED_LEN])).unwrap();
    assert_eq!(send_post(management, &path, &proof(&foreign, &id)).0, 404);
    let unknown = EnrollmentId::parse("enr_00000000000000000000000000000000").unwrap();
    assert_eq!(
        send_post(management, &path, &proof(&device, &unknown)).0,
        400
    );
    assert_eq!(
        send_post(
            management,
            &format!("/api/v1/enrollments/{unknown}/status"),
            &proof(&device, &unknown)
        )
        .0,
        404
    );
    assert_eq!(post(management, &payload), (200, body.clone()));
    assert_eq!(post(management, &payload).0, 429);
}
