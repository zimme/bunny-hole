#[cfg(unix)]
use super::commands::{IpcCommand, IpcReply};
#[cfg(unix)]
use crate::config::ConnectorConfig;
#[cfg(unix)]
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::{
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

#[cfg(unix)]
const MAX_FRAME: usize = 4096;
#[cfg(unix)]
const MAX_REPLY_FRAME: usize = 32 * 1024;
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const MAX_CONNECTIONS: usize = 32;

pub(crate) struct Call {
    pub command: super::commands::IpcCommand,
    pub reply: tokio::sync::oneshot::Sender<super::commands::IpcReply>,
}

#[cfg(unix)]
mod unix_ipc {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        command: IpcCommand,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        reply: IpcReply,
    }

    fn socket_path(config: &ConnectorConfig) -> io::Result<PathBuf> {
        let path = &config.control_socket;
        if path.parent() != Some(config.state_dir.as_path())
            || !path.is_absolute()
            || path.extension().is_none_or(|ext| ext != "sock")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(path.clone())
    }

    fn prepare_state_dir(state: &Path) -> io::Result<()> {
        let md = std::fs::symlink_metadata(state)?;
        if !md.is_dir()
            || md.file_type().is_symlink()
            || md.uid()
                != crate::identity::effective_uid().ok_or(io::ErrorKind::PermissionDenied)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe local state directory",
            ));
        }
        if md.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn remove_stale_socket(path: &Path) -> io::Result<()> {
        let md = match std::fs::symlink_metadata(path) {
            Ok(md) => md,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !md.file_type().is_socket()
            || md.uid()
                != crate::identity::effective_uid().ok_or(io::ErrorKind::PermissionDenied)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to replace non-owned socket path",
            ));
        }
        // Recheck identity/type before unlinking, so a replaced path is never removed.
        let now = std::fs::symlink_metadata(path)?;
        if !now.file_type().is_socket()
            || now.uid() != md.uid()
            || now.dev() != md.dev()
            || now.ino() != md.ino()
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "socket path changed during stale check",
            ));
        }
        std::fs::remove_file(path)
    }

    fn check_peer(stream: &UnixStream) -> io::Result<()> {
        check_uid(stream.peer_cred()?.uid(), crate::identity::effective_uid())
    }
    fn check_uid(actual: u32, expected: Option<u32>) -> io::Result<()> {
        if Some(actual) != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local IPC peer uid mismatch",
            ));
        }
        Ok(())
    }

    async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
        let len = r.read_u32().await? as usize;
        if len == 0 || len > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPC frame length",
            ));
        }
        let mut bytes = vec![0; len];
        r.read_exact(&mut bytes).await?;
        Ok(bytes)
    }

    async fn write_frame<W: AsyncWriteExt + Unpin>(
        w: &mut W,
        bytes: &[u8],
        max_len: usize,
    ) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame too large",
            ));
        }
        w.write_u32(bytes.len() as u32).await?;
        w.write_all(bytes).await?;
        w.flush().await
    }

    async fn handle(
        mut stream: UnixStream,
        tx: &tokio::sync::mpsc::Sender<Call>,
    ) -> io::Result<()> {
        check_peer(&stream)?;
        let payload = tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream, MAX_FRAME))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC request timed out"))??;
        let req: Request = serde_json::from_slice(&payload)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC request"))?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(
            IO_TIMEOUT,
            tx.send(Call {
                command: req.command,
                reply: reply_tx,
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC command queue timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "local connector stopped"))?;
        let reply = tokio::time::timeout(IO_TIMEOUT, reply_rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC reply timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "IPC command cancelled"))?;
        let bytes = serde_json::to_vec(&Response { reply })
            .map_err(|_| io::Error::other("IPC reply encoding failed"))?;
        tokio::time::timeout(
            IO_TIMEOUT,
            write_frame(&mut stream, &bytes, MAX_REPLY_FRAME),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC write timed out"))??;
        Ok(())
    }

    pub(crate) struct Server {
        listener: UnixListener,
        _cleanup: SocketCleanup,
        _lock: std::fs::File,
    }
    pub(crate) fn bind(config: &ConnectorConfig) -> io::Result<Server> {
        let state = &config.state_dir;
        prepare_state_dir(state)?;
        let lock = std::fs::File::open(state)?;
        lock.try_lock().map_err(|_| io::ErrorKind::AddrInUse)?;
        let path = socket_path(config)?;
        // Only the reserved default name is ours to recover after a crash.
        if path == state.join("control.sock") {
            remove_stale_socket(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let bound = std::fs::symlink_metadata(&path)?;
        let _cleanup = SocketCleanup(path.clone(), bound.dev(), bound.ino());
        Ok(Server {
            listener,
            _cleanup,
            _lock: lock,
        })
    }

    impl Server {
        pub(crate) async fn serve(&self, tx: tokio::sync::mpsc::Sender<Call>) -> io::Result<()> {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    _ = tasks.join_next(), if !tasks.is_empty()=>{},
                    accepted = self.listener.accept(), if tasks.len()<MAX_CONNECTIONS => {
                        let (stream,_)=accepted?;
                        let tx=tx.clone();
                        tasks.spawn(async move{let _=tokio::time::timeout(IO_TIMEOUT,handle(stream,&tx)).await;});
                    }
                }
            }
        }
    }

    struct SocketCleanup(PathBuf, u64, u64);
    impl Drop for SocketCleanup {
        fn drop(&mut self) {
            if let Ok(md) = std::fs::symlink_metadata(&self.0)
                && md.file_type().is_socket()
                && Some(md.uid()) == crate::identity::effective_uid()
                && md.dev() == self.1
                && md.ino() == self.2
            {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }

    pub(crate) async fn call(
        config: &ConnectorConfig,
        command: IpcCommand,
    ) -> Result<IpcReply, &'static str> {
        prepare_state_dir(&config.state_dir).map_err(|_| "connector unavailable")?;
        let path = socket_path(config).map_err(|_| "invalid control socket")?;
        let result = tokio::time::timeout(IO_TIMEOUT, async {
            let mut stream = UnixStream::connect(path)
                .await
                .map_err(|_| "connector unavailable")?;
            check_peer(&stream).map_err(|_| "connector identity mismatch")?;
            let bytes = serde_json::to_vec(&Request { command }).map_err(|_| "invalid command")?;
            write_frame(&mut stream, &bytes, MAX_FRAME)
                .await
                .map_err(|_| "IPC write failed")?;
            let payload = read_frame(&mut stream, MAX_REPLY_FRAME)
                .await
                .map_err(|_| "IPC response failed")?;
            let response: Response =
                serde_json::from_slice(&payload).map_err(|_| "invalid IPC response")?;
            Ok(response.reply)
        })
        .await;
        match result {
            Ok(value) => value,
            Err(_) => Err("connector request timed out"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn rejects_other_and_unknown_users() {
            assert!(check_uid(3, Some(3)).is_ok());
            assert!(check_uid(3, Some(4)).is_err());
            assert!(check_uid(3, None).is_err());
        }
        #[tokio::test]
        async fn private_socket_ownership_survives_replacement() {
            use std::os::unix::fs::DirBuilderExt;
            let state = std::env::temp_dir().join(format!("ch-ipc-{}", std::process::id()));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&state)
                .unwrap();
            let socket = state.join("control.sock");
            let mut config = ConnectorConfig {
                state_dir: state.clone(),
                control_socket: state.join("../other.sock"),
            };
            assert!(bind(&config).is_err());
            config.control_socket = socket.clone();
            std::fs::write(&socket, b"keep").unwrap();
            assert!(bind(&config).is_err());
            assert_eq!(std::fs::read(&socket).unwrap(), b"keep");
            std::fs::remove_file(&socket).unwrap();
            drop(UnixListener::bind(&socket).unwrap());
            let owner = bind(&config).unwrap();
            assert!(bind(&config).is_err());
            assert_eq!(std::fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
            std::fs::remove_file(&socket).unwrap();
            let other = UnixListener::bind(&socket).unwrap();
            drop(owner);
            assert!(socket.exists());
            drop(other);
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(bind(&config).is_err());
            std::fs::remove_dir_all(&state).unwrap();
        }
        #[tokio::test]
        async fn frame_rejects_oversize_before_allocating_payload() {
            let bytes = (MAX_FRAME as u32 + 1).to_be_bytes().to_vec();
            let err = read_frame(&mut bytes.as_slice(), MAX_FRAME)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let reply_bytes = (MAX_REPLY_FRAME as u32 + 1).to_be_bytes().to_vec();
            let err = read_frame(&mut reply_bytes.as_slice(), MAX_REPLY_FRAME)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        #[tokio::test]
        async fn frame_round_trip_preserves_payload() {
            let payload = b"bounded frame";
            let mut bytes = Vec::new();
            write_frame(&mut bytes, payload, MAX_FRAME).await.unwrap();
            assert_eq!(
                read_frame(&mut bytes.as_slice(), MAX_FRAME).await.unwrap(),
                payload
            );
            let large_reply = vec![b'x'; MAX_FRAME + 128];
            let mut reply_bytes = Vec::new();
            write_frame(&mut reply_bytes, &large_reply, MAX_REPLY_FRAME)
                .await
                .unwrap();
            assert_eq!(
                read_frame(&mut reply_bytes.as_slice(), MAX_REPLY_FRAME)
                    .await
                    .unwrap(),
                large_reply
            );
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_ipc::{Server, bind, call};

#[cfg(windows)]
mod windows_ipc {
    use super::super::commands::{IpcCommand, IpcReply};
    use super::Call;
    use crate::config::ConnectorConfig;
    use serde::{Deserialize, Serialize};
    use std::{
        fs::File,
        io::{self, Read},
        net::{Ipv4Addr, SocketAddrV4},
        path::{Path, PathBuf},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    const MAX_FRAME: usize = 4096;
    const MAX_REPLY_FRAME: usize = 32 * 1024;
    const IO_TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_CONNECTIONS: usize = 32;
    const TOKEN_HEX_LEN: usize = 64;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Endpoint {
        port: u16,
        token: String,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        token: String,
        command: IpcCommand,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        reply: IpcReply,
    }

    fn endpoint_name(config: &ConnectorConfig) -> io::Result<(PathBuf, String)> {
        let path = &config.control_socket;
        if path.parent() != Some(config.state_dir.as_path())
            || !path.is_absolute()
            || path.extension().is_none_or(|ext| ext != "sock")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        Ok((path.clone(), name.to_owned()))
    }

    fn token_matches(actual: &str, expected: &str) -> bool {
        if actual.len() != TOKEN_HEX_LEN || expected.len() != TOKEN_HEX_LEN {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in actual.bytes().zip(expected.bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    fn read_endpoint(path: &Path) -> io::Result<Endpoint> {
        let file = crate::fs_private::open_private_file(path, false, false, false)?;
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid control endpoint file",
            ));
        }
        let ep: Endpoint = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid control endpoint"))?;
        if ep.port == 0
            || ep.token.len() != TOKEN_HEX_LEN
            || !ep
                .token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid control endpoint",
            ));
        }
        Ok(ep)
    }

    async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
        let len = r.read_u32().await? as usize;
        if len == 0 || len > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IPC frame length",
            ));
        }
        let mut bytes = vec![0; len];
        r.read_exact(&mut bytes).await?;
        Ok(bytes)
    }

    async fn write_frame<W: AsyncWriteExt + Unpin>(
        w: &mut W,
        bytes: &[u8],
        max_len: usize,
    ) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame too large",
            ));
        }
        w.write_u32(bytes.len() as u32).await?;
        w.write_all(bytes).await?;
        w.flush().await
    }

    async fn handle(
        mut stream: TcpStream,
        expected_token: &str,
        tx: &tokio::sync::mpsc::Sender<Call>,
    ) -> io::Result<()> {
        let payload = tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream, MAX_FRAME))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC request timed out"))??;
        let req: Request = serde_json::from_slice(&payload)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC request"))?;
        if !token_matches(&req.token, expected_token) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local IPC token mismatch",
            ));
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tokio::time::timeout(
            IO_TIMEOUT,
            tx.send(Call {
                command: req.command,
                reply: reply_tx,
            }),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC command queue timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "local connector stopped"))?;
        let reply = tokio::time::timeout(IO_TIMEOUT, reply_rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC reply timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "IPC command cancelled"))?;
        let bytes = serde_json::to_vec(&Response { reply })
            .map_err(|_| io::Error::other("IPC reply encoding failed"))?;
        tokio::time::timeout(
            IO_TIMEOUT,
            write_frame(&mut stream, &bytes, MAX_REPLY_FRAME),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC write timed out"))??;
        Ok(())
    }

    struct EndpointCleanup(PathBuf);
    impl Drop for EndpointCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    pub(crate) struct Server {
        listener: TcpListener,
        token: String,
        _cleanup: EndpointCleanup,
        _lock: File,
    }

    pub(crate) fn bind(config: &ConnectorConfig) -> io::Result<Server> {
        let state = &config.state_dir;
        crate::fs_private::ensure_private_dir(state, false)?;
        let lock =
            crate::fs_private::open_private_file(&state.join("control.lock"), true, true, false)?;
        lock.try_lock().map_err(|_| io::ErrorKind::AddrInUse)?;
        let (path, name) = endpoint_name(config)?;
        let std_listener = std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        std_listener.set_nonblocking(true)?;
        let port = std_listener.local_addr()?.port();
        let listener = TcpListener::from_std(std_listener)?;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| io::Error::other("entropy unavailable"))?;
        let token = crate::identity::hex(&raw);
        let payload = serde_json::to_vec(&Endpoint {
            port,
            token: token.clone(),
        })
        .map_err(|_| io::Error::other("IPC endpoint encoding failed"))?;
        crate::fs_private::write_private_atomic(state, &name, &payload)?;
        Ok(Server {
            listener,
            token,
            _cleanup: EndpointCleanup(path),
            _lock: lock,
        })
    }

    impl Server {
        pub(crate) async fn serve(&self, tx: tokio::sync::mpsc::Sender<Call>) -> io::Result<()> {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = tx.closed() => return Ok(()),
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    accepted = self.listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                        let (stream, _) = accepted?;
                        let tx = tx.clone();
                        let token = self.token.clone();
                        tasks.spawn(async move {
                            let _ = tokio::time::timeout(IO_TIMEOUT, handle(stream, &token, &tx)).await;
                        });
                    }
                }
            }
        }
    }

    pub(crate) async fn call(
        config: &ConnectorConfig,
        command: IpcCommand,
    ) -> Result<IpcReply, &'static str> {
        crate::fs_private::ensure_private_dir(&config.state_dir, false)
            .map_err(|_| "connector unavailable")?;
        let (path, _) = endpoint_name(config).map_err(|_| "invalid control socket")?;
        let ep = read_endpoint(&path).map_err(|_| "connector unavailable")?;
        let result = tokio::time::timeout(IO_TIMEOUT, async {
            let mut stream = TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, ep.port))
                .await
                .map_err(|_| "connector unavailable")?;
            let bytes = serde_json::to_vec(&Request {
                token: ep.token,
                command,
            })
            .map_err(|_| "invalid command")?;
            write_frame(&mut stream, &bytes, MAX_FRAME)
                .await
                .map_err(|_| "IPC write failed")?;
            let payload = read_frame(&mut stream, MAX_REPLY_FRAME)
                .await
                .map_err(|_| "IPC response failed")?;
            let response: Response =
                serde_json::from_slice(&payload).map_err(|_| "invalid IPC response")?;
            Ok(response.reply)
        })
        .await;
        match result {
            Ok(value) => value,
            Err(_) => Err("connector request timed out"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn token_comparison_rejects_mismatch_and_bad_length() {
            let a = "a".repeat(64);
            let b = format!("{}b", "a".repeat(63));
            assert!(token_matches(&a, &a));
            assert!(!token_matches(&a, &b));
            assert!(!token_matches(&a, "short"));
        }

        #[tokio::test]
        async fn frame_rejects_oversize_before_allocating_payload() {
            let bytes = (MAX_FRAME as u32 + 1).to_be_bytes().to_vec();
            let err = read_frame(&mut bytes.as_slice(), MAX_FRAME)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let reply_bytes = (MAX_REPLY_FRAME as u32 + 1).to_be_bytes().to_vec();
            let err = read_frame(&mut reply_bytes.as_slice(), MAX_REPLY_FRAME)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        #[tokio::test]
        async fn frame_round_trip_preserves_payload() {
            let payload = b"bounded frame";
            let mut bytes = Vec::new();
            write_frame(&mut bytes, payload, MAX_FRAME).await.unwrap();
            assert_eq!(
                read_frame(&mut bytes.as_slice(), MAX_FRAME).await.unwrap(),
                payload
            );
            let large_reply = vec![b'x'; MAX_FRAME + 128];
            let mut reply_bytes = Vec::new();
            write_frame(&mut reply_bytes, &large_reply, MAX_REPLY_FRAME)
                .await
                .unwrap();
            assert_eq!(
                read_frame(&mut reply_bytes.as_slice(), MAX_REPLY_FRAME)
                    .await
                    .unwrap(),
                large_reply
            );
        }
    }
}

#[cfg(windows)]
pub(crate) use windows_ipc::{Server, bind, call};
