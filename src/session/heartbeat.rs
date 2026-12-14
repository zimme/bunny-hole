//! Post-admission heartbeat on the authenticated control stream.
use crate::transport::{CloseReason, HEADER_LEN, Limits, Message, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Duration, timeout};

const PERIOD: Duration = Duration::from_secs(10);
const DEADLINE: Duration = Duration::from_secs(5);

async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: Message) -> Result<(), CloseReason> {
    let bytes = encode_frame(&msg, &Limits::default()).map_err(|_| CloseReason::Internal)?;
    io.write_all(&bytes)
        .await
        .map_err(|_| CloseReason::Unavailable)?;
    io.flush().await.map_err(|_| CloseReason::Unavailable)
}

async fn read<S: AsyncRead + Unpin>(io: &mut S) -> Result<Message, CloseReason> {
    // Ping and Pong have exactly one 64-bit nonce. Never allocate a peer-supplied size.
    let mut header = [0; HEADER_LEN];
    io.read_exact(&mut header)
        .await
        .map_err(|_| CloseReason::Unavailable)?;
    let limits = Limits::default();
    let frame =
        crate::transport::parse_header(&header, &limits).map_err(|_| CloseReason::ProtocolError)?;
    let mut payload = [0; 32];
    let body = payload
        .get_mut(..frame.len as usize)
        .ok_or(CloseReason::ProtocolError)?;
    io.read_exact(body)
        .await
        .map_err(|_| CloseReason::Unavailable)?;
    crate::transport::decode_payload(frame.kind, body, &limits)
        .map_err(|_| CloseReason::ProtocolError)
}

pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S) -> CloseReason {
    loop {
        let request = timeout(PERIOD + DEADLINE, read(io)).await;
        let nonce = match request {
            Ok(Ok(Message::Ping { nonce })) => nonce,
            Ok(Ok(_)) => return CloseReason::ProtocolError,
            Ok(Err(reason)) => return reason,
            Err(_) => return CloseReason::Timeout,
        };
        match timeout(DEADLINE, send(io, Message::Pong { nonce })).await {
            Ok(Ok(())) => (),
            Ok(Err(reason)) => return reason,
            Err(_) => return CloseReason::Timeout,
        }
        // Limit a hostile enrolled peer to a bounded response rate.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub(crate) async fn probe<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    nonce: u64,
) -> Result<(), CloseReason> {
    timeout(DEADLINE, async {
        send(io, Message::Ping { nonce }).await?;
        match read(io).await? {
            Message::Pong { nonce: n } if n == nonce => Ok(()),
            _ => Err(CloseReason::ProtocolError),
        }
    })
    .await
    .map_err(|_| CloseReason::Timeout)?
}

pub(crate) async fn monitor<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    mut nonce: u64,
) -> CloseReason {
    loop {
        tokio::time::sleep(PERIOD).await;
        nonce = nonce.wrapping_add(1);
        if let Err(reason) = probe(io, nonce).await {
            return reason;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_stale_reply_and_wrong_direction() {
        let (mut client, mut host) = tokio::io::duplex(128);
        send(&mut host, Message::Pong { nonce: 3 }).await.unwrap();
        assert_eq!(probe(&mut client, 4).await, Err(CloseReason::ProtocolError));
        let (mut client, mut host) = tokio::io::duplex(128);
        send(&mut client, Message::Pong { nonce: 5 }).await.unwrap();
        assert_eq!(respond(&mut host).await, CloseReason::ProtocolError);
    }
    #[tokio::test]
    async fn ping_round_trip_and_eof() {
        let (mut client, mut host) = tokio::io::duplex(128);
        let task = tokio::spawn(async move { respond(&mut host).await });
        probe(&mut client, 22).await.unwrap();
        probe(&mut client, 23).await.unwrap();
        drop(client);
        assert_eq!(task.await.unwrap(), CloseReason::Unavailable);
    }
}
