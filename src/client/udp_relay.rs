//! Bounded, session-local UDP peers. No destination is read from packet bytes.
use super::relay::Registry;
use crate::{
    quic::QuicError,
    routes::lease_ended,
    stream::ReliableSession,
    udp::{
        RateWindow,
        wire::{HEADER, IDLE, Key, MAX, PEERS, RATE},
    },
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};
use tokio::{net::UdpSocket, sync::mpsc, time::Instant};

pub(super) async fn serve(session: &impl ReliableSession, registry: Registry) {
    let Some(channel) = session.datagrams() else {
        return std::future::pending().await;
    };
    let mut peers = HashMap::<Key, mpsc::Sender<Vec<u8>>>::new();
    let mut workers = FuturesUnordered::new();
    let mut rate = RateWindow::default();
    let mut replies = RateWindow::default();
    let (out, mut received) = mpsc::channel::<(Key, Vec<u8>)>(32);
    loop {
        tokio::select! {
            biased;
            Some(key)=workers.next(), if !workers.is_empty()=>{peers.remove(&key);}
            Some((key,body))=received.recv()=>{
                if !peers.contains_key(&key) || !replies.take(Instant::now(), RATE)
                    || registry.udp_target(key.request,key.port,Instant::now()).is_none() {continue;}
                if let Some(packet)=key.packet(&body) {let _=channel.send_datagram(packet);}
            }
            result=channel.recv_datagram()=>{
                let packet=match result{
                    Ok(p)=>p,
                    Err(QuicError::DatagramTimeout)=>continue,
                    Err(_)=>return,
                };
                if !rate.take(Instant::now(),RATE) {continue;}
                let Some((key,bytes))=Key::parse(&packet) else {continue;};
                let Some((local,expires,mut cancel))=registry.udp_target(key.request,key.port,Instant::now()) else {continue;};
                if !peers.contains_key(&key) {
                    if peers.len()>=PEERS {continue;}
                    let (tx,mut rx)=mpsc::channel::<Vec<u8>>(16);
                    peers.insert(key,tx);
                    let send=out.clone();
                    workers.push(async move {
                        let forward=async {
                            let bind_ip = if local.ip().is_loopback() {
                                Ipv4Addr::LOCALHOST
                            } else {
                                Ipv4Addr::UNSPECIFIED
                            };
                            let Ok(socket)=UdpSocket::bind((bind_ip,0)).await else {return;};
                            if socket.connect(local).await.is_err(){return;}
                            let mut buf=[0;MAX-HEADER+1];
                            let mut deadline=Instant::now()+IDLE;
                            loop {
                                tokio::select! {
                                    biased;
                                    _=tokio::time::sleep_until(deadline)=>return,
                                    data=rx.recv()=>{
                                        let Some(data)=data else {return;};
                                        if socket.send(&data).await.is_err(){return;}
                                        deadline=Instant::now()+IDLE;
                                    }
                                    result=socket.recv_from(&mut buf)=>{
                                        let Ok((size,source))=result else {return;};
                                        // A packet can be queued between bind and connect.
                                        if origin_reply_matches(source, local, size) {
                                            let _=send.try_send((key,buf[..size].to_vec()));
                                        }
                                    }
                                }
                            }
                        };
                        tokio::select!{biased; _=cancel.cancelled()=>{}, _=lease_ended(expires)=>{}, _=forward=>{}}
                        key
                    });
                }
                if let Some(tx)=peers.get(&key){let _=tx.try_send(bytes.to_vec());}
            }
        }
    }
}

fn origin_reply_matches(source: SocketAddr, local: SocketAddrV4, size: usize) -> bool {
    source == SocketAddr::V4(local) && size <= MAX - HEADER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_replies_from_the_registered_udp_origin_are_forwarded() {
        let local = SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 2), 30001);
        let other_ip = SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, 3), local.port());
        let other_port = SocketAddrV4::new(*local.ip(), 30002);
        assert!(origin_reply_matches(local.into(), local, MAX - HEADER));
        assert!(!origin_reply_matches(other_ip.into(), local, 1));
        assert!(!origin_reply_matches(other_port.into(), local, 1));
        assert!(!origin_reply_matches(local.into(), local, MAX - HEADER + 1));
    }
}
