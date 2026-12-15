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
use std::{collections::HashMap, net::Ipv4Addr};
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
                            let Ok(socket)=UdpSocket::bind((Ipv4Addr::LOCALHOST,0)).await else {return;};
                            if socket.connect((Ipv4Addr::LOCALHOST,local.get())).await.is_err(){return;}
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
                                    result=socket.recv(&mut buf)=>{
                                        let Ok(size)=result else {return;};
                                        if size<=MAX-HEADER {let _=send.try_send((key,buf[..size].to_vec()));}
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
