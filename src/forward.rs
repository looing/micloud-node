//! L4 forwarding. Only the landing process authenticates and accounts for traffic.
use crate::proxy_protocol;
use anyhow::{Context, Result};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket, lookup_host},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};

#[derive(Deserialize, Clone, PartialEq)]
pub struct Forward {
    pub id: u32,
    pub listen: u16,
    pub host: String,
    pub port: u16,
    pub udp: bool,
    /// XHTTP/3 entries share the same public port with HTTP/1.1 and HTTP/2.
    #[serde(default)]
    pub dual: bool,
}

#[derive(Default)]
pub(crate) struct Forwards(HashMap<(u16, bool), Worker>);
struct Worker {
    rule: watch::Sender<Forward>,
    handle: JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl Forwards {
    pub(crate) fn retain_ids(&mut self, ids: &std::collections::HashSet<u32>) {
        self.0.retain(|_, worker| {
            ids.contains(&worker.rule.borrow().id) && !worker.handle.is_finished()
        });
    }

    pub async fn apply(&mut self, bind: IpAddr, rules: Vec<Forward>) -> Result<()> {
        enum Bound {
            Tcp(TcpListener),
            Udp(UdpSocket),
        }
        let mut prepared = HashMap::new();
        for rule in rules.into_iter().flat_map(|r| {
            let second = r.dual.then(|| Forward {
                udp: !r.udp,
                ..r.clone()
            });
            std::iter::once(r).chain(second)
        }) {
            let key = (rule.listen, rule.udp);
            let new = if self.0.contains_key(&key) {
                None
            } else if rule.udp {
                Some(Bound::Udp(UdpSocket::bind((bind, rule.listen)).await?))
            } else {
                Some(Bound::Tcp(TcpListener::bind((bind, rule.listen)).await?))
            };
            prepared.insert(key, (rule, new));
        }
        self.0.retain(|key, _| prepared.contains_key(key));
        for (key, (rule, new)) in prepared {
            if let Some(bound) = new {
                let (tx, rx) = watch::channel(rule);
                let handle = match bound {
                    Bound::Tcp(l) => tokio::spawn(tcp(l, rx)),
                    Bound::Udp(s) => tokio::spawn(udp(Arc::new(s), rx)),
                };
                self.0.insert(key, Worker { rule: tx, handle });
            } else if *self.0[&key].rule.borrow() != rule {
                self.0[&key].rule.send_replace(rule);
            }
        }
        Ok(())
    }
}
async fn tcp(listener: TcpListener, mut rx: watch::Receiver<Forward>) {
    let mut tasks = JoinSet::new();
    let mut stats = crate::logging::node(rx.borrow().id, "forward_tcp");
    loop {
        tokio::select! {
            biased;
            changed=rx.changed()=>{if changed.is_err(){return} tasks.abort_all();stats=crate::logging::node(rx.borrow().id,"forward_tcp");}
            _=tasks.join_next(),if !tasks.is_empty()=>{}
            incoming=listener.accept()=>{
                let Ok((mut source,peer))=incoming else {stats.event(crate::logging::Event::Accept);sleep(Duration::from_millis(200)).await;continue};
                let rule=rx.borrow().clone();
                tasks.spawn(stats.clone().observe(async move{
                    let mut remote=timeout(Duration::from_secs(10),TcpStream::connect((rule.host.as_str(),rule.port))).await
                        .context(crate::logging::Event::ConnectTimeout)?.context(crate::logging::Event::Connect)?;
                    let header=proxy_protocol::encode(peer,source.local_addr()?,false);
                    remote.write_all(&header).await?;
                    copy_bidirectional(&mut source,&mut remote).await?;
                    Ok::<(),anyhow::Error>(())
                }));
            }
        }
    }
}

async fn udp(listener: Arc<UdpSocket>, mut rx: watch::Receiver<Forward>) {
    let mut stats = crate::logging::node(rx.borrow().id, "forward_udp");
    let mut peers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0; 65535];
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed=rx.changed()=>{
                if changed.is_err(){return}
                peers.clear();tasks=JoinSet::new();stats=crate::logging::node(rx.borrow().id,"forward_udp");
            }
            result=tasks.join_next(),if !tasks.is_empty()=>{
                if let Some(Ok(peer))=result{peers.remove(&peer);}
            }
            packet=listener.recv_from(&mut buf)=>{
                let Ok((len,peer))=packet else {stats.event(crate::logging::Event::Accept);sleep(Duration::from_millis(100)).await;continue};
                if !peers.contains_key(&peer) && peers.len()>=4096 {continue}
                let tx=peers.entry(peer).or_insert_with(||{
                    let (tx,packets)=mpsc::channel(8);
                    let rule=rx.borrow().clone();let socket=listener.clone();let stats=stats.clone();
                    tasks.spawn(async move{
                        stats.result(&association(socket,peer,rule,packets).await);
                        peer
                    });
                    tx
                });
                let _=tx.try_send(buf[..len].to_vec());
            }
        }
    }
}

async fn association(
    listener: Arc<UdpSocket>,
    peer: SocketAddr,
    rule: Forward,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    let target = timeout(
        Duration::from_secs(10),
        lookup_host((rule.host.as_str(), rule.port)),
    )
    .await
    .context(crate::logging::Event::Dns)?
    .context(crate::logging::Event::Dns)?
    .next()
    .ok_or_else(|| anyhow::anyhow!("unresolved target"))?;
    let remote = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    remote.connect(target).await?;
    let mut packet = proxy_protocol::encode(peer, listener.local_addr()?, true);
    let header = packet.len();
    let mut response = vec![0; 65535];
    loop {
        tokio::select! {
            data=packets.recv()=>{
                let Some(data)=data else{break};
                packet.truncate(header);packet.extend_from_slice(&data);remote.send(&packet).await?;
            }
            result=remote.recv(&mut response)=>{let n=result?;listener.send_to(&response[..n],peer).await?;}
            _=sleep(Duration::from_secs(60))=>break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[tokio::test]
    async fn both_transports_and_target_update() {
        timeout(Duration::from_secs(5), async {
            let ip: IpAddr = "127.0.0.1".parse().unwrap();
            let mut f = Forwards::default();
            // A free UDP port may be reserved for TCP on Windows (and vice versa).
            async fn pair(ip: IpAddr) -> (TcpListener, UdpSocket) {
                for _ in 0..32 {
                    // The OS allocator can return a contiguous excluded UDP range.
                    let port = rand::random_range(12000u16..49000);
                    let Ok(tcp) = TcpListener::bind((ip, port)).await else {
                        continue;
                    };
                    if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                        return (tcp, udp);
                    }
                }
                panic!("no shared TCP/UDP test port")
            }
            let (stream, udp) = pair(ip).await;
            let listen = pair(ip).await.0.local_addr().unwrap().port();
            let mut rule = Forward {
                id: 11,
                listen,
                host: ip.to_string(),
                port: udp.local_addr().unwrap().port(),
                udp: true,
                dual: true,
            };
            f.apply(ip, vec![rule.clone()]).await.unwrap();
            assert!(f.0.contains_key(&(listen, false)) && f.0.contains_key(&(listen, true)));

            let _source = TcpStream::connect((ip, listen)).await.unwrap();
            let _accepted = stream.accept().await.unwrap();
            let client = UdpSocket::bind((ip, 0)).await.unwrap();
            for _ in 0..2 {
                client.send_to(b"ping", (ip, listen)).await.unwrap();
                let mut buf = [0; 100];
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                let (source, off) = proxy_protocol::parse(&buf[..n], true).unwrap();
                assert_eq!(source, client.local_addr().unwrap());
                assert_eq!(&buf[off..n], b"ping");
                udp.send_to(b"pong", peer).await.unwrap();
                let n = client.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"pong");
            }
            rule.udp = false;
            rule.dual = false;
            for _ in 0..2 {
                let target = TcpListener::bind((ip, 0)).await.unwrap();
                rule.port = target.local_addr().unwrap().port();
                f.apply(ip, vec![rule.clone()]).await.unwrap();
                assert!(!f.0.contains_key(&(listen, true)));
                let mut source = TcpStream::connect((ip, listen)).await.unwrap();
                source.write_all(b"ping").await.unwrap();
                let (mut remote, _) = target.accept().await.unwrap();
                let mut buf = [0; 32];
                remote.read_exact(&mut buf).await.unwrap();
                assert_eq!(
                    proxy_protocol::parse(&buf, false).unwrap(),
                    (source.local_addr().unwrap(), 28)
                );
                assert_eq!(&buf[28..], b"ping");
            }
        })
        .await
        .unwrap();
    }
}
