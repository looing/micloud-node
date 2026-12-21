use anyhow::{Result, bail, ensure};
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

const MAGIC: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
pub fn trusted(peer: IpAddr, ranges: &[IpNet]) -> bool {
    ranges.iter().any(|n| n.contains(&peer.to_canonical()))
}

pub async fn source<S: AsyncRead + Unpin>(
    reader: &mut S,
    peer: IpAddr,
    ranges: &[IpNet],
) -> Result<IpAddr> {
    ensure!(trusted(peer, ranges), "untrusted relay");
    let mut header = [0; 16];
    reader.read_exact(&mut header[..6]).await?;
    if &header[..6] == b"PROXY " {
        let mut line = Vec::new();
        while line.len() < 102 {
            let b = reader.read_u8().await?;
            line.push(b);
            if b == b'\n' {
                break;
            }
        }
        ensure!(line.ends_with(b"\r\n"), "invalid PROXY v1 line");
        let fields: Vec<_> = std::str::from_utf8(&line[..line.len() - 2])?
            .split(' ')
            .collect();
        ensure!(fields.len() == 5, "invalid PROXY v1 fields");
        let src = fields[1].parse::<IpAddr>()?;
        let dst = fields[2].parse::<IpAddr>()?;
        ensure!(
            src.is_ipv4() == dst.is_ipv4()
                && fields[0] == if src.is_ipv4() { "TCP4" } else { "TCP6" },
            "invalid PROXY family"
        );
        fields[3].parse::<u16>()?;
        fields[4].parse::<u16>()?;
        return Ok(src.to_canonical());
    }
    reader.read_exact(&mut header[6..]).await?;
    let len = u16::from_be_bytes([header[14], header[15]]) as usize;
    ensure!(len <= 512, "PROXY header too large");
    let mut buf = [0; 528];
    buf[..16].copy_from_slice(&header);
    reader.read_exact(&mut buf[16..16 + len]).await?;
    Ok(parse(&buf[..16 + len], false)?.0.ip().to_canonical())
}

pub fn parse(data: &[u8], udp: bool) -> Result<(SocketAddr, usize)> {
    ensure!(
        data.len() >= 16 && data.starts_with(MAGIC) && data[12] == 0x21,
        "expected PROXY v2"
    );
    let len = 16 + u16::from_be_bytes([data[14], data[15]]) as usize;
    ensure!(
        len <= data.len() && data[13] & 15 == if udp { 2 } else { 1 },
        "invalid transport"
    );
    let (ip, p) = match data[13] >> 4 {
        1 if len >= 28 => (IpAddr::from(<[u8; 4]>::try_from(&data[16..20])?), 24),
        2 if len >= 52 => (IpAddr::from(<[u8; 16]>::try_from(&data[16..32])?), 48),
        _ => bail!("invalid PROXY address"),
    };
    Ok((
        SocketAddr::new(ip, u16::from_be_bytes([data[p], data[p + 1]])),
        len,
    ))
}

pub fn encode(src: SocketAddr, dst: SocketAddr, udp: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(52);
    b.extend(MAGIC);
    b.push(0x21);
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(a), IpAddr::V4(d)) => {
            b.extend([if udp { 0x12 } else { 0x11 }, 0, 12]);
            b.extend(a.octets());
            b.extend(d.octets());
        }
        (a, d) => {
            let ipv6 = |ip| match ip {
                IpAddr::V4(v) => v.to_ipv6_mapped(),
                IpAddr::V6(v) => v,
            };
            b.extend([if udp { 0x22 } else { 0x21 }, 0, 36]);
            b.extend(ipv6(a).octets());
            b.extend(ipv6(d).octets());
        }
    }
    b.extend(src.port().to_be_bytes());
    b.extend(dst.port().to_be_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn trusted_only_and_preserve_payload() {
        let ranges = ["192.0.2.0/24".parse().unwrap()];
        let peer = "192.0.2.3".parse().unwrap();
        let mut v1 = &b"PROXY TCP4 198.51.100.42 127.0.0.1 54321 443\r\nhello"[..];
        assert!(
            source(&mut v1, "198.51.100.1".parse().unwrap(), &ranges)
                .await
                .is_err()
        );
        assert_eq!(
            source(&mut v1, peer, &ranges).await.unwrap().to_string(),
            "198.51.100.42"
        );
        assert_eq!(v1, b"hello");
        for addr in ["192.0.2.3:42", "[2001:db8::1]:54321"] {
            let src = addr.parse().unwrap();
            for udp in [false, true] {
                let mut data = encode(src, src, udp);
                assert!(parse(&data, !udp).is_err());
                for i in 0..data.len() {
                    assert!(parse(&data[..i], udp).is_err())
                }
                assert_eq!(parse(&data, udp).unwrap(), (src, data.len()));
                if !udp {
                    data.extend(b"TLS");
                    let mut packet = &data[..];
                    assert_eq!(source(&mut packet, peer, &ranges).await.unwrap(), src.ip());
                    assert_eq!(packet, b"TLS");
                }
            }
        }
    }
}
