//! Wire contract of the original v2 machine handlers, without a second Gateway.
use micloud_node::{
    machine::{Machine, MachineApi, Snapshot},
    policy::User,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};

const SECRET: &str = "test-machine-token";
const NODES: &str = "POST /api/v2/server/machine/nodes?machine_id=7";
const CONFIG: &str = "GET /api/v2/server/config?machine_id=7&node_id=1";
const USERS: &str = "GET /api/v2/server/user?machine_id=7&node_id=1";
const REPORT: &str = "POST /api/v2/server/report?machine_id=7";
type Step = (&'static str, u16, Value);

async fn gateway(steps: Vec<Step>) -> (Machine, JoinHandle<()>) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let machine = Machine::with_api(
        7,
        &format!("http://{}", socket.local_addr().unwrap()),
        SECRET.into(),
        MachineApi::Legacy,
    )
    .unwrap();
    let task = tokio::spawn(async move {
        for (expected, status, value) in steps {
            let (stream, _) = socket.accept().await.unwrap();
            let mut req = BufReader::new(stream);
            let mut line = String::new();
            req.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), format!("{expected} HTTP/1.1"));
            let mut len = None;
            loop {
                line.clear();
                assert!(req.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                assert!(!line.contains(SECRET));
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    len = Some(n.trim().parse::<usize>().unwrap());
                }
            }
            let mut data = vec![0; len.unwrap()];
            req.read_exact(&mut data).await.unwrap();
            let body: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(body["machine_id"], 7);
            assert_eq!(body["token"], SECRET);
            if expected == REPORT {
                assert_eq!(body["billing_batch"], "stable");
                assert_eq!(body["traffic"]["1"], json!([7, 13]));
                assert_eq!(body["node_id"], 1);
            }
            let reply = format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{value}"
            );
            req.get_mut().write_all(reply.as_bytes()).await.unwrap();
        }
    });
    (machine, task)
}

fn roster() -> Value {
    json!({"users":[{"id":1,"uuid":"1532fe3a-2336-48dc-a6ab-9753dde8f28c","group_ids":[4],"speed_limit":2.5,"device_limit":3}]})
}
fn pair(second: Value) -> Vec<Step> {
    vec![
        (
            NODES,
            200,
            json!({"nodes":[{"id":1,"type":"vless"},{"id":2,"type":"anytls"}],"relays":null}),
        ),
        (
            CONFIG,
            200,
            json!({"protocol":"vless","config_revision":7,"server_port":443,"tls":2,"flow":"xtls-rprx-vision","network":"tcp"}),
        ),
        (USERS, 200, roster()),
        (
            "GET /api/v2/server/config?machine_id=7&node_id=2",
            200,
            json!({"protocol":"anytls","server_port":8443,"custom_route_rules":[]}),
        ),
        (
            "GET /api/v2/server/user?machine_id=7&node_id=2",
            200,
            second,
        ),
    ]
}

async fn fetch(steps: Vec<Step>) -> anyhow::Result<Snapshot> {
    let (m, server) = gateway(steps).await;
    let result = m.snapshot().await;
    server.await.unwrap();
    result
}

#[test]
fn native_permissions_remain_required_and_modes_are_explicit() {
    assert_eq!(MachineApi::default(), MachineApi::Snapshot);
    assert_eq!("legacy".parse::<MachineApi>().unwrap(), MachineApi::Legacy);
    assert!("auto".parse::<MachineApi>().is_err());
    assert!(serde_json::from_value::<User>(roster()["users"][0].clone()).is_err());
}

#[tokio::test]
async fn compatible_rosters_share_only_exactly_matching_permissions() {
    let s = fetch(pair(roster())).await.unwrap();
    assert_eq!(s.nodes.len(), 2);
    assert!(s.forwards.is_empty());
    assert_eq!(s.nodes[0].config.config_revision, 7);
    assert_eq!(s.nodes[0].config.flow, "xtls-rprx-vision");
    assert_eq!(s.nodes[1].config.protocol, "anytls");
    assert_eq!(s.users.len(), 1);
    let u = &s.users[&1][0];
    assert_eq!(
        (u.blocked_services, u.device_limit, u.speed_limit),
        (0, 3, 2.5)
    );
    assert_eq!(u.group_ids, [4]);
    let mut other = roster();
    other["users"][0]["blocked_services"] = json!(3);
    let s = fetch(pair(other)).await.unwrap();
    assert_eq!(s.users.len(), 2);
    assert_eq!(s.users[&2][0].blocked_services, 3);
    let s = fetch(pair(json!({"users":[]}))).await.unwrap();
    assert!(s.users[&2].is_empty());
    assert!(
        fetch(vec![(NODES, 200, json!({"nodes":[]}))])
            .await
            .unwrap()
            .nodes
            .is_empty()
    );
}

#[tokio::test]
async fn never_publish_partial_or_silently_weakened_configuration() {
    let mut denied = pair(json!({}));
    denied[4].1 = 403;
    let err = fetch(denied).await.err().unwrap();
    assert_eq!(
        err.downcast_ref::<reqwest::Error>()
            .unwrap()
            .status()
            .unwrap(),
        403
    );
    assert!(!format!("{err:#}").contains(SECRET));
    assert!(fetch(pair(json!({}))).await.is_err());
    for invalid in [
        json!({"protocol":"vmess","server_port":443}),
        json!({"protocol":"vless","server_port":443,"custom_outbounds":[{}]}),
        json!({"protocol":"vless","server_port":443,"custom_route_rules":{"action":"reject"}}),
    ] {
        assert!(
            fetch(vec![pair(roster()).remove(0), (CONFIG, 200, invalid)])
                .await
                .is_err()
        );
    }
    assert!(
        fetch(vec![(
            NODES,
            200,
            json!({"nodes":[{"id":1,"type":"vless"},{"id":1,"type":"vless"}]})
        )])
        .await
        .is_err()
    );
}

#[tokio::test]
async fn billing_requires_positive_ack_and_retries_without_mutating_payload() {
    let (m, server) = gateway(vec![
        (REPORT, 503, json!({})),
        (REPORT, 200, json!({"data":false})),
        (REPORT, 200, json!({"data":true})),
    ])
    .await;
    let report =
        json!({"node_id":1,"machine_id":7,"billing_batch":"stable","traffic":{"1":[7,13]}});
    assert!(m.report(&report).await.is_err());
    assert!(m.report(&report).await.is_err());
    m.report(&report).await.unwrap();
    assert!(report.get("token").is_none());
    server.await.unwrap();
}

#[tokio::test]
async fn preflight_validates_both_protocols_without_claiming_live_ports() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use micloud_node::runtime::Runtime;
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut steps = pair(roster());
    let ip = "127.0.0.1";
    let live = TcpListener::bind((ip, 0)).await.unwrap();
    let other = TcpListener::bind((ip, 0)).await.unwrap();
    let k = StaticSecret::from([7; 32]);
    steps[1].2["server_port"] = json!(live.local_addr().unwrap().port());
    steps[1].2["tls_settings"] = json!({
        "server_name":"localhost", "short_id":"01020304",
        "private_key":URL_SAFE_NO_PAD.encode(k.as_bytes()),
        "public_key":URL_SAFE_NO_PAD.encode(PublicKey::from(&k).as_bytes())
    });
    steps[3].2["server_port"] = json!(other.local_addr().unwrap().port());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    steps[3].2["cert_config"] = json!({
        "cert_mode":"content", "cert_content":cert.cert.pem(),
        "key_content":cert.key_pair.serialize_pem()
    });
    let mut rt = Runtime::new(ip.parse().unwrap(), vec![]).unwrap();
    rt.check(fetch(steps.clone()).await.unwrap()).unwrap();
    assert!(rt.ids().is_empty());
    assert!(rt.apply(fetch(steps.clone()).await.unwrap()).await.is_err());
    steps[3].2["cert_config"]["key_content"] = json!("");
    assert!(rt.check(fetch(steps.clone()).await.unwrap()).is_err());
    steps[1].2["tls_settings"]["public_key"] = json!("mismatch");
    let err = rt.check(fetch(steps).await.unwrap()).unwrap_err();
    assert!(format!("{err:#}").contains("mismatched REALITY keys"));
}

#[tokio::test]
async fn config_denied_is_local_but_inventory_denied_is_global() {
    let (m, task) = gateway(vec![
        (NODES, 200, json!({"nodes":[{"id":1,"type":"vless"}]})),
        (CONFIG, 403, json!({})),
        (NODES, 401, json!({})),
    ])
    .await;
    let (snapshot, errors) = m.refresh().await.unwrap();
    assert!(snapshot.nodes.is_empty());
    assert_eq!(errors.get(&1), Some(&"denied"));
    assert!(m.refresh().await.is_err());
    task.await.unwrap();
}
