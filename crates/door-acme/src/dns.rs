//! DNS-01 support: TXT records through the Cloudflare API, and checking that the zone's
//! authoritative name servers answer with them before the CA is told to look.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::json;

use crate::AcmeError;
use crate::names::normalize;

const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
const DOH_URL: &str = "https://cloudflare-dns.com/dns-query";
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Cloudflare DNS for DNS-01 challenges. Needs a token with Zone:Read and DNS:Edit.
pub struct CloudflareDns {
    token: String,
    client: reqwest::Client,
    base_url: String,
    doh_url: String,
    zones: Mutex<HashMap<String, Zone>>,
}

impl std::fmt::Debug for CloudflareDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareDns")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Zone {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) name_servers: Vec<String>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<Message>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

impl CloudflareDns {
    pub fn new(api_token: String) -> CloudflareDns {
        CloudflareDns::with_base_url(api_token, CLOUDFLARE_API.to_string())
    }

    /// Points the client at another API root (a mock server in tests).
    pub fn with_base_url(api_token: String, base_url: String) -> CloudflareDns {
        CloudflareDns {
            token: api_token,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
            base_url: base_url.trim_end_matches('/').to_string(),
            doh_url: DOH_URL.to_string(),
            zones: Mutex::new(HashMap::new()),
        }
    }

    /// The id of the zone holding `name`: the longest zone name that is a suffix of it.
    pub async fn zone_id(&self, name: &str) -> Result<String, AcmeError> {
        Ok(self.zone(name).await?.id)
    }

    /// Creates a TXT record and returns its id.
    pub async fn put_txt(&self, fqdn: &str, value: &str) -> Result<String, AcmeError> {
        let zone = self.zone(fqdn).await?;
        self.put_txt_in(&zone.id, fqdn, value).await
    }

    pub async fn delete_record(&self, zone_id: &str, record_id: &str) -> Result<(), AcmeError> {
        let url = format!("{}/zones/{zone_id}/dns_records/{record_id}", self.base_url);
        let rsp = self
            .client
            .delete(url)
            .bearer_auth(&self.token)
            .send()
            .await?;
        let _: serde_json::Value = unwrap_envelope(rsp).await?;
        Ok(())
    }

    pub(crate) async fn put_txt_in(
        &self,
        zone_id: &str,
        fqdn: &str,
        value: &str,
    ) -> Result<String, AcmeError> {
        let url = format!("{}/zones/{zone_id}/dns_records", self.base_url);
        let body = json!({
            "type": "TXT",
            "name": normalize(fqdn),
            "content": format!("\"{value}\""),
            "ttl": 60,
        });
        let rsp = self
            .client
            .post(url)
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?;
        let created: Created = unwrap_envelope(rsp).await?;
        Ok(created.id)
    }

    pub(crate) async fn zone(&self, name: &str) -> Result<Zone, AcmeError> {
        let name = normalize(name);
        let labels: Vec<&str> = name.split('.').collect();
        // Longest suffix first, never a bare TLD.
        for start in 0..labels.len().saturating_sub(1) {
            let candidate = labels.get(start..).unwrap_or_default().join(".");
            if let Some(zone) = self.cached(&candidate) {
                return Ok(zone);
            }
            let url = format!("{}/zones", self.base_url);
            let rsp = self
                .client
                .get(url)
                .bearer_auth(&self.token)
                .query(&[("name", candidate.as_str())])
                .send()
                .await?;
            let zones: Vec<Zone> = unwrap_envelope(rsp).await?;
            if let Some(zone) = zones.into_iter().find(|z| normalize(&z.name) == candidate) {
                self.zones
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(candidate, zone.clone());
                return Ok(zone);
            }
        }
        Err(AcmeError::Cloudflare(format!(
            "no zone in this account holds {name}"
        )))
    }

    fn cached(&self, name: &str) -> Option<Zone> {
        self.zones
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(name)
            .cloned()
    }

    /// True when every authoritative name server of `zone` answers `fqdn` with a TXT record
    /// equal to `value`. When none of them can be reached over UDP (outbound port 53 blocked),
    /// falls back to Cloudflare's DNS-over-HTTPS resolver.
    pub(crate) async fn txt_visible(
        &self,
        zone: &Zone,
        fqdn: &str,
        value: &str,
    ) -> Result<bool, AcmeError> {
        let mut reached = 0usize;
        for ns in &zone.name_servers {
            let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((ns.as_str(), 53)).await {
                Ok(addrs) => addrs.collect(),
                Err(err) => {
                    tracing::debug!(ns, error = %err, "name server lookup failed");
                    continue;
                }
            };
            let mut answered = None;
            for addr in addrs {
                match query_txt(addr, fqdn).await {
                    Ok(values) => {
                        answered = Some(values);
                        break;
                    }
                    Err(err) => tracing::debug!(ns, %addr, error = %err, "TXT query failed"),
                }
            }
            if let Some(values) = answered {
                reached += 1;
                if !values.iter().any(|v| v == value) {
                    return Ok(false);
                }
            }
        }
        if reached > 0 {
            return Ok(true);
        }
        self.doh_visible(fqdn, value).await
    }

    async fn doh_visible(&self, fqdn: &str, value: &str) -> Result<bool, AcmeError> {
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            data: String,
        }
        #[derive(Deserialize)]
        struct Doh {
            #[serde(rename = "Answer", default)]
            answer: Vec<Answer>,
        }
        let rsp = self
            .client
            .get(&self.doh_url)
            .header("accept", "application/dns-json")
            .query(&[("name", fqdn), ("type", "TXT")])
            .send()
            .await?
            .error_for_status()?;
        let doh: Doh = rsp.json().await?;
        Ok(doh.answer.iter().any(|a| {
            a.data.trim_matches('"') == value
                || a.data.replace("\" \"", "").trim_matches('"') == value
        }))
    }
}

async fn unwrap_envelope<T: serde::de::DeserializeOwned>(
    rsp: reqwest::Response,
) -> Result<T, AcmeError> {
    let status = rsp.status();
    let envelope: Envelope<T> = rsp
        .json()
        .await
        .map_err(|e| AcmeError::Cloudflare(format!("HTTP {status}: unreadable response: {e}")))?;
    if !status.is_success() || !envelope.success {
        let detail: Vec<String> = envelope
            .errors
            .iter()
            .map(|m| format!("{} {}", m.code, m.message))
            .collect();
        return Err(AcmeError::Cloudflare(format!(
            "HTTP {status}: {}",
            detail.join("; ")
        )));
    }
    envelope
        .result
        .ok_or_else(|| AcmeError::Cloudflare(format!("HTTP {status}: response has no result")))
}

/// One non-recursive TXT query over UDP.
pub(crate) async fn query_txt(server: SocketAddr, name: &str) -> Result<Vec<String>, AcmeError> {
    let mut id = [0u8; 2];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| AcmeError::Crypto)?;
    let id = u16::from_be_bytes(id);
    let query = build_txt_query(id, name).ok_or_else(|| AcmeError::Name(name.to_string()))?;
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| AcmeError::Dns(e.to_string()))?;
    socket
        .connect(server)
        .await
        .map_err(|e| AcmeError::Dns(e.to_string()))?;
    socket
        .send(&query)
        .await
        .map_err(|e| AcmeError::Dns(e.to_string()))?;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
    loop {
        let n = tokio::time::timeout_at(deadline, socket.recv(&mut buf))
            .await
            .map_err(|_| AcmeError::Timeout(format!("DNS query to {server}")))?
            .map_err(|e| AcmeError::Dns(e.to_string()))?;
        // Stray or spoofed datagrams with the wrong id are ignored.
        if let Some(answers) = parse_txt_response(id, buf.get(..n).unwrap_or_default()) {
            return answers;
        }
    }
}

pub(crate) fn build_txt_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut msg = Vec::with_capacity(18 + name.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0, 0]); // standard query, recursion not desired
    msg.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in normalize(name).split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..=63).contains(l))?;
        msg.push(len);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&[0, 16, 0, 1]); // TXT, IN
    Some(msg)
}

/// `None` when the datagram is not the answer to query `id`. Otherwise the TXT strings found
/// (empty for NXDOMAIN or no data), or an error for a server failure or a truncated answer.
pub(crate) fn parse_txt_response(id: u16, msg: &[u8]) -> Option<Result<Vec<String>, AcmeError>> {
    let header: [u8; 12] = msg.get(..12)?.try_into().ok()?;
    let [id_hi, id_lo, flags, rflags, qd_hi, qd_lo, an_hi, an_lo, ..] = header;
    if u16::from_be_bytes([id_hi, id_lo]) != id || flags & 0x80 == 0 {
        return None;
    }
    if flags & 0x02 != 0 {
        return Some(Err(AcmeError::Dns("truncated answer".into())));
    }
    let rcode = rflags & 0x0f;
    if rcode == 3 {
        return Some(Ok(Vec::new()));
    }
    if rcode != 0 {
        return Some(Err(AcmeError::Dns(format!(
            "server answered rcode {rcode}"
        ))));
    }
    Some(
        parse_sections(
            msg,
            u16::from_be_bytes([qd_hi, qd_lo]),
            u16::from_be_bytes([an_hi, an_lo]),
        )
        .ok_or_else(|| AcmeError::Dns("malformed answer".into())),
    )
}

fn parse_sections(msg: &[u8], qdcount: u16, ancount: u16) -> Option<Vec<String>> {
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_name(msg, pos)?.checked_add(4)?;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        let p = skip_name(msg, pos)?;
        let start = p.checked_add(10)?;
        let fixed: [u8; 10] = msg.get(p..start)?.try_into().ok()?;
        let [t_hi, t_lo, _, _, _, _, _, _, len_hi, len_lo] = fixed;
        let end = start.checked_add(usize::from(u16::from_be_bytes([len_hi, len_lo])))?;
        let rdata = msg.get(start..end)?;
        if u16::from_be_bytes([t_hi, t_lo]) == 16 {
            let mut text = Vec::new();
            let mut rest = rdata;
            while let Some((&len, tail)) = rest.split_first() {
                let chunk = tail.get(..usize::from(len))?;
                text.extend_from_slice(chunk);
                rest = tail.get(usize::from(len)..)?;
            }
            out.push(String::from_utf8_lossy(&text).into_owned());
        }
        pos = end;
    }
    Some(out)
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)?;
        if len & 0xc0 == 0xc0 {
            msg.get(pos.checked_add(1)?)?;
            return pos.checked_add(2);
        }
        if len == 0 {
            return pos.checked_add(1);
        }
        pos = pos.checked_add(1 + usize::from(len))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use std::sync::Arc;

    fn answer(query: &[u8], texts: &[&[&str]]) -> Vec<u8> {
        let mut msg = query.to_vec();
        msg[2] = 0x84; // response, authoritative
        msg[7] = texts.len() as u8;
        for strings in texts {
            msg.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
            let rdata: Vec<u8> = strings
                .iter()
                .flat_map(|s| std::iter::once(s.len() as u8).chain(s.bytes()))
                .collect();
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(&rdata);
        }
        msg
    }

    #[test]
    fn wire_format() {
        let q = build_txt_query(0x1234, "_acme-challenge.Example.com.").unwrap();
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(&q[12..17], b"\x0f_acm");
        assert!(build_txt_query(1, "a..b").is_none());

        let rsp = answer(&q, &[&["abc"], &["de", "f"]]);
        assert_eq!(
            parse_txt_response(0x1234, &rsp).unwrap().unwrap(),
            vec!["abc", "def"]
        );
        assert!(parse_txt_response(0x9999, &rsp).is_none(), "wrong id");
        assert!(
            parse_txt_response(0x1234, &q).is_none(),
            "a query, not a response"
        );

        let mut nx = answer(&q, &[]);
        nx[3] = 3;
        assert!(parse_txt_response(0x1234, &nx).unwrap().unwrap().is_empty());

        // Every truncation of a good answer is rejected or ignored, never a panic.
        for n in 0..rsp.len() {
            if let Some(Ok(v)) = parse_txt_response(0x1234, &rsp[..n]) {
                assert!(v.len() < 2);
            }
        }
    }

    #[tokio::test]
    async fn udp_query_against_local_server() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let rsp = answer(&buf[..n], &[&["token-value"]]);
            server.send_to(&rsp, from).await.unwrap();
        });
        let got = query_txt(addr, "_acme-challenge.example.com")
            .await
            .unwrap();
        assert_eq!(got, vec!["token-value"]);
    }

    #[derive(Default)]
    struct Mock {
        created: Mutex<Vec<(String, serde_json::Value)>>,
        deleted: Mutex<Vec<(String, String)>>,
    }

    fn authorized(headers: &HeaderMap) -> bool {
        headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer test-token")
    }

    async fn mock_server() -> (String, Arc<Mock>) {
        let mock = Arc::new(Mock::default());
        let app = Router::new()
            .route(
                "/zones",
                get(|headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                    if !authorized(&headers) {
                        return (StatusCode::FORBIDDEN, Json(json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}], "result": null})));
                    }
                    let zones = ["example.com", "deep.example.com", "example.org"];
                    let result: Vec<_> = zones
                        .iter()
                        .filter(|z| q.get("name").map(String::as_str) == Some(**z))
                        .map(|z| json!({"id": format!("id-{z}"), "name": z, "name_servers": ["ns1.example.net"]}))
                        .collect();
                    (StatusCode::OK, Json(json!({"success": true, "errors": [], "result": result})))
                }),
            )
            .route(
                "/zones/{zone}/dns_records",
                post(
                    |State(mock): State<Arc<Mock>>, Path(zone): Path<String>, headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        assert!(authorized(&headers));
                        let mut created = mock.created.lock().unwrap();
                        created.push((zone, body));
                        Json(json!({"success": true, "errors": [], "result": {"id": format!("rec-{}", created.len())}}))
                    },
                ),
            )
            .route(
                "/zones/{zone}/dns_records/{record}",
                delete(
                    |State(mock): State<Arc<Mock>>, Path((zone, record)): Path<(String, String)>, headers: HeaderMap| async move {
                        assert!(authorized(&headers));
                        mock.deleted.lock().unwrap().push((zone, record.clone()));
                        Json(json!({"success": true, "errors": [], "result": {"id": record}}))
                    },
                ),
            )
            .with_state(Arc::clone(&mock));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/"), mock)
    }

    #[tokio::test]
    async fn cloudflare_against_mock() {
        let (base, mock) = mock_server().await;
        let dns = CloudflareDns::with_base_url("test-token".into(), base.clone());

        assert_eq!(
            dns.zone_id("_acme-challenge.www.example.com")
                .await
                .unwrap(),
            "id-example.com"
        );
        assert_eq!(
            dns.zone_id("_acme-challenge.a.deep.example.com.")
                .await
                .unwrap(),
            "id-deep.example.com"
        );
        assert_eq!(dns.zone_id("Example.ORG").await.unwrap(), "id-example.org");
        assert!(matches!(
            dns.zone_id("example.net").await,
            Err(AcmeError::Cloudflare(_))
        ));

        let id = dns
            .put_txt("_acme-challenge.www.example.com", "value-1")
            .await
            .unwrap();
        assert_eq!(id, "rec-1");
        {
            let created = mock.created.lock().unwrap();
            let (zone, body) = &created[0];
            assert_eq!(zone, "id-example.com");
            assert_eq!(body["type"], "TXT");
            assert_eq!(body["name"], "_acme-challenge.www.example.com");
            assert_eq!(body["content"], "\"value-1\"");
        }
        dns.delete_record("id-example.com", &id).await.unwrap();
        assert_eq!(
            mock.deleted.lock().unwrap().as_slice(),
            &[("id-example.com".to_string(), "rec-1".to_string())]
        );

        let wrong = CloudflareDns::with_base_url("wrong".into(), base);
        let err = wrong.zone_id("example.com").await.unwrap_err().to_string();
        assert!(err.contains("Authentication error"), "{err}");
        assert!(
            !err.contains("wrong"),
            "token must not appear in errors: {err}"
        );
    }
}
