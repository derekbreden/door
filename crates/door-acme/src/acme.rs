//! Issuing and renewing certificates from an ACME CA (Let's Encrypt).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, HttpClient,
    Identifier, Key, NewOrder, OrderStatus, RetryPolicy,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::OnceCell;

use crate::AcmeError;
use crate::account::{self, AccountKey};
use crate::certs::{CertInfo, Certs};
use crate::dns::CloudflareDns;
use crate::names;

pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

const VALIDATION_TIMEOUT: Duration = Duration::from_secs(180);
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(600);
const PROPAGATION_POLL: Duration = Duration::from_secs(5);
const RENEWAL_TICK: Duration = Duration::from_secs(10 * 60);
const STORE_REFRESH: Duration = Duration::from_secs(4 * 3600);
const MIN_BACKOFF: Duration = Duration::from_secs(15 * 60);
const MAX_BACKOFF: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Debug)]
pub struct AcmeOptions {
    pub directory_url: String,
    /// An email address; `mailto:` is added when missing.
    pub contact: Option<String>,
    pub renew_before: Duration,
}

impl Default for AcmeOptions {
    fn default() -> Self {
        AcmeOptions {
            directory_url: LETS_ENCRYPT_PRODUCTION.to_string(),
            contact: None,
            renew_before: Duration::from_secs(30 * 86_400),
        }
    }
}

/// The ACME client shared by every machine: one account, kept in the shared store.
pub struct Acme {
    certs: Arc<Certs>,
    options: AcmeOptions,
    key: AccountKey,
    thumbprint: String,
    http: reqwest::Client,
    /// Registered on first use, so a machine starts (and answers HTTP-01) even when the CA is
    /// unreachable at boot.
    account: OnceCell<Account>,
}

impl std::fmt::Debug for Acme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acme")
            .field("directory_url", &self.options.directory_url)
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl Acme {
    /// Loads the shared account key from the store, creating it if this is the first machine.
    /// Needs `certs` to have a store and a share key. Makes no request to the CA.
    pub async fn start(certs: Arc<Certs>, options: AcmeOptions) -> Result<Arc<Acme>, AcmeError> {
        let (store, share_key) = certs.store().ok_or_else(|| {
            AcmeError::Config(
                "ACME needs the shared store and share key so machines agree on one account".into(),
            )
        })?;
        let (key, _created) = account::load_or_create(store, share_key).await?;
        let thumbprint = key.thumbprint()?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(AcmeError::from)?;
        Ok(Arc::new(Acme {
            certs,
            options,
            key,
            thumbprint,
            http,
            account: OnceCell::new(),
        }))
    }

    /// Body to return for `GET /.well-known/acme-challenge/{token}`; `None` when the token is
    /// malformed. Any machine can answer any token because they share the account key.
    pub fn http01_response(&self, token: &str) -> Option<String> {
        let valid = !token.is_empty()
            && token.len() <= 256
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        valid.then(|| format!("{token}.{}", self.thumbprint))
    }

    /// RFC 7638 thumbprint of the shared account key.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    pub fn certs(&self) -> &Arc<Certs> {
        &self.certs
    }

    /// Issues one certificate for these names over HTTP-01 and installs it. The names must
    /// already resolve to these machines, which must route `/.well-known/acme-challenge/` to
    /// [`Acme::http01_response`].
    pub async fn issue_http01(&self, names: &[String]) -> Result<CertInfo, AcmeError> {
        let names = names::validate(names, false)?;
        let account = self.account().await?;
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(AcmeError::Http(format!(
                            "authorization for {} is {other:?}",
                            authz.identifier()
                        )));
                    }
                }
                let mut challenge = authz
                    .challenge(ChallengeType::Http01)
                    .ok_or_else(|| AcmeError::Http("CA offered no http-01 challenge".into()))?;
                challenge.set_ready().await?;
            }
        }
        self.finish(order, &names).await
    }

    /// Issues over DNS-01 through the Cloudflare API (wildcards allowed) and installs it. Used
    /// before a hostname points at these machines. TXT records are always removed afterwards.
    pub async fn issue_dns01(
        &self,
        names: &[String],
        dns: &CloudflareDns,
    ) -> Result<CertInfo, AcmeError> {
        let names = names::validate(names, true)?;
        let account = self.account().await?;
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        // A wildcard and its apex each get an authorization for the same `_acme-challenge`
        // name; both TXT values are published side by side.
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

        let mut wanted: Vec<(String, String)> = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(AcmeError::Http(format!(
                            "authorization for {} is {other:?}",
                            authz.identifier()
                        )));
                    }
                }
                let challenge = authz
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| AcmeError::Http("CA offered no dns-01 challenge".into()))?;
                let Identifier::Dns(domain) = &challenge.identifier().identifier else {
                    return Err(AcmeError::Http("dns-01 for a non-DNS identifier".into()));
                };
                wanted.push((
                    format!("_acme-challenge.{domain}"),
                    challenge.key_authorization().dns_value(),
                ));
            }
        }

        let mut created: Vec<(String, String)> = Vec::new();
        let result = async {
            let mut checks = Vec::new();
            for (fqdn, value) in &wanted {
                let zone = dns.zone(fqdn).await?;
                let id = dns.put_txt_in(&zone.id, fqdn, value).await?;
                created.push((zone.id.clone(), id));
                checks.push((zone, fqdn.clone(), value.clone()));
            }
            wait_visible(dns, &checks).await?;

            let mut authorizations = order.authorizations();
            while let Some(authz) = authorizations.next().await {
                let mut authz = authz?;
                if authz.status != AuthorizationStatus::Pending {
                    continue;
                }
                if let Some(mut challenge) = authz.challenge(ChallengeType::Dns01) {
                    challenge.set_ready().await?;
                }
            }
            self.finish(order, &names).await
        }
        .await;

        for (zone_id, record_id) in created {
            if let Err(err) = dns.delete_record(&zone_id, &record_id).await {
                tracing::warn!(zone_id, record_id, error = %err, "could not remove an _acme-challenge record");
            }
        }
        result
    }

    /// Background loop: refreshes from the store every few hours (with jitter) and, for each
    /// group that is missing, self-signed, or near expiry, issues over HTTP-01. Failures back
    /// off per group and are logged. Never panics.
    pub fn spawn_renewals(
        self: &Arc<Self>,
        groups: Vec<Vec<String>>,
    ) -> tokio::task::JoinHandle<()> {
        let acme = Arc::clone(self);
        tokio::spawn(async move { acme.renewal_loop(groups).await })
    }

    async fn renewal_loop(&self, groups: Vec<Vec<String>>) {
        // Machines sharing a certificate cross the renewal threshold at the same instant. A
        // per-machine extra margin of up to a tenth of `renew_before` spreads them out by hours,
        // so the first renews and the rest pull its certificate from the store.
        let spread = self.options.renew_before.as_secs() / 10;
        let renew_before = self.options.renew_before + Duration::from_secs(random_below(spread));
        let mut retry: Vec<(u32, Option<tokio::time::Instant>)> = vec![(0, None); groups.len()];
        let mut next_refresh = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(random_below(120))).await;
        loop {
            let now = tokio::time::Instant::now();
            if now >= next_refresh {
                if let Err(err) = self.certs.refresh_from_store().await {
                    tracing::warn!(error = %err, "refresh from the shared store failed");
                }
                next_refresh = now + jittered(STORE_REFRESH);
            }
            for (group, (failures, not_before)) in groups.iter().zip(retry.iter_mut()) {
                if not_before.is_some_and(|t| tokio::time::Instant::now() < t) {
                    continue;
                }
                if !self.certs.needs_renewal(group, renew_before) {
                    *failures = 0;
                    *not_before = None;
                    continue;
                }
                // Another machine may have just renewed it.
                if let Err(err) = self.certs.refresh_from_store().await {
                    tracing::warn!(error = %err, "refresh from the shared store failed");
                }
                if !self.certs.needs_renewal(group, renew_before) {
                    continue;
                }
                tracing::info!(names = ?group, "issuing certificate over http-01");
                match self.issue_http01(group).await {
                    Ok(info) => {
                        tracing::info!(names = ?info.names, not_after = %info.not_after, "certificate issued");
                        *failures = 0;
                        *not_before = None;
                    }
                    Err(err) => {
                        *failures = failures.saturating_add(1);
                        let delay = backoff(*failures);
                        tracing::warn!(names = ?group, error = %err, retry_in_secs = delay.as_secs(), "certificate issuance failed");
                        *not_before = Some(tokio::time::Instant::now() + delay);
                    }
                }
            }
            tokio::time::sleep(jittered(RENEWAL_TICK)).await;
        }
    }

    async fn account(&self) -> Result<&Account, AcmeError> {
        self.account
            .get_or_try_init(|| async {
                let pkcs8 = || PrivatePkcs8KeyDer::from(self.key.pkcs8().to_vec());
                let key = Key::from_pkcs8_der(pkcs8())?;
                let builder = Account::builder_with_http(Box::new(ReqwestHttp(self.http.clone())));
                // Registers the key, or finds the account it already belongs to.
                let (account, _credentials) = builder
                    .create_from_key(
                        (key, PrivateKeyDer::Pkcs8(pkcs8())),
                        self.options.directory_url.clone(),
                    )
                    .await?;
                if account.key_thumbprint() != self.thumbprint {
                    return Err(AcmeError::Malformed(
                        "account thumbprint disagrees with instant-acme".into(),
                    ));
                }
                if let Some(contact) = &self.options.contact {
                    let contact = if contact.starts_with("mailto:") {
                        contact.clone()
                    } else {
                        format!("mailto:{contact}")
                    };
                    account.update_contacts(&[contact.as_str()]).await?;
                }
                tracing::info!(directory = %self.options.directory_url, "ACME account ready");
                Ok(account)
            })
            .await
    }

    async fn finish(
        &self,
        mut order: instant_acme::Order,
        names: &[String],
    ) -> Result<CertInfo, AcmeError> {
        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_secs(1))
            .backoff(1.5)
            .timeout(VALIDATION_TIMEOUT);
        let status = order.poll_ready(&retry).await?;
        if status != OrderStatus::Ready {
            return Err(AcmeError::Http(format!("order is {status:?}, not ready")));
        }
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut params = rcgen::CertificateParams::new(names.to_vec())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&key)?;
        order.finalize_csr(csr.der()).await?;
        let chain = order.poll_certificate(&retry).await?;
        self.certs.install(&chain, &key.serialize_pem()).await
    }
}

async fn wait_visible(
    dns: &CloudflareDns,
    checks: &[(crate::dns::Zone, String, String)],
) -> Result<(), AcmeError> {
    let deadline = tokio::time::Instant::now() + PROPAGATION_TIMEOUT;
    let mut pending: Vec<&(crate::dns::Zone, String, String)> = checks.iter().collect();
    loop {
        let mut still = Vec::new();
        for check in pending {
            let (zone, fqdn, value) = check;
            match dns.txt_visible(zone, fqdn, value).await {
                Ok(true) => {}
                Ok(false) => still.push(check),
                Err(err) => {
                    tracing::debug!(fqdn, error = %err, "TXT visibility check failed");
                    still.push(check);
                }
            }
        }
        if still.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() + PROPAGATION_POLL > deadline {
            let names: Vec<&str> = still.iter().map(|(_, f, _)| f.as_str()).collect();
            return Err(AcmeError::Timeout(format!(
                "TXT records not visible: {}",
                names.join(", ")
            )));
        }
        pending = still;
        tokio::time::sleep(PROPAGATION_POLL).await;
    }
}

fn random_below(bound: u64) -> u64 {
    if bound == 0 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return bound / 2;
    }
    u64::from_le_bytes(bytes) % bound
}

/// `base` plus up to a quarter more.
fn jittered(base: Duration) -> Duration {
    base + Duration::from_secs(random_below(base.as_secs() / 4 + 1))
}

fn backoff(failures: u32) -> Duration {
    let factor = 1u32
        .checked_shl(failures.saturating_sub(1).min(16))
        .unwrap_or(u32::MAX);
    MIN_BACKOFF
        .checked_mul(factor)
        .unwrap_or(MAX_BACKOFF)
        .min(MAX_BACKOFF)
}

/// Carries instant-acme's requests over reqwest, so the process needs one HTTP stack and
/// reqwest's own choice of rustls provider (no process-wide default has to be installed).
struct ReqwestHttp(reqwest::Client);

impl HttpClient for ReqwestHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = match body.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(never) => match never {},
            };
            let rsp = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let status = rsp.status();
            let headers = rsp.headers().clone();
            let bytes = rsp
                .bytes()
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let (mut parts, ()) = http::Response::builder()
                .status(status)
                .body(())
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?
                .into_parts();
            parts.headers = headers;
            Ok(BytesResponse {
                parts,
                body: Box::new(bytes),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::CertsOptions;
    use object_store::ObjectStore;
    use object_store::memory::InMemory;

    async fn acme_on(store: Arc<dyn ObjectStore>, dir: &std::path::Path) -> Arc<Acme> {
        let certs = Certs::load(CertsOptions {
            dir: dir.to_path_buf(),
            store: Some(store),
            share_key: Some([3; 32]),
        })
        .await
        .unwrap();
        Acme::start(
            certs,
            AcmeOptions {
                directory_url: LETS_ENCRYPT_STAGING.into(),
                ..AcmeOptions::default()
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn machines_answer_the_same_http01() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (one, two) = tokio::join!(
            acme_on(Arc::clone(&store), d1.path()),
            acme_on(Arc::clone(&store), d2.path())
        );
        let token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
        let body = one.http01_response(token).unwrap();
        assert_eq!(Some(body.clone()), two.http01_response(token));
        assert_eq!(body, format!("{token}.{}", one.thumbprint()));
        assert_eq!(one.thumbprint().len(), 43);

        assert_eq!(one.http01_response(""), None);
        assert_eq!(one.http01_response("../etc/passwd"), None);
        assert_eq!(one.http01_response("a.b"), None);
        assert_eq!(one.http01_response(&"a".repeat(300)), None);
    }

    #[tokio::test]
    async fn start_needs_store() {
        let dir = tempfile::tempdir().unwrap();
        let certs = Certs::load(CertsOptions {
            dir: dir.path().to_path_buf(),
            store: None,
            share_key: None,
        })
        .await
        .unwrap();
        assert!(Acme::start(certs, AcmeOptions::default()).await.is_err());
    }

    /// Serves an ACME directory so instant-acme can build an `Account` offline.
    struct DirectoryOnly;

    impl HttpClient for DirectoryOnly {
        fn request(
            &self,
            _req: http::Request<BodyWrapper<Bytes>>,
        ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>>
        {
            Box::pin(async {
                let body = Bytes::from_static(
                    br#"{"newNonce":"https://ca.test/nonce","newAccount":"https://ca.test/acct","newOrder":"https://ca.test/order"}"#,
                );
                Ok(BytesResponse::from(http::Response::new(http_body_full(
                    body,
                ))))
            })
        }
    }

    fn http_body_full(bytes: Bytes) -> BodyWrapper<Bytes> {
        BodyWrapper::from(bytes.to_vec())
    }

    #[tokio::test]
    async fn thumbprint_matches_instant_acme() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let dir = tempfile::tempdir().unwrap();
        let acme = acme_on(store, dir.path()).await;
        let account = Account::builder_with_http(Box::new(DirectoryOnly))
            .from_parts(
                "https://ca.test/acct/1".into(),
                PrivatePkcs8KeyDer::from(acme.key.pkcs8().to_vec()),
                "https://ca.test/directory".into(),
            )
            .await
            .unwrap();
        assert_eq!(account.key_thumbprint(), acme.thumbprint());
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(1), MIN_BACKOFF);
        assert_eq!(backoff(2), MIN_BACKOFF * 2);
        assert_eq!(backoff(40), MAX_BACKOFF);
        assert!(jittered(Duration::from_secs(100)) >= Duration::from_secs(100));
        assert!(jittered(Duration::from_secs(100)) <= Duration::from_secs(126));
    }

    /// End to end against Let's Encrypt staging with real DNS. Cannot run offline.
    ///
    /// ```text
    /// DOOR_ACME_E2E_NAME=test.example.com \
    /// DOOR_ACME_E2E_CLOUDFLARE_TOKEN=... \
    /// cargo test -p door-acme -- --ignored e2e_staging_dns01
    /// ```
    ///
    /// The name must sit in a Cloudflare zone the token can edit. The test issues a staging
    /// certificate for the name and its wildcard over DNS-01, checks it is installed and
    /// served, and removes its TXT records.
    #[tokio::test]
    #[ignore = "needs network, Let's Encrypt staging, and a Cloudflare token"]
    async fn e2e_staging_dns01() {
        let name = std::env::var("DOOR_ACME_E2E_NAME").expect("DOOR_ACME_E2E_NAME");
        let token = std::env::var("DOOR_ACME_E2E_CLOUDFLARE_TOKEN")
            .expect("DOOR_ACME_E2E_CLOUDFLARE_TOKEN");
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let dir = tempfile::tempdir().unwrap();
        let acme = acme_on(store, dir.path()).await;
        let dns = CloudflareDns::new(token);
        let names = vec![name.clone(), format!("*.{name}")];
        let info = acme.issue_dns01(&names, &dns).await.unwrap();
        assert!(!info.self_signed);
        assert!(info.covers(&name));
        assert!(info.covers(&format!("x.{name}")));
        assert!(
            !acme
                .certs()
                .needs_renewal(&names, Duration::from_secs(86_400))
        );
    }
}
