//! Location and network owner of an address, from DB-IP Lite files in MaxMind format.
//!
//! The city file holds `country.iso_code`, `subdivisions[0].names.en`, `city.names.en`,
//! `location.latitude`, `location.longitude` and `continent.code`; it has no time zone. The ASN
//! file holds `autonomous_system_number` and `autonomous_system_organization`.

use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use maxminddb::{PathElement, Reader};

use crate::AnalysisError;

/// The attribution DB-IP asks for wherever data from its Lite databases is shown.
/// DB-IP requires pages showing these results to link to [`GEO_ATTRIBUTION_URL`].
pub const GEO_ATTRIBUTION: &str =
    "IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0";
pub const GEO_ATTRIBUTION_URL: &str = "https://db-ip.com";

pub const CITY_FILE: &str = "dbip-city-lite.mmdb";
pub const ASN_FILE: &str = "dbip-asn-lite.mmdb";

const MAX_AGE: Duration = Duration::from_secs(35 * 24 * 3600);

/// Everything known about where an address is and who runs its network.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub timezone: Option<String>,
    pub continent: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    /// `residential | mobile | hosting | business | education | unknown`
    pub network_kind: &'static str,
}

/// Where lookups come from.
pub(crate) enum Geo {
    None,
    Files(Box<GeoFiles>),
    /// A fixed table of (address prefix, answer) used by the fixtures.
    Table(Vec<(String, GeoInfo)>),
}

pub(crate) struct GeoFiles {
    dir: PathBuf,
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    stamps: (Option<SystemTime>, Option<SystemTime>),
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn open(path: &Path) -> Option<Reader<Vec<u8>>> {
    if !path.exists() {
        return None;
    }
    match Reader::open_readfile(path) {
        Ok(reader) => Some(reader),
        Err(err) => {
            tracing::warn!(path = %path.display(), %err, "location database unreadable");
            None
        }
    }
}

impl Geo {
    pub(crate) fn open_dir(dir: Option<&Path>) -> Geo {
        match dir {
            None => Geo::None,
            Some(dir) => {
                let mut files = GeoFiles {
                    dir: dir.to_path_buf(),
                    city: None,
                    asn: None,
                    stamps: (None, None),
                };
                files.reload();
                Geo::Files(Box::new(files))
            }
        }
    }

    /// Reopens the files when they appeared or were replaced since the last look.
    pub(crate) fn refresh(&mut self) {
        if let Geo::Files(files) = self {
            let stamps = (
                mtime(&files.dir.join(CITY_FILE)),
                mtime(&files.dir.join(ASN_FILE)),
            );
            if stamps != files.stamps {
                files.reload();
            }
        }
    }

    pub(crate) fn lookup(&self, ip: &str) -> GeoInfo {
        let mut info = match self {
            Geo::None => GeoInfo::default(),
            Geo::Files(files) => match ip.trim().parse::<IpAddr>() {
                Ok(addr) => files.lookup(addr),
                Err(_) => GeoInfo::default(),
            },
            Geo::Table(rows) => rows
                .iter()
                .find(|(prefix, _)| ip.starts_with(prefix.as_str()))
                .map(|(_, info)| info.clone())
                .unwrap_or_default(),
        };
        info.network_kind = network_kind(info.asn, info.as_org.as_deref());
        info
    }
}

impl GeoFiles {
    fn reload(&mut self) {
        let city_path = self.dir.join(CITY_FILE);
        let asn_path = self.dir.join(ASN_FILE);
        self.stamps = (mtime(&city_path), mtime(&asn_path));
        self.city = open(&city_path);
        self.asn = open(&asn_path);
    }

    fn lookup(&self, addr: IpAddr) -> GeoInfo {
        let mut info = GeoInfo::default();
        if let Some(city) = &self.city
            && let Ok(found) = city.lookup(addr)
        {
            let s = |path: &[PathElement<'_>]| {
                found
                    .decode_path::<String>(path)
                    .ok()
                    .flatten()
                    .filter(|v| !v.is_empty())
            };
            let f = |path: &[PathElement<'_>]| found.decode_path::<f64>(path).ok().flatten();
            info.country = s(&[PathElement::Key("country"), PathElement::Key("iso_code")]);
            info.region = s(&[
                PathElement::Key("subdivisions"),
                PathElement::Index(0),
                PathElement::Key("names"),
                PathElement::Key("en"),
            ]);
            info.city = s(&[
                PathElement::Key("city"),
                PathElement::Key("names"),
                PathElement::Key("en"),
            ]);
            info.lat = f(&[PathElement::Key("location"), PathElement::Key("latitude")]);
            info.lon = f(&[PathElement::Key("location"), PathElement::Key("longitude")]);
            info.timezone = s(&[PathElement::Key("location"), PathElement::Key("time_zone")]);
            info.continent = s(&[PathElement::Key("continent"), PathElement::Key("code")]);
        }
        if let Some(asn) = &self.asn
            && let Ok(found) = asn.lookup(addr)
        {
            info.asn = found
                .decode_path::<u32>(&[PathElement::Key("autonomous_system_number")])
                .ok()
                .flatten();
            info.as_org = found
                .decode_path::<String>(&[PathElement::Key("autonomous_system_organization")])
                .ok()
                .flatten()
                .filter(|v| !v.is_empty());
        }
        info
    }
}

/// Mobile carriers whose AS names do not say so (AT&T's and Verizon's wireless networks are
/// named "AT&T Enterprises" and "Verizon Business" in DB-IP).
const MOBILE_ASNS: &[u32] = &[
    20057, // AT&T Mobility
    6167,  // Verizon Wireless (Cellco)
    22394, // Verizon Wireless
    21928, // T-Mobile USA
    10507, // Sprint PCS
    55836, // Reliance Jio
    45609, // Bharti Airtel mobile
    9808,  // China Mobile
    24445, // China Mobile Henan
    56040, // China Mobile Guangdong
    56041, // China Mobile Zhejiang
    56046, // China Mobile Jiangsu
    26615, // TIM Brasil
    12430, // Vodafone Spain mobile
    25135, // Vodafone UK mobile
    3329,  // Vodafone Greece mobile
    12844, // Bouygues Telecom mobile
    51207, // Free Mobile
];

/// Hosting, cloud and CDN networks, matched as lowercase substrings of the AS organisation.
const HOSTING: &[&str] = &[
    "amazon",
    "google llc",
    "google cloud",
    "microsoft",
    "azure",
    "digitalocean",
    "hetzner",
    "ovh",
    "linode",
    "akamai",
    "the constant company",
    "vultr",
    "choopa",
    "oracle",
    "alibaba",
    "tencent",
    "cloudflare",
    "fastly",
    "m247",
    "contabo",
    "leaseweb",
    "scaleway",
    "online s.a.s",
    "upcloud",
    "ionos",
    "1&1",
    "hostinger",
    "hostwinds",
    "kamatera",
    "colocrossing",
    "quadranet",
    "psychz",
    "datacamp",
    "cdn77",
    "g-core",
    "gcore",
    "stark industries",
    "pfcloud",
    "zenlayer",
    "huawei cloud",
    "huawei public cloud",
    "baidu",
    "equinix",
    "rackspace",
    "softlayer",
    "netcup",
    "selectel",
    "timeweb",
    "aeza",
    "clouvider",
    "datapacket",
    "worldstream",
    "servers.com",
    "latitude.sh",
    "packet host",
    "fly.io",
    "hosting",
    "datacenter",
    "data center",
    "server",
    "cloud",
    "vps",
    "bytedance",
    "facebook",
    "meta platforms",
    "apple inc",
    "yandex",
    "censys",
    "shodan",
    "internet measurement",
    "driftnet",
    "palo alto networks",
    "hurricane electric",
    "cogent",
    "level 3",
    "zayo",
    "packethub",
    "tzulo",
    "hostroyale",
    "ipxo",
    "byteplus",
    "strato",
    "host europe",
    "godaddy",
    "bluehost",
    "dreamhost",
    "a2 hosting",
    "inmotion",
    "liquid web",
    "ionos",
    "heficed",
    "nforce",
    "serverius",
    "hostkey",
    "ponynet",
    "frantech",
    "buyvm",
    "racknerd",
    "dmit",
    "cloudie",
    "greencloud",
    "terrahost",
    "melbicom",
    "i3d",
    "limestone",
    "wholesale internet",
    "sharktech",
    "path network",
    "ovhcloud",
    "kaopu",
    "ucloud",
    "kingsoft",
    "chinanet idc",
];

const EDUCATION: &[&str] = &[
    "university",
    "universidad",
    "universit",
    "college",
    "school",
    "academ",
    "institute of technology",
    "polytechnic",
    "research and education",
    "education",
    "internet2",
    "janet",
    "deutsches forschungsnetz",
    "renater",
    "geant",
    "cernet",
    "surf b.v",
    "aarnet",
    "canarie",
    "rediris",
    "sunet",
    "nordunet",
];

const MOBILE_WORDS: &[&str] = &[
    "mobile",
    "wireless",
    "cellular",
    "cellco",
    "mobility",
    "jio",
    "telcel",
    "movil",
    "móvil",
    "mobil",
    "celular",
    "5g",
    "safaricom",
    "mtn ",
    "airtel",
    "globe telecom",
    "smart communications",
    "turkcell",
    "megafon",
    "beeline",
    "vimpelcom",
    "hutchison",
    "ee limited",
    "telefonica o2",
    "o2 ",
    "free mobile",
    "singtel",
    "starhub",
    "maxis",
    "celcom",
    "digi ",
    "dtac",
    "true move",
    "indosat",
    "telkomsel",
    "xl axiata",
];

const BUSINESS: &[&str] = &[
    "bank",
    "insurance",
    "government",
    "ministry",
    "county of",
    "city of",
    "state of",
    "department of",
    "hospital",
    "health",
    "financial",
    "airlines",
    "airport",
    "federal",
    "municipal",
];

const RESIDENTIAL: &[&str] = &[
    "comcast",
    "charter",
    "spectrum",
    "cox communications",
    "verizon",
    "at&t",
    "centurylink",
    "lumen",
    "frontier",
    "windstream",
    "altice",
    "optimum",
    "suddenlink",
    "mediacom",
    "rcn",
    "wideopenwest",
    "sonic",
    "google fiber",
    "space exploration",
    "starlink",
    "deutsche telekom",
    "telekom",
    "british telecommunications",
    "sky ",
    "virgin media",
    "orange",
    "free sas",
    "proxad",
    "sfr",
    "bouygues",
    "kpn",
    "ziggo",
    "telefonica",
    "telefónica",
    "telus",
    "rogers",
    "bell canada",
    "shaw",
    "videotron",
    "cogeco",
    "telstra",
    "optus",
    "tpg",
    "aussie broadband",
    "ntt",
    "kddi",
    "softbank",
    "chunghwa",
    "korea telecom",
    "sk broadband",
    "lg powercomm",
    "china telecom",
    "chinanet",
    "china unicom",
    "vnpt",
    "viettel",
    "bharti",
    "bsnl",
    "act fibernet",
    "telmex",
    "claro",
    "vivo",
    "net servicos",
    "telecom italia",
    "fastweb",
    "vodafone",
    "swisscom",
    "telenor",
    "telia",
    "liberty global",
    "magyar telekom",
    "a1 telekom",
    "proximus",
    "telenet",
    "eircom",
    "spark new zealand",
    "broadband",
    "cable",
    "fiber",
    "fibre",
    "telecom",
    "telecommunication",
    "communications",
    "dsl",
    "internet service",
    "networks",
    "isp",
    "net ",
    "telephone",
    "cooperative",
    "co-op",
    "electric",
    "wisp",
];

/// What sort of network an address belongs to, from its AS number and organisation name.
///
/// Hosting is checked first because a data-centre address behind a browser user agent is the
/// most useful thing to flag; mobile next by AS number, then by name; then education and
/// business. A name with ordinary ISP words is residential. Anything else, including no AS at
/// all, is unknown. Cloudflare, Akamai and Fastly also carry iCloud Private Relay and WARP, so
/// people appear on "hosting" networks too.
pub fn network_kind(asn: Option<u32>, as_org: Option<&str>) -> &'static str {
    let Some(org) = as_org.map(|o| o.to_lowercase()) else {
        return match asn {
            Some(a) if MOBILE_ASNS.contains(&a) => "mobile",
            _ => "unknown",
        };
    };
    let has = |words: &[&str]| words.iter().any(|w| org.contains(w));
    if org.contains("google fiber") {
        return "residential";
    }
    if asn.is_some_and(|a| MOBILE_ASNS.contains(&a)) {
        return "mobile";
    }
    if has(HOSTING) {
        return "hosting";
    }
    if has(MOBILE_WORDS) {
        return "mobile";
    }
    if has(EDUCATION) {
        return "education";
    }
    if has(BUSINESS) {
        return "business";
    }
    if has(RESIDENTIAL) {
        return "residential";
    }
    "unknown"
}

/// Downloads the current month's DB-IP Lite city and ASN files into `dir` when either is missing
/// or older than 35 days, falling back to the previous month when the current one is not yet
/// published. Each file is written to a temporary name and renamed into place.
pub async fn ensure_geo_files(dir: &Path) -> Result<(), AnalysisError> {
    tokio::fs::create_dir_all(dir).await?;
    let client = reqwest::Client::builder()
        .user_agent(concat!("door/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| AnalysisError::Download {
            url: String::new(),
            message: e.to_string(),
        })?;
    for (file, stem) in [(CITY_FILE, "dbip-city-lite"), (ASN_FILE, "dbip-asn-lite")] {
        let path = dir.join(file);
        let fresh = mtime(&path)
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age < MAX_AGE);
        if fresh {
            continue;
        }
        let mut last_err = None;
        for month in candidate_months(SystemTime::now()) {
            let url = format!("https://download.db-ip.com/free/{stem}-{month}.mmdb.gz");
            match download_gz(&client, &url, &path).await {
                Ok(()) => {
                    tracing::info!(%url, "location database updated");
                    last_err = None;
                    break;
                }
                Err(err) => {
                    tracing::warn!(%url, %err, "location database download failed");
                    last_err = Some(err);
                }
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
    }
    Ok(())
}

/// `YYYY-MM` for this month and the previous one, in UTC.
fn candidate_months(now: SystemTime) -> [String; 2] {
    let secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, m, _) = crate::derive::civil_from_days((secs / 86_400) as i64);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

async fn download_gz(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
) -> Result<(), AnalysisError> {
    let err = |message: String| AnalysisError::Download {
        url: url.to_string(),
        message,
    };
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| err(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(err(format!("status {}", resp.status())));
    }
    // Streamed through files so a small machine never holds the 125 MB city file in memory
    // twice; the open reader holds it once.
    let gz_path = dest.with_extension("mmdb.gz.partial");
    let tmp = dest.with_extension("mmdb.partial");
    let mut resp = resp;
    {
        let mut out = tokio::fs::File::create(&gz_path).await?;
        while let Some(chunk) = resp.chunk().await.map_err(|e| err(e.to_string()))? {
            tokio::io::AsyncWriteExt::write_all(&mut out, &chunk).await?;
        }
        tokio::io::AsyncWriteExt::flush(&mut out).await?;
    }
    let (gz_in, tmp_out, dest_out, url_owned) = (
        gz_path.clone(),
        tmp.clone(),
        dest.to_path_buf(),
        url.to_string(),
    );
    let result = tokio::task::spawn_blocking(move || -> Result<(), AnalysisError> {
        let fail = |message: String| AnalysisError::Download {
            url: url_owned.clone(),
            message,
        };
        let mut decoder =
            flate2::read::GzDecoder::new(std::io::BufReader::new(std::fs::File::open(&gz_in)?));
        let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp_out)?);
        std::io::copy(&mut decoder, &mut out).map_err(|e| fail(format!("gunzip: {e}")))?;
        std::io::Write::flush(&mut out)?;
        drop(out);
        if !has_mmdb_marker(&tmp_out)? {
            return Err(fail("not a MaxMind database".into()));
        }
        std::fs::rename(&tmp_out, &dest_out)?;
        Ok(())
    })
    .await
    .map_err(|e| AnalysisError::Task(e.to_string()))?;
    let _ = tokio::fs::remove_file(&gz_path).await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

/// MaxMind DB files end with a metadata section that starts with this marker, within the
/// last 128 KiB.
fn has_mmdb_marker(path: &Path) -> Result<bool, AnalysisError> {
    use std::io::{Seek, SeekFrom};
    const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(128 * 1024)))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)?;
    Ok(tail.windows(MARKER.len()).any(|w| w == MARKER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_files_and_bad_addresses_give_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let geo = Geo::open_dir(Some(dir.path()));
        let info = geo.lookup("8.8.8.8");
        assert_eq!(info.country, None);
        assert_eq!(info.network_kind, "unknown");
        assert_eq!(geo.lookup("not an address").country, None);
        assert_eq!(Geo::open_dir(None).lookup("::1").asn, None);
    }

    #[test]
    fn corrupt_files_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CITY_FILE), b"not a database").unwrap();
        std::fs::write(dir.path().join(ASN_FILE), b"").unwrap();
        let mut geo = Geo::open_dir(Some(dir.path()));
        geo.refresh();
        assert_eq!(
            geo.lookup("1.1.1.1"),
            GeoInfo {
                network_kind: "unknown",
                ..GeoInfo::default()
            }
        );
    }

    /// Runs against real DB-IP files when `DOOR_GEO_DIR` points at them.
    #[test]
    fn real_files_when_present() {
        let Some(dir) = std::env::var_os("DOOR_GEO_DIR") else {
            return;
        };
        let geo = Geo::open_dir(Some(Path::new(&dir)));
        let info = geo.lookup("8.8.8.8");
        assert_eq!(info.country.as_deref(), Some("US"));
        assert_eq!(info.asn, Some(15169));
        assert_eq!(info.network_kind, "hosting");
        let info = geo.lookup("81.2.69.160");
        assert_eq!(info.country.as_deref(), Some("GB"));
        assert!(info.lat.is_some() && info.city.is_some());
    }

    #[test]
    fn mmdb_marker_check() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.mmdb");
        let mut bytes = vec![0u8; 200_000];
        bytes.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        bytes.extend_from_slice(&[0u8; 500]);
        std::fs::write(&good, &bytes).unwrap();
        assert!(has_mmdb_marker(&good).unwrap());
        let bad = dir.path().join("bad.mmdb");
        std::fs::write(&bad, b"<html>not found</html>").unwrap();
        assert!(!has_mmdb_marker(&bad).unwrap());
    }

    #[test]
    fn network_kinds() {
        assert_eq!(network_kind(Some(15169), Some("Google LLC")), "hosting");
        assert_eq!(
            network_kind(Some(16591), Some("Google Fiber Inc.")),
            "residential"
        );
        assert_eq!(
            network_kind(Some(14618), Some("Amazon.com, Inc.")),
            "hosting"
        );
        assert_eq!(
            network_kind(Some(24940), Some("Hetzner Online GmbH")),
            "hosting"
        );
        assert_eq!(
            network_kind(Some(20473), Some("The Constant Company, LLC")),
            "hosting"
        );
        assert_eq!(
            network_kind(Some(21928), Some("T-Mobile USA, Inc.")),
            "mobile"
        );
        assert_eq!(
            network_kind(Some(20057), Some("AT&T Enterprises, LLC")),
            "mobile"
        );
        assert_eq!(
            network_kind(Some(7018), Some("AT&T Enterprises, LLC")),
            "residential"
        );
        assert_eq!(
            network_kind(Some(7922), Some("Comcast Cable Communications, LLC")),
            "residential"
        );
        assert_eq!(
            network_kind(Some(11351), Some("Charter Communications Inc")),
            "residential"
        );
        assert_eq!(
            network_kind(Some(25), Some("University of California at Berkeley")),
            "education"
        );
        assert_eq!(
            network_kind(Some(1), Some("First National Bank")),
            "business"
        );
        assert_eq!(network_kind(Some(2), Some("Zzyzx LLC")), "unknown");
        assert_eq!(network_kind(None, None), "unknown");
    }

    #[test]
    fn months() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_000_000); // 2026-12-23
        assert_eq!(
            candidate_months(t),
            ["2026-12".to_string(), "2026-11".to_string()]
        );
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_300_000); // 2026-01-01
        assert_eq!(
            candidate_months(t),
            ["2026-01".to_string(), "2025-12".to_string()]
        );
    }
}
