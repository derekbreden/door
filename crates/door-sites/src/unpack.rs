//! Unpacking one directory of a GitHub tarball, treating the archive as hostile.

use std::fs;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::SitesError;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Total bytes of file content written.
    pub max_bytes: u64,
    /// Entries read from the archive, whether unpacked or not.
    pub max_entries: u64,
}

pub(crate) const LIMITS: Limits = Limits {
    max_bytes: 2 << 30,
    max_entries: 100_000,
};

#[derive(Debug, Default)]
pub(crate) struct Unpacked {
    /// The commit id `git archive` records in the pax global header.
    pub commit: Option<String>,
    pub files: u64,
    pub bytes: u64,
}

/// Unpacks the entries under `subdir` (path components below the archive's single top-level
/// directory) into `target`, which must not exist yet. Entries that would land outside
/// `target` are skipped, as are symlinks, hard links and special files. Accepts a tar stream
/// either gzip-compressed or plain.
pub(crate) fn unpack(
    archive: &Path,
    subdir: &[String],
    target: &Path,
    limits: Limits,
) -> Result<Unpacked, SitesError> {
    let file = fs::File::open(archive).map_err(|e| SitesError::io(archive, e))?;
    let mut reader = io::BufReader::with_capacity(64 * 1024, file);
    let gzipped = reader
        .fill_buf()
        .map_err(|e| SitesError::io(archive, e))?
        .starts_with(&[0x1f, 0x8b]);
    let input: Box<dyn Read> = if gzipped {
        Box::new(flate2::read::MultiGzDecoder::new(reader))
    } else {
        Box::new(reader)
    };
    fs::create_dir(target).map_err(|e| SitesError::io(target, e))?;

    let archive_err = |e: io::Error| SitesError::Archive(e.to_string());
    let mut tar = tar::Archive::new(input);
    let mut out = Unpacked::default();
    let mut entries_seen: u64 = 0;
    let mut found_subdir = subdir.is_empty();
    for entry in tar.entries().map_err(archive_err)? {
        let mut entry = entry.map_err(archive_err)?;
        entries_seen += 1;
        if entries_seen > limits.max_entries {
            return Err(SitesError::Archive(format!(
                "more than {} entries",
                limits.max_entries
            )));
        }
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            if let Some(extensions) = entry.pax_extensions().map_err(archive_err)? {
                for ext in extensions.flatten() {
                    if ext.key() == Ok("comment")
                        && let Ok(value) = ext.value()
                    {
                        out.commit = Some(value.trim().to_string());
                    }
                }
            }
            continue;
        }
        let raw = entry.path_bytes().into_owned();
        let Some(rel) = relative_path(&raw, subdir) else {
            continue;
        };
        let rel = match rel {
            Ok(rel) => rel,
            Err(why) => {
                tracing::warn!(path = %String::from_utf8_lossy(&raw), why, "skipped archive entry");
                continue;
            }
        };
        found_subdir = true;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let dest = target.join(&rel);
        if kind.is_dir() {
            fs::create_dir_all(&dest).map_err(|e| SitesError::io(&dest, e))?;
        } else if kind.is_file() || kind.is_contiguous() {
            let size = entry.size();
            out.bytes = out
                .bytes
                .checked_add(size)
                .filter(|total| *total <= limits.max_bytes)
                .ok_or_else(|| {
                    SitesError::Archive(format!("more than {} bytes", limits.max_bytes))
                })?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| SitesError::io(parent, e))?;
            }
            let mut file = fs::File::create(&dest).map_err(|e| SitesError::io(&dest, e))?;
            io::copy(&mut (&mut entry).take(size), &mut file)
                .map_err(|e| SitesError::io(&dest, e))?;
            // Commit time becomes Last-Modified, so it stays the same across restarts.
            if let Some(time) = entry
                .header()
                .mtime()
                .ok()
                .and_then(|m| UNIX_EPOCH.checked_add(Duration::from_secs(m)))
            {
                let _ = file.set_modified(time);
            }
            out.files += 1;
        }
        // Symlinks, hard links, devices and FIFOs are never created.
    }
    if !found_subdir {
        return Err(SitesError::Archive(format!(
            "directory {:?} not found in the archive",
            subdir.join("/")
        )));
    }
    Ok(out)
}

/// The path of an archive entry relative to `subdir`, or `None` when it lies elsewhere in the
/// archive. `Some(Err)` marks an entry that tries to escape.
fn relative_path(raw: &[u8], subdir: &[String]) -> Option<Result<PathBuf, &'static str>> {
    if raw.first() == Some(&b'/') {
        return Some(Err("absolute path"));
    }
    let mut parts = Vec::new();
    for part in raw.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return Some(Err("parent directory component")),
            _ => match std::str::from_utf8(part) {
                Ok(s) if !s.contains('\0') && !s.contains('\\') => parts.push(s),
                _ => return Some(Err("unusable file name")),
            },
        }
    }
    // The first component is the `<repo>-<commit>` directory GitHub wraps everything in.
    let below_top = parts.get(1..)?;
    let rest = below_top.strip_prefix(
        subdir
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
    )?;
    Some(Ok(rest.iter().collect()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A tar header with a raw name, bypassing the checks `tar::Builder` applies, so tests can
    /// build the hostile archives an attacker could.
    pub(crate) fn raw_entry(
        out: &mut Vec<u8>,
        name: &str,
        kind: tar::EntryType,
        data: &[u8],
        link: Option<&str>,
    ) {
        let mut header = tar::Header::new_ustar();
        {
            let bytes = header.as_mut_bytes();
            let n = name.as_bytes();
            bytes[..n.len()].copy_from_slice(n);
        }
        header.set_size(data.len() as u64);
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_mtime(1_700_000_000);
        if let Some(link) = link {
            header.set_link_name(link).unwrap();
        }
        header.set_cksum();
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }

    pub(crate) fn pax_global_comment(out: &mut Vec<u8>, commit: &str) {
        let record_body = format!(" comment={commit}\n");
        let mut len = record_body.len() + 2;
        if format!("{len}").len() + record_body.len() != len {
            len += 1;
        }
        let record = format!("{len}{record_body}");
        raw_entry(
            out,
            "pax_global_header",
            tar::EntryType::XGlobalHeader,
            record.as_bytes(),
            None,
        );
    }

    pub(crate) fn finish(mut out: Vec<u8>) -> Vec<u8> {
        out.extend(std::iter::repeat_n(0u8, 1024));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &out).unwrap();
        gz.finish().unwrap()
    }

    fn hostile() -> Vec<u8> {
        use tar::EntryType::*;
        let mut t = Vec::new();
        pax_global_comment(&mut t, "0123456789abcdef0123456789abcdef01234567");
        raw_entry(&mut t, "repo-abc/", Directory, b"", None);
        raw_entry(&mut t, "repo-abc/README.md", Regular, b"top", None);
        raw_entry(&mut t, "repo-abc/docs/", Directory, b"", None);
        raw_entry(
            &mut t,
            "repo-abc/docs/index.html",
            Regular,
            b"<h1>hi</h1>",
            None,
        );
        raw_entry(&mut t, "repo-abc/docs/a/b.css", Regular, b"b{}", None);
        raw_entry(
            &mut t,
            "repo-abc/docs/../../evil.txt",
            Regular,
            b"evil",
            None,
        );
        raw_entry(&mut t, "/etc/evil.txt", Regular, b"evil", None);
        raw_entry(
            &mut t,
            "repo-abc/docs/link",
            Symlink,
            b"",
            Some("/etc/passwd"),
        );
        raw_entry(
            &mut t,
            "repo-abc/docs/hard",
            Link,
            b"",
            Some("repo-abc/README.md"),
        );
        raw_entry(&mut t, "repo-abc/docs/fifo", Fifo, b"", None);
        raw_entry(&mut t, "repo-abc/docsx/no.html", Regular, b"no", None);
        finish(t)
    }

    #[test]
    fn unpacks_only_the_subdir_and_nothing_hostile() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.gz");
        fs::write(&archive, hostile()).unwrap();
        let target = dir.path().join("out");
        let got = unpack(&archive, &["docs".to_string()], &target, LIMITS).unwrap();
        assert_eq!(
            got.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(got.files, 2);
        assert_eq!(fs::read(target.join("index.html")).unwrap(), b"<h1>hi</h1>");
        assert_eq!(fs::read(target.join("a/b.css")).unwrap(), b"b{}");
        for absent in ["link", "hard", "fifo", "README.md", "no.html", "evil.txt"] {
            assert!(
                fs::symlink_metadata(target.join(absent)).is_err(),
                "{absent}"
            );
        }
        assert!(!dir.path().join("evil.txt").exists());
        let mtime = fs::metadata(target.join("index.html"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime, UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    }

    #[test]
    fn unpacks_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.gz");
        fs::write(&archive, hostile()).unwrap();
        let target = dir.path().join("out");
        let got = unpack(&archive, &[], &target, LIMITS).unwrap();
        assert_eq!(got.files, 4);
        assert!(target.join("README.md").is_file());
        assert!(target.join("docs/index.html").is_file());
        assert!(target.join("docsx/no.html").is_file());
    }

    #[test]
    fn missing_subdir_fails() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.gz");
        fs::write(&archive, hostile()).unwrap();
        let err = unpack(
            &archive,
            &["site".to_string()],
            &dir.path().join("out"),
            LIMITS,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
    }

    #[test]
    fn limits_hold() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar.gz");
        fs::write(&archive, hostile()).unwrap();
        let few = Limits {
            max_bytes: u64::MAX,
            max_entries: 3,
        };
        assert!(unpack(&archive, &[], &dir.path().join("o1"), few).is_err());
        let small = Limits {
            max_bytes: 5,
            max_entries: 100,
        };
        assert!(unpack(&archive, &[], &dir.path().join("o2"), small).is_err());
    }

    #[test]
    fn plain_tar_accepted() {
        let mut t = Vec::new();
        raw_entry(
            &mut t,
            "r-1/index.html",
            tar::EntryType::Regular,
            b"x",
            None,
        );
        t.extend(std::iter::repeat_n(0u8, 1024));
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("a.tar");
        fs::write(&archive, t).unwrap();
        let got = unpack(&archive, &[], &dir.path().join("out"), LIMITS).unwrap();
        assert_eq!(got.files, 1);
    }
}
