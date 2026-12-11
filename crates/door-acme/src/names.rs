use crate::AcmeError;

/// Lowercases a host name and drops a trailing root dot.
pub(crate) fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The wildcard pattern that would cover `name`: `a.example.com` -> `*.example.com`.
pub(crate) fn wildcard_of(name: &str) -> Option<String> {
    let (first, rest) = name.split_once('.')?;
    if first.is_empty() || first == "*" || rest.is_empty() {
        return None;
    }
    Some(format!("*.{rest}"))
}

/// Normalizes and checks names an operator asked a certificate for.
pub(crate) fn validate(names: &[String], allow_wildcard: bool) -> Result<Vec<String>, AcmeError> {
    if names.is_empty() {
        return Err(AcmeError::Name("no names given".into()));
    }
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for raw in names {
        let name = normalize(raw);
        let host = match name.strip_prefix("*.") {
            Some(rest) if allow_wildcard => rest,
            Some(_) => {
                return Err(AcmeError::Name(format!(
                    "{name}: wildcards need DNS-01 validation"
                )));
            }
            None => name.as_str(),
        };
        let labels_ok = host.split('.').count() >= 2
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !labels_ok || name.len() > 253 {
            return Err(AcmeError::Name(name));
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// A file- and object-key-safe form of a certificate's primary name. `*` never appears in a
/// host name label, and `_` never appears in a name Let's Encrypt issues for, so `*.` -> `_.`
/// cannot collide with a real name.
pub(crate) fn storage_name(primary: &str) -> String {
    let name = match primary.strip_prefix("*.") {
        Some(rest) => format!("_.{rest}"),
        None => primary.to_string(),
    };
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(normalize("WWW.Example.COM."), "www.example.com");
        assert_eq!(
            wildcard_of("a.example.com").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(wildcard_of("com"), None);
        assert_eq!(wildcard_of("*.example.com"), None);
    }

    #[test]
    fn validates() {
        let ok = validate(&["Example.com.".into(), "www.example.com".into()], false).unwrap();
        assert_eq!(ok, vec!["example.com", "www.example.com"]);
        assert!(validate(&["*.example.com".into()], false).is_err());
        assert!(validate(&["*.example.com".into()], true).is_ok());
        assert!(validate(&["bad_name.example.com".into()], false).is_err());
        assert!(validate(&["localhost".into()], false).is_err());
        assert!(validate(&[], false).is_err());
    }

    #[test]
    fn storage_names() {
        assert_eq!(storage_name("*.example.com"), "_.example.com");
        assert_eq!(storage_name("a/b"), "a_b");
    }
}
