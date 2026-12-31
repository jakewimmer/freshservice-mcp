// pattern: Functional Core
//! Tenant origin policy: turn the configured bare tenant hostname into the
//! fixed HTTPS origin every tenant request uses.
//!
//! The value must be a bare tenant hostname under freshservice.com: exactly
//! `<tenant>.freshservice.com`, lowercase-normalized, with no URL syntax, no
//! port, no userinfo, no path, query, or fragment, no encoded characters, and
//! no backslashes. Anything else is rejected before any network use.

use reqwest::Url;

use crate::error::Error;

/// The registrable domain every tenant hostname must sit under.
const PARENT_DOMAIN: [&str; 2] = ["freshservice", "com"];

/// Longest accepted hostname.
const MAX_DOMAIN_LEN: usize = 253;

/// Validate the configured domain and return the fixed HTTPS origin.
///
/// The returned URL carries the scheme and host only: `https://<domain>`.
pub fn tenant_origin(raw: &str) -> Result<(String, Url), Error> {
    let domain = normalize(raw)?;
    let origin = Url::parse(&format!("https://{domain}/")).map_err(|_| Error::InvalidDomain {
        reason: format!("hostname {domain:?} did not produce a valid origin"),
    })?;
    // Belt and braces: the parsed origin must round-trip to exactly the
    // normalized host with no path, query, fragment, port, or userinfo.
    let host = origin.host_str().unwrap_or_default();
    if host != domain
        || origin.path() != "/"
        || origin.port().is_some()
        || !origin.username().is_empty()
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(Error::InvalidDomain {
            reason: format!("hostname {domain:?} did not round-trip to a clean origin"),
        });
    }
    Ok((domain, origin))
}

/// Normalize and structurally validate the tenant hostname.
fn normalize(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidDomain {
            reason: "the domain is empty".to_owned(),
        });
    }
    if trimmed.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidDomain {
            reason: "the domain is too long".to_owned(),
        });
    }
    let lowered = trimmed.to_ascii_lowercase();
    // A single forbidden character rules out URL syntax, ports, userinfo,
    // encoded escapes, backslashes, and whitespace in one pass.
    for ch in lowered.chars() {
        let allowed =
            ch.is_ascii_digit() || ch.is_ascii_lowercase() || ch == '-' || ch == '.' || ch == '_';
        if !allowed {
            return Err(Error::InvalidDomain {
                reason: format!(
                    "the domain must be a bare hostname like mycompany.freshservice.com; found forbidden character {ch:?}"
                ),
            });
        }
    }
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() != PARENT_DOMAIN.len() + 1 {
        return Err(Error::InvalidDomain {
            reason: "the domain must have exactly three labels: <tenant>.freshservice.com"
                .to_owned(),
        });
    }
    let (tenant, parent) = labels.split_first().expect("labels is nonempty");
    if parent != PARENT_DOMAIN {
        return Err(Error::InvalidDomain {
            reason: "the domain must end in freshservice.com".to_owned(),
        });
    }
    validate_tenant_label(tenant)?;
    Ok(lowered)
}

/// Validate the single tenant label: 1-63 characters of letters, digits, and
/// inner hyphens, starting and ending with a letter or digit.
fn validate_tenant_label(label: &str) -> Result<(), Error> {
    if label.is_empty() || label.len() > 63 {
        return Err(Error::InvalidDomain {
            reason: "the tenant label must be 1 to 63 characters".to_owned(),
        });
    }
    let bytes = label.as_bytes();
    let inner_ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let edge_ok = |b: u8| b.is_ascii_alphanumeric();
    if !edge_ok(bytes[0]) || !edge_ok(bytes[bytes.len() - 1]) || !bytes.iter().all(|b| inner_ok(*b))
    {
        return Err(Error::InvalidDomain {
            reason: "the tenant label must contain only letters, digits, and inner hyphens"
                .to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin_of(raw: &str) -> String {
        tenant_origin(raw)
            .map(|(_, url)| url.to_string())
            .unwrap_or_else(|e| panic!("{raw:?} must be accepted: {e}"))
    }

    fn rejected(raw: &str) -> Error {
        tenant_origin(raw).expect_err(&format!("{raw:?} must be rejected"))
    }

    #[test]
    fn accepts_bare_tenant_hostname() {
        assert_eq!(
            origin_of("mycompany.freshservice.com"),
            "https://mycompany.freshservice.com/"
        );
        assert_eq!(
            origin_of("  ACME-Corp.Freshservice.Com  "),
            "https://acme-corp.freshservice.com/"
        );
        assert_eq!(
            origin_of("a.freshservice.com"),
            "https://a.freshservice.com/"
        );
        assert_eq!(
            origin_of("123.freshservice.com"),
            "https://123.freshservice.com/"
        );
    }

    #[test]
    fn rejects_url_syntax_and_ambient_parts() {
        for hostile in [
            "https://mycompany.freshservice.com",
            "http://mycompany.freshservice.com",
            "mycompany.freshservice.com/api/v2",
            "mycompany.freshservice.com:443",
            "//mycompany.freshservice.com",
            "user@mycompany.freshservice.com",
            "mycompany.freshservice.com?x=1",
            "mycompany.freshservice.com#frag",
            r"mycompany.freshservice.com\evil",
            "mycompany.freshservice.com%2F",
            "my company.freshservice.com",
            "mycompany.freshservice.com.",
        ] {
            let err = rejected(hostile);
            assert!(
                matches!(err, Error::InvalidDomain { .. }),
                "{hostile}: {err}"
            );
        }
    }

    #[test]
    fn rejects_foreign_and_shaped_hosts() {
        for hostile in [
            "freshservice.com",
            "evil-freshservice.com",
            "freshservice.com.evil.test",
            "mycompany.freshservice.org",
            "a.b.freshservice.com",
            "www.freshservice.com.attacker.test",
            ".freshservice.com",
            "mycompany..freshservice.com",
            "-mycompany.freshservice.com",
            "mycompany-.freshservice.com",
            "my_company.freshservice.com",
        ] {
            let err = rejected(hostile);
            assert!(
                matches!(err, Error::InvalidDomain { .. }),
                "{hostile}: {err}"
            );
        }
    }

    #[test]
    fn rejects_empty_and_oversized() {
        assert!(matches!(rejected(""), Error::InvalidDomain { .. }));
        assert!(matches!(rejected("   "), Error::InvalidDomain { .. }));
        let long = format!("{}.freshservice.com", "a".repeat(64));
        assert!(matches!(rejected(&long), Error::InvalidDomain { .. }));
    }
}
