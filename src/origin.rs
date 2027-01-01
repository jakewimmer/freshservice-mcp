// pattern: Functional Core
//! Tenant origin policy: turn the configured tenant value into the fixed
//! HTTPS origin every tenant request uses.
//!
//! The value may be a bare tenant hostname or a pasted URL. Both forms are
//! reduced to a lowercase hostname: URL forms (case-insensitive `http` or
//! `https`, an optional literal `:443`, and any path, query, or fragment)
//! contribute only their authority, inspected raw before any URL
//! normalization. Anything else — other schemes, protocol-relative input,
//! other ports (including explicit HTTP `:80`) and empty ports, userinfo,
//! control characters, backslashes, encoded authority bytes, IP literals in
//! any numeric spelling, single-label names, invalid DNS labels, trailing
//! dots, the Freshservice apex, nested tenants, and freshservice.com suffix
//! lookalikes — is rejected before any network use.
//!
//! [`classify`] sorts valid input into canonical `<tenant>.freshservice.com`
//! hostnames (origin known without any network use) and custom portal
//! hostnames (tenant discovered at startup). [`tenant_origin`] builds the
//! strict canonical HTTPS origin synchronously and never accepts a custom
//! portal.

use reqwest::Url;

use crate::error::Error;

/// The registrable domain every tenant hostname must sit under.
const PARENT_DOMAIN: [&str; 2] = ["freshservice", "com"];

/// Longest accepted hostname.
const MAX_DOMAIN_LEN: usize = 253;

/// Classification of a syntactically valid tenant value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedDomain {
    /// Canonical `<tenant>.freshservice.com`: the HTTPS origin is known
    /// without any network use.
    Canonical { host: String },
    /// A trusted custom portal hostname: the tenant behind it is only known
    /// after portal discovery at startup.
    Custom { host: String },
}

/// Classify a tenant value into its canonical and custom-portal shapes.
///
/// The returned host is lowercase and carries no scheme, port, path, query,
/// or fragment. Family checks reject the Freshservice apex, nested hosts
/// under freshservice.com, and any host carrying the freshservice.com label
/// pair somewhere other than a canonical tenant suffix.
pub fn classify(raw: &str) -> Result<ParsedDomain, Error> {
    let host = normalize(raw)?;
    if host == "freshservice.com" {
        return Err(Error::InvalidDomain {
            reason: "the Freshservice apex domain is not a tenant hostname".to_owned(),
        });
    }
    if host.ends_with(".freshservice.com") {
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() != PARENT_DOMAIN.len() + 1 {
            return Err(Error::InvalidDomain {
                reason: "nested hostnames under freshservice.com are not tenant hostnames"
                    .to_owned(),
            });
        }
        validate_tenant_label(labels[0])?;
        return Ok(ParsedDomain::Canonical { host });
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.windows(2).any(|pair| pair == PARENT_DOMAIN) {
        return Err(Error::InvalidDomain {
            reason: "hostnames containing the freshservice.com label pair outside a canonical \
                     tenant suffix are not accepted"
                .to_owned(),
        });
    }
    Ok(ParsedDomain::Custom { host })
}

/// Validate the configured domain and return the fixed HTTPS origin.
///
/// Only canonical `<tenant>.freshservice.com` input builds an origin here,
/// synchronously; a custom portal hostname needs startup discovery and is
/// rejected with guidance to supply the canonical tenant hostname.
pub fn tenant_origin(raw: &str) -> Result<(String, Url), Error> {
    match classify(raw)? {
        ParsedDomain::Canonical { host } => build_origin(&host),
        ParsedDomain::Custom { host } => Err(Error::InvalidDomain {
            reason: format!(
                "the domain {host:?} is not a canonical <tenant>.freshservice.com hostname; \
                 set FRESHSERVICE_DOMAIN to the tenant hostname"
            ),
        }),
    }
}

/// Build the strict canonical HTTPS origin for a lowercase tenant hostname.
fn build_origin(domain: &str) -> Result<(String, Url), Error> {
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
    Ok((domain.to_owned(), origin))
}

/// Reduce the raw input to a lowercase validated hostname.
fn normalize(raw: &str) -> Result<String, Error> {
    if raw.chars().any(char::is_control) {
        return Err(Error::InvalidDomain {
            reason: "the domain must not contain control characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidDomain {
            reason: "the domain is empty".to_owned(),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::InvalidDomain {
            reason: "the domain must not contain control characters".to_owned(),
        });
    }
    if trimmed.contains('\\') {
        return Err(Error::InvalidDomain {
            reason: "the domain must not contain backslashes".to_owned(),
        });
    }
    let lowered = trimmed.to_ascii_lowercase();
    // A pasted URL contributes its authority only. Every other scheme, and
    // protocol-relative input, is refused: without http/https the input must
    // be a bare authority with no ambient delimiters at all.
    let authority = if let Some(rest) = lowered
        .strip_prefix("https://")
        .or_else(|| lowered.strip_prefix("http://"))
    {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        &rest[..end]
    } else if lowered.contains("://") {
        let scheme = lowered.split("://").next().unwrap_or_default();
        return Err(Error::InvalidDomain {
            reason: format!(
                "the scheme {scheme:?} is not accepted; use https or the bare tenant hostname"
            ),
        });
    } else {
        if lowered.contains(['/', '?', '#']) {
            return Err(Error::InvalidDomain {
                reason: "a bare domain must be a plain hostname; paste the full URL to include \
                         a path"
                    .to_owned(),
            });
        }
        &lowered
    };
    // The port is either absent or the literal :443. Any other spelling —
    // :80, :8443, an empty port, or padded digits — is refused on the raw
    // authority before URL normalization could canonicalize it away.
    let host = match authority.strip_suffix(":443") {
        Some(host) => host,
        None if authority.contains(':') => {
            return Err(Error::InvalidDomain {
                reason: "only the default HTTPS port 443 is accepted".to_owned(),
            });
        }
        None => authority,
    };
    if host.is_empty() {
        return Err(Error::InvalidDomain {
            reason: "the domain is empty".to_owned(),
        });
    }
    if host.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidDomain {
            reason: "the domain is too long".to_owned(),
        });
    }
    validate_hostname(host)?;
    Ok(host.to_owned())
}

/// Validate a full hostname: at least two LDH labels of 1-63 characters, no
/// all-numeric label set (decimal, hex, or octal address spellings), and a
/// final label containing a letter.
pub(crate) fn validate_hostname(host: &str) -> Result<(), Error> {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err(Error::InvalidDomain {
            reason: "the hostname must have at least two labels".to_owned(),
        });
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidDomain {
                reason: "every DNS label must be 1 to 63 characters".to_owned(),
            });
        }
        let bytes = label.as_bytes();
        let inner_ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        let edge_ok = |b: u8| b.is_ascii_alphanumeric();
        if !edge_ok(bytes[0])
            || !edge_ok(bytes[bytes.len() - 1])
            || !bytes.iter().all(|b| inner_ok(*b))
        {
            return Err(Error::InvalidDomain {
                reason: "DNS labels must contain only letters, digits, and inner hyphens"
                    .to_owned(),
            });
        }
    }
    let numeric = |label: &str| label.bytes().all(|b| b.is_ascii_digit());
    let hex_form = |label: &str| {
        label.len() > 2
            && label.starts_with("0x")
            && label[2..].bytes().all(|b| b.is_ascii_hexdigit())
    };
    if labels.iter().all(|label| numeric(label) || hex_form(label)) {
        return Err(Error::InvalidDomain {
            reason: "numeric address forms are not accepted; supply a DNS hostname".to_owned(),
        });
    }
    Ok(())
}

/// Validate the single tenant label: 1-63 characters of letters, digits, and
/// inner hyphens, starting and ending with a letter or digit.
pub(crate) fn validate_tenant_label(label: &str) -> Result<(), Error> {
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

    fn canonical(raw: &str) -> String {
        match classify(raw) {
            Ok(ParsedDomain::Canonical { host }) => host,
            other => panic!("{raw:?} must classify as canonical: {other:?}"),
        }
    }

    fn custom(raw: &str) -> String {
        match classify(raw) {
            Ok(ParsedDomain::Custom { host }) => host,
            other => panic!("{raw:?} must classify as a custom portal: {other:?}"),
        }
    }

    fn unparseable(raw: &str) -> Error {
        classify(raw).expect_err(&format!("{raw:?} must be rejected"))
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
    fn accepts_pasted_tenant_urls_keeping_only_the_host() {
        for raw in [
            "https://mycompany.freshservice.com",
            "HTTPS://MyCompany.Freshservice.COM",
            "http://mycompany.freshservice.com",
            "https://mycompany.freshservice.com:443",
            "https://mycompany.freshservice.com/",
            "https://mycompany.freshservice.com/support/login",
            "https://mycompany.freshservice.com/a/b/c?x=1&y=2#frag",
            "mycompany.freshservice.com:443",
            "  https://mycompany.freshservice.com/freshservice/login  ",
        ] {
            assert_eq!(
                canonical(raw),
                "mycompany.freshservice.com",
                "classify: {raw:?}"
            );
            assert_eq!(
                origin_of(raw),
                "https://mycompany.freshservice.com/",
                "tenant_origin: {raw:?}"
            );
        }
    }

    #[test]
    fn classifies_custom_portals_without_freshservice_family() {
        assert_eq!(custom("support.mycompany.com"), "support.mycompany.com");
        assert_eq!(
            custom("https://Support.MyCompany.Com:443/helpdesk"),
            "support.mycompany.com"
        );
        assert_eq!(
            custom("helpdesk.internal.example"),
            "helpdesk.internal.example"
        );
        // A custom portal never masquerades as a canonical tenant origin.
        assert!(tenant_origin("support.mycompany.com").is_err());
    }

    #[test]
    fn rejects_ports_schemes_and_authority_tricks() {
        for hostile in [
            // Non-443 ports, empty ports, and padded port spellings.
            "https://mycompany.freshservice.com:80",
            "http://mycompany.freshservice.com:80/",
            "https://mycompany.freshservice.com:8443/",
            "https://mycompany.freshservice.com:/path",
            "mycompany.freshservice.com:0443",
            // Unsupported and protocol-relative schemes.
            "ftp://mycompany.freshservice.com",
            "file://mycompany.freshservice.com",
            "javascript://mycompany.freshservice.com",
            "//mycompany.freshservice.com",
            // Userinfo and encoded authority delimiters.
            "user@mycompany.freshservice.com",
            "https://user@mycompany.freshservice.com/",
            "https://user:pass@mycompany.freshservice.com/",
            "https://mycompany.freshservice.com%2F.evil.test",
            "https://mycomp%61ny.freshservice.com/",
            // Bare-form ambient parts: without a scheme the input must be a
            // plain authority, so paths, queries, and fragments stay rejected.
            "mycompany.freshservice.com/api/v2",
            "mycompany.freshservice.com?x=1",
            "mycompany.freshservice.com#frag",
            r"mycompany.freshservice.com\evil",
            r"https://mycompany.freshservice.com\evil",
            "mycompany.freshservice.com%2F",
            "my company.freshservice.com",
        ] {
            assert!(
                matches!(unparseable(hostile), Error::InvalidDomain { .. }),
                "{hostile}: must be rejected"
            );
            let err = rejected(hostile);
            assert!(
                matches!(err, Error::InvalidDomain { .. }),
                "{hostile}: {err}"
            );
        }
        // Control characters are refused in every raw-input position,
        // including boundaries that trim() would otherwise remove.
        for hostile in [
            "https://mycompany.freshservice.com/\u{0}",
            "https://mycompany.freshservice.com\u{7f}",
            "mycompany.freshservice.com\u{1}",
            "\nmycompany.freshservice.com",
            "mycompany.freshservice.com\r",
            "\tmycompany.freshservice.com",
            "https://mycompany.freshservice.com\n",
            "https://mycompany.freshservice.com/\r",
            "\thttps://mycompany.freshservice.com",
            "\rmycompany.freshservice.com",
            "mycompany.freshservice.com\t",
            "https://mycompany.freshservice.com\r",
        ] {
            assert!(
                matches!(unparseable(hostile), Error::InvalidDomain { .. }),
                "{hostile:?}: must be rejected"
            );
        }
    }

    #[test]
    fn rejects_ip_and_nonstandard_numeric_forms() {
        for hostile in [
            "127.0.0.1",
            "https://127.0.0.1/",
            "https://8.8.8.8/support/login",
            "192.168.1.1",
            "[::1]",
            "https://[::1]/",
            // Integer, hex, and octal spellings of IPv4 literals.
            "2130706433",
            "0x7f.0.0.1",
            "0x7f000001",
            "0177.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
        ] {
            assert!(
                matches!(unparseable(hostile), Error::InvalidDomain { .. }),
                "{hostile}: must be rejected"
            );
        }
    }

    #[test]
    fn rejects_dns_shape_violations() {
        for hostile in [
            "localhost",
            "mycompany",
            "mycompany.freshservice.com.",
            // Freshservice family: apex, nested tenants, and lookalikes.
            "freshservice.com",
            "freshservice.com:443",
            "a.b.freshservice.com",
            "freshservice.com.evil.test",
            "mycompany.freshservice.com.evil.test",
            "www.freshservice.com.attacker.test",
            ".freshservice.com",
            "mycompany..freshservice.com",
            "-mycompany.freshservice.com",
            "mycompany-.freshservice.com",
            "my_company.freshservice.com",
            "-a.b.test",
            "a-.b.test",
            "a_b.test",
        ] {
            assert!(
                matches!(unparseable(hostile), Error::InvalidDomain { .. }),
                "{hostile}: must be rejected"
            );
        }
        // Not freshservice-family at all: these classify as custom portals,
        // but they can never build a canonical tenant origin synchronously.
        for raw in ["evil-freshservice.com", "mycompany.freshservice.org"] {
            custom(raw);
            assert!(
                tenant_origin(raw).is_err(),
                "{raw} must not build an origin"
            );
        }
    }

    #[test]
    fn rejects_empty_and_oversized() {
        assert!(matches!(rejected(""), Error::InvalidDomain { .. }));
        assert!(matches!(rejected("   "), Error::InvalidDomain { .. }));
        let long = format!("{}.freshservice.com", "a".repeat(64));
        assert!(matches!(rejected(&long), Error::InvalidDomain { .. }));
        let long_custom = format!("{}.example.test", "b".repeat(64));
        assert!(matches!(
            unparseable(&long_custom),
            Error::InvalidDomain { .. }
        ));
    }
}
