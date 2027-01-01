// pattern: Functional Core + Imperative Shell
//! Custom-portal tenant discovery.
//!
//! A trusted custom portal hostname (any syntactically valid DNS name the
//! operator configured that is not a canonical tenant) is resolved to its
//! Freshservice tenant with exactly one anonymous GET of the fixed portal
//! login path. The peer must answer with a redirect (301, 302, 303, 307, or
//! 308) whose unique absolute HTTPS Location points at one org label under
//! `myfreshworks.com` on the fixed `/oauth/authorize` path and carries the
//! three authorization hints Freshservice's sign-in flow emits:
//!
//! - `target_portal`: the HTTPS tenant root,
//! - `hd`: the bare tenant label,
//! - `redirect_uri`: the HTTPS same-tenant `/freshid/authorize_callback`
//!   callback, which may carry a nested query.
//!
//! The outer query is decoded exactly once; duplicate decoded required keys,
//! malformed escapes, double encoding, disagreements between the three hints,
//! userinfo, fragments, dot-segment path tricks, and non-443 ports all fail
//! closed. The API origin is rebuilt from the matching tenant name only.
//!
//! Transport integrity mirrors attachment downloads: one absolute DNS lookup
//! whose full answer set must be public, the validated addresses pinned into
//! the client so the dialer never re-resolves, SNI and hostname verification
//! preserved, no credentials, no cookies, no redirects, no proxy, and one
//! five-second deadline covering the lookup, TLS, and response headers. The
//! response body is ignored entirely.
//!
//! The redirect hints are an authorized planning observation of the live
//! portal flow, not a documented guarantee; a portal that does not emit this
//! shape fails startup with guidance to configure the canonical tenant
//! hostname instead.

use std::net::SocketAddr;
use std::time::Duration;

use reqwest::Url;

use crate::error::Error;
use crate::origin::{self, ParsedDomain};

/// The fixed portal login path the single discovery GET targets.
pub const LOGIN_PATH: &str = "/support/login";

/// The one deadline covering DNS, TLS, and response headers.
pub const DISCOVERY_DEADLINE: Duration = Duration::from_secs(5);

/// The myfreshworks registrable domain the Location authority must sit under.
const PORTAL_FAMILY_SUFFIX: &str = ".myfreshworks.com";

/// The fixed authorize path on the myfreshworks host.
const AUTHORIZE_PATH: &str = "/oauth/authorize";

/// The fixed callback path the redirect_uri hint must name.
const CALLBACK_PATH: &str = "/freshid/authorize_callback";

/// The redirect query keys that must each appear exactly once when decoded.
const REQUIRED_HINTS: [&str; 3] = ["target_portal", "hd", "redirect_uri"];

fn absolute_lookup_name(host: &str) -> String {
    format!("{host}.")
}

/// The canonical tenant hostname a custom portal resolves to, formatted as
/// `<tenant>.freshservice.com`.
pub async fn resolve_custom_portal(host: &str) -> Result<String, Error> {
    let future = async {
        // The trailing dot makes this resolver query absolute, avoiding search-domain suffixing.
        // Classification and pinning still use the full answer set for the bare host.
        let absolute_host = absolute_lookup_name(host);
        let resolved = tokio::net::lookup_host((absolute_host.as_str(), 443u16))
            .await
            .map_err(|_| Error::DnsRejected {
                reason: "the portal host could not be resolved".to_owned(),
            })?;
        let mut answers = Vec::new();
        for socket in resolved {
            answers.push(socket.ip());
        }
        let pinned = crate::download::classify_addresses(&answers)?;
        let sockets: Vec<SocketAddr> = pinned
            .iter()
            .map(|addr| SocketAddr::new(*addr, 443))
            .collect();
        request_login_redirect(host, &sockets, None).await
    };
    tokio::time::timeout(DISCOVERY_DEADLINE, future)
        .await
        .map_err(|_| Error::Timeout)?
}

/// Resolve the portal through explicitly pinned socket addresses.
///
/// Intended for loopback test doubles: tests inject the controlled peer's
/// addresses (and, via `extra_root_der`, the test-only trusted CA) after the
/// production classification would have run. The production entry point
/// derives its sockets from the classified DNS answers and never supplies
/// either override.
#[doc(hidden)]
pub async fn resolve_custom_portal_pinned(
    host: &str,
    pinned: &[SocketAddr],
    extra_root_der: Option<&[u8]>,
) -> Result<String, Error> {
    tokio::time::timeout(
        DISCOVERY_DEADLINE,
        request_login_redirect(host, pinned, extra_root_der),
    )
    .await
    .map_err(|_| Error::Timeout)?
}

/// Perform the single anonymous GET and extract the tenant from the redirect.
async fn request_login_redirect(
    host: &str,
    pinned: &[SocketAddr],
    extra_root_der: Option<&[u8]>,
) -> Result<String, Error> {
    let url = Url::parse(&format!("https://{host}{LOGIN_PATH}")).map_err(|_| Error::ClientInit)?;
    let mut builder = crate::http::client_builder();
    builder = builder.resolve_to_addrs(host, pinned);
    if let Some(root) = extra_root_der {
        // tls_certs_only, not add_root_certificate: see fetch_storage — the
        // Windows platform verifier cannot validate an in-memory root, so a
        // supplied test root replaces the store outright.
        let cert = reqwest::Certificate::from_der(root).map_err(|_| Error::ClientInit)?;
        builder = builder.tls_certs_only(vec![cert]);
    }
    let client = builder.build().map_err(|_| Error::ClientInit)?;
    // Anonymous: no authorization header, no cookies, no query, no redirects,
    // no proxy — all guaranteed by the shared builder plus this call shape.
    let response = client.get(url).send().await.map_err(|_| Error::Connect)?;
    let status = response.status().as_u16();
    // The body is ignored entirely; only the redirect line matters.
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(Error::DestinationNotAllowed {
            reason: format!(
                "the portal login answered HTTP {status} instead of a redirect to the \
                 Freshservice sign-in"
            ),
        });
    }
    let mut locations = response.headers().get_all(reqwest::header::LOCATION).iter();
    let location = locations
        .next()
        .ok_or_else(|| Error::DestinationNotAllowed {
            reason: "the redirect carries no Location header".to_owned(),
        })?;
    if locations.next().is_some() {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect carries more than one Location header".to_owned(),
        });
    }
    let location = location
        .to_str()
        .map_err(|_| Error::DestinationNotAllowed {
            reason: "the Location header is not valid ASCII".to_owned(),
        })?;
    tenant_from_location(location)
}

/// A strictly parsed HTTPS URL from a discovery hint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StrictUrl {
    host: String,
    path: String,
    query: Option<String>,
}

/// Parse one decoded hint URL, inspecting the raw authority before any URL
/// normalization: userinfo, encoded authority or path bytes, ports other than
/// the literal `:443`, fragments, and raw dot segments all fail closed. The host is
/// lowercase and fully validated as a DNS name.
fn parse_strict_https_url(raw: &str, allow_query: bool) -> Result<StrictUrl, Error> {
    let reject = |reason: &str| {
        Err(Error::DestinationNotAllowed {
            reason: reason.to_owned(),
        })
    };
    if raw.chars().any(char::is_control) {
        return reject("the URL must not contain control characters");
    }
    if raw.contains('\\') {
        return reject("the URL must not contain backslashes");
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return reject("only absolute https URLs are accepted");
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return reject("the URL must not carry userinfo");
    }
    if authority.contains('%') {
        return reject("the URL must not carry encoded authority bytes");
    }
    let host_raw = if let Some(host) = authority.strip_suffix(":443") {
        if host.contains(':') {
            return reject("only the default HTTPS port 443 is accepted");
        }
        host
    } else if authority.contains(':') {
        return reject("only the default HTTPS port 443 is accepted");
    } else {
        authority
    };
    if host_raw.is_empty() {
        return reject("the URL carries no host");
    }
    let host = host_raw.to_ascii_lowercase();
    origin::validate_hostname(&host).map_err(|_| Error::DestinationNotAllowed {
        reason: "the URL host is not a valid DNS name".to_owned(),
    })?;
    if rest.contains('#') {
        return reject("the URL must not carry a fragment");
    }
    let after = &rest[end..];
    let (path, query) = match after.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (after, None),
    };
    if !allow_query && query.is_some() {
        return reject("the URL must not carry a query");
    }
    if path.contains('%') {
        return reject("the URL path must not carry encoded bytes");
    }
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            return reject("the URL path must not contain dot segments");
        }
    }
    Ok(StrictUrl {
        host,
        path: path.to_owned(),
        query: query.map(str::to_owned),
    })
}

/// Decode one form component exactly once, rejecting malformed escapes and
/// non-UTF-8 results while preserving any remaining percent text.
fn decode_component_once(raw: &str) -> Result<String, Error> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return Err(Error::DestinationNotAllowed {
                        reason: "the redirect query contains a malformed percent escape".to_owned(),
                    });
                }
                let high = hex_value(bytes[index + 1]);
                let low = hex_value(bytes[index + 2]);
                out.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| Error::DestinationNotAllowed {
        reason: "the redirect query must be valid UTF-8 after decoding".to_owned(),
    })?;
    Ok(decoded)
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

/// Decode the outer query exactly once into ordered pairs.
fn decode_query_once(query: &str) -> Result<Vec<(String, String)>, Error> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            return Err(Error::DestinationNotAllowed {
                reason: "the redirect query contains an empty member".to_owned(),
            });
        }
        let (raw_key, raw_value) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((
            decode_component_once(raw_key)?,
            decode_component_once(raw_value)?,
        ));
    }
    Ok(pairs)
}

/// Extract the canonical tenant hostname from one Location value.
fn tenant_from_location(raw: &str) -> Result<String, Error> {
    let location = parse_strict_https_url(raw, true)?;
    // One valid org label under myfreshworks.com.
    let Some(org) = location.host.strip_suffix(PORTAL_FAMILY_SUFFIX) else {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect host is not under myfreshworks.com".to_owned(),
        });
    };
    if org.is_empty() || org.contains('.') {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect host must carry exactly one org label under myfreshworks.com"
                .to_owned(),
        });
    }
    origin::validate_tenant_label(org).map_err(|_| Error::DestinationNotAllowed {
        reason: "the redirect org label is not a valid DNS label".to_owned(),
    })?;
    if location.path != AUTHORIZE_PATH {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect path is not the Freshservice authorize path".to_owned(),
        });
    }
    let query = match location.query.as_deref() {
        Some(query) if !query.is_empty() => query,
        _ => {
            return Err(Error::DestinationNotAllowed {
                reason: "the redirect carries no authorization hints".to_owned(),
            });
        }
    };
    let mut hints: [(bool, String); 3] = std::array::from_fn(|_| (false, String::new()));
    for (key, value) in decode_query_once(query)? {
        let Some(slot) = REQUIRED_HINTS.iter().position(|name| *name == key) else {
            // Unrelated OAuth parameters (state, scope, ...) are tolerated.
            continue;
        };
        if hints[slot].0 {
            return Err(Error::DestinationNotAllowed {
                reason: format!(
                    "the redirect carries duplicate {} hints",
                    REQUIRED_HINTS[slot]
                ),
            });
        }
        hints[slot] = (true, value);
    }
    for (index, (present, _)) in hints.iter().enumerate() {
        if !present {
            return Err(Error::DestinationNotAllowed {
                reason: format!("the redirect carries no {} hint", REQUIRED_HINTS[index]),
            });
        }
    }
    let tenant = tenant_from_hints(&hints[0].1, &hints[1].1, &hints[2].1)?;
    Ok(tenant)
}

/// Cross-check the three decoded hints and return the tenant they agree on.
fn tenant_from_hints(target_portal: &str, hd: &str, redirect_uri: &str) -> Result<String, Error> {
    // target_portal: the HTTPS tenant root.
    let target = parse_strict_https_url(target_portal, false)?;
    if !matches!(target.path.as_str(), "" | "/") {
        return Err(Error::DestinationNotAllowed {
            reason: "the target_portal hint must be the tenant root URL".to_owned(),
        });
    }
    let tenant = tenant_of_host(&target.host)?;
    // redirect_uri: the same tenant's fixed callback, query optional.
    let callback = parse_strict_https_url(redirect_uri, true)?;
    if callback.path != CALLBACK_PATH {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect_uri hint is not the Freshservice authorize callback".to_owned(),
        });
    }
    let callback_tenant = tenant_of_host(&callback.host)?;
    if callback_tenant != tenant {
        return Err(Error::DestinationNotAllowed {
            reason: "the redirect_uri hint names a different tenant".to_owned(),
        });
    }
    // hd: the bare tenant label, matching the other hints.
    origin::validate_tenant_label(hd).map_err(|_| Error::DestinationNotAllowed {
        reason: "the hd hint is not a bare tenant label".to_owned(),
    })?;
    let expected_label = tenant
        .strip_suffix(".freshservice.com")
        .expect("canonical tenant host");
    if hd != expected_label {
        return Err(Error::DestinationNotAllowed {
            reason: "the hd hint names a different tenant".to_owned(),
        });
    }
    Ok(tenant)
}

/// Require that a validated host is a canonical Freshservice tenant.
fn tenant_of_host(host: &str) -> Result<String, Error> {
    match origin::classify(host)? {
        ParsedDomain::Canonical { host } => Ok(host),
        ParsedDomain::Custom { .. } => Err(Error::DestinationNotAllowed {
            reason: "the hint host is not a Freshservice tenant hostname".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "mycompany";

    #[test]
    fn resolver_lookup_name_is_absolute_without_changing_the_host() {
        let host = "portal.example.test";
        assert_eq!(absolute_lookup_name(host), "portal.example.test.");
        assert_eq!(host, "portal.example.test");
    }

    /// The documented redirect shape: one org label under myfreshworks.com
    /// on /oauth/authorize, with the three matching tenant hints.
    fn documented_location(tenant: &str, org: &str) -> String {
        format!(
            "https://{org}.myfreshworks.com/oauth/authorize?\
             client_id=abc&response_type=code&\
             target_portal=https%3A%2F%2F{tenant}.freshservice.com%2F&\
             hd={tenant}&\
             redirect_uri=https%3A%2F%2F{tenant}.freshservice.com%2Ffreshid%2F\
             authorize_callback%3Fstate%3Dxyz"
        )
    }

    fn tenant_of(raw: &str) -> String {
        tenant_from_location(raw).unwrap_or_else(|e| panic!("{raw:?} must resolve a tenant: {e}"))
    }

    fn rejected(raw: &str) -> Error {
        tenant_from_location(raw).expect_err(&format!("{raw:?} must be rejected"))
    }

    #[test]
    fn accepts_the_documented_redirect_shape() {
        assert_eq!(
            tenant_of(&documented_location(TENANT, "org")),
            format!("{TENANT}.freshservice.com")
        );
        // Extra unrelated OAuth parameters, a nested callback query, an
        // empty callback query marker, a :443 Location port, and uppercase
        // hosts are all tolerated.
        let tolerant = format!(
            "https://Org.MyFreshworks.com:443/oauth/authorize?\
             scope=freshid&state=s%2Fx&\
             target_portal=https%3A%2F%2F{TENANT}.freshservice.com&\
             hd={TENANT}&\
             redirect_uri=https%3A%2F%2F{TENANT}.freshservice.com%2Ffreshid%2F\
             authorize_callback?"
        );
        assert_eq!(tenant_of(&tolerant), format!("{TENANT}.freshservice.com"));
        let nested_query = format!(
            "https://org.myfreshworks.com/oauth/authorize?\
             target_portal=https%3A%2F%2F{TENANT}.freshservice.com%2F&\
             hd={TENANT}&\
             redirect_uri=https%3A%2F%2F{TENANT}.freshservice.com%2Ffreshid%2F\
             authorize_callback%3Fstate%3Da%252Fb"
        );
        assert_eq!(
            tenant_of(&nested_query),
            format!("{TENANT}.freshservice.com"),
            "encoded values in the optional callback query remain data"
        );
    }

    #[test]
    fn rejects_wrong_redirect_shapes() {
        let good = documented_location(TENANT, "org");
        // Wrong scheme and relative locations.
        for hostile in [
            "http://org.myfreshworks.com/oauth/authorize?x=1",
            "/oauth/authorize?x=1",
            "org.myfreshworks.com/oauth/authorize?x=1",
            "https://org.myfreshworks.com/oauth/authorize",
        ] {
            assert!(matches!(
                rejected(hostile),
                Error::DestinationNotAllowed { .. }
            ));
        }
        // Wrong authority family and labels.
        for hostile in [
            "https://org.evil.test/oauth/authorize?x=1",
            "https://myfreshworks.com/oauth/authorize?x=1",
            "https://a.b.myfreshworks.com/oauth/authorize?x=1",
            "https://myfreshworks.com.evil.test/oauth/authorize?x=1",
            "https://org.myfreshworks.org/oauth/authorize?x=1",
            "https://-org.myfreshworks.com/oauth/authorize?x=1",
        ] {
            assert!(
                matches!(rejected(hostile), Error::DestinationNotAllowed { .. }),
                "{hostile}"
            );
        }
        // Wrong path, port, userinfo, and fragment.
        for hostile in [
            "https://org.myfreshworks.com/oauth/auth?x=1",
            "https://org.myfreshworks.com/oauth/authorize/",
            "https://org.myfreshworks.com/other/oauth/authorize?x=1",
            "https://org.myfreshworks.com:8443/oauth/authorize?x=1",
            "https://org.myfreshworks.com:/oauth/authorize?x=1",
            "https://user@org.myfreshworks.com/oauth/authorize?x=1",
            "https://org.myfreshworks.com/oauth/authorize?x=1#frag",
            "https://org%2Ex.myfreshworks.com/oauth/authorize?x=1",
        ] {
            assert!(
                matches!(rejected(hostile), Error::DestinationNotAllowed { .. }),
                "{hostile}"
            );
        }
        let _ = good;
    }

    #[test]
    fn rejects_broken_or_disagreeing_hints() {
        let tenant = format!("{TENANT}.freshservice.com");
        let target = format!("target_portal=https%3A%2F%2F{tenant}%2F");
        let callback =
            format!("redirect_uri=https%3A%2F%2F{tenant}%2Ffreshid%2Fauthorize_callback");
        let authorize = "https://org.myfreshworks.com/oauth/authorize?";
        // Missing, duplicated, and malformed required hints.
        for hostile in [
            format!("{authorize}hd={TENANT}&{callback}"),
            format!("{authorize}{target}&{callback}"),
            format!("{authorize}{target}&hd={TENANT}"),
            format!("{authorize}{target}&hd={TENANT}&hd={TENANT}&{callback}"),
            format!("{authorize}{target}&hd={TENANT}&{callback}&hd=other"),
        ] {
            assert!(
                matches!(rejected(&hostile), Error::DestinationNotAllowed { .. }),
                "{hostile}"
            );
        }
        // Malformed and double-encoded values.
        for hostile in [
            format!("{authorize}target_portal=https%3A%2F%2F&hd={TENANT}&{callback}"),
            format!("{authorize}target_portal=https:%%2F&hd={TENANT}&{callback}"),
            format!(
                "{authorize}target_portal=https%253A%252F%252F{tenant}%252F&hd={TENANT}&{callback}"
            ),
            // Encoded callback path segments must not normalize into another path.
            format!(
                "{authorize}{target}&hd={TENANT}&redirect_uri=https%3A%2F%2F{tenant}%2Ffreshid%2F%252e%252e%2Fauthorize_callback"
            ),
            // The component decoder only removes one outer layer; escaped authority bytes stay invalid.
            format!(
                "{authorize}target_portal=https%3A%2F%2F%252F{tenant}%2F&hd={TENANT}&{callback}"
            ),
        ] {
            assert!(
                matches!(rejected(&hostile), Error::DestinationNotAllowed { .. }),
                "{hostile}"
            );
        }
        // Disagreements and wrong shapes inside the hints.
        for hostile in [
            // hd disagrees.
            format!("{authorize}{target}&hd=othercompany&{callback}"),
            // redirect_uri names another tenant.
            format!(
                "{authorize}{target}&hd={TENANT}&redirect_uri=https%3A%2F%2Fothercompany.\
                 freshservice.com%2Ffreshid%2Fauthorize_callback"
            ),
            // redirect_uri on the wrong path.
            format!(
                "{authorize}{target}&hd={TENANT}&redirect_uri=https%3A%2F%2F{tenant}%2Ffreshid"
            ),
            // target_portal beyond the root.
            format!("{authorize}target_portal=https%3A%2F%2F{tenant}%2Fhd&hd={TENANT}&{callback}"),
            // target_portal with a query.
            format!(
                "{authorize}target_portal=https%3A%2F%2F{tenant}%2F%3Fx%3D1&hd={TENANT}&{callback}"
            ),
            // target_portal over plain HTTP.
            format!("{authorize}target_portal=http%3A%2F%2F{tenant}%2F&hd={TENANT}&{callback}"),
            // target_portal with a non-443 port.
            format!(
                "{authorize}target_portal=https%3A%2F%2F{tenant}%3A8443%2F&hd={TENANT}&{callback}"
            ),
            // target_portal with userinfo.
            format!(
                "{authorize}target_portal=https%3A%2F%2Fuser%40{tenant}%2F&hd={TENANT}&{callback}"
            ),
            // hd is not a bare label.
            format!("{authorize}{target}&hd={tenant}&{callback}"),
            // Dot segments in the callback path.
            format!(
                "{authorize}{target}&hd={TENANT}&redirect_uri=https%3A%2F%2F{tenant}%2Ffreshid%2F..%2Fauthorize_callback"
            ),
        ] {
            assert!(
                matches!(rejected(&hostile), Error::DestinationNotAllowed { .. }),
                "{hostile}"
            );
        }
    }

    #[test]
    fn resolved_tenant_builds_the_real_client_and_api_base() {
        // The discovery output is a canonical tenant host: building the real
        // configuration and client from it produces the fixed /api/v2/ base.
        let tenant = tenant_of(&documented_location(TENANT, "org"));
        let config = crate::config::Config::from_sources(
            Some(&tenant),
            Some("synthetic-key"),
            Some("tickets"),
            None,
            None,
            None,
        )
        .expect("resolved tenant builds a config");
        let client = crate::http::TenantClient::new(&config).expect("client builds");
        assert_eq!(
            client.api_base().as_str(),
            format!("https://{tenant}/api/v2"),
            "the discovered tenant must drive the fixed API base"
        );
        let request_url = client
            .build_url(&["tickets"], &[])
            .expect("first-request URL builds");
        assert_eq!(
            request_url.as_str(),
            format!("https://{tenant}/api/v2/tickets")
        );
    }
}
