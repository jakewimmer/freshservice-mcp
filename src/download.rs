// pattern: Functional Core + Imperative Shell
//! Attachment download destinations.
//!
//! Tenant attachment metadata may point at tenant-relative routes or at
//! external storage. Freshservice documents no stable storage host family, so
//! this module fails closed: the only external destinations accepted are
//! HTTPS on port 443, the exact host `s3.amazonaws.com`, and the literal
//! path prefix `/cdn.freshgenie.com/data/helpdesk/attachments/production/`
//! followed by a nonempty object key — the tuple shown in the official v2
//! attachment examples. Anything else (regional buckets, sibling hosts, host
//! suffix lookalikes, partial prefixes, userinfo, fragments, dot segments,
//! encoded separators, double encoding) is rejected before any network use.
//!
//! Transport integrity is layered separately from policy: production
//! resolution classifies every DNS answer (all must be public; mixed answers
//! are refused), and the validated addresses are pinned into the client so
//! the dialer never re-resolves. TLS verifies the peer certificate against
//! the original hostname. No credentials ride on storage requests, redirects
//! are disabled, and proxies are disabled by the shared client builder.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::Url;

use crate::error::Error;

/// The only accepted external storage host.
const STORAGE_HOST: &str = "s3.amazonaws.com";

/// The literal path prefix every storage object must sit under.
const STORAGE_PATH_PREFIX: &str = "/cdn.freshgenie.com/data/helpdesk/attachments/production/";

/// A storage URL that passed destination policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStorageUrl {
    url: Url,
    host: String,
}

impl ValidatedStorageUrl {
    /// The validated URL, safe to hand to a transport. It carries no
    /// credentials and is never logged.
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn host(&self) -> &str {
        &self.host
    }
}

/// Apply destination policy to a metadata-supplied storage URL.
///
/// Raw dot-segment syntax (including encoded variants) is rejected on the raw
/// string BEFORE URL parsing: the URL parser normalizes dot segments away,
/// so only a pre-parse check can enforce the plan's no-dot-segments rule.
pub fn validate_storage_url(raw: &str) -> Result<ValidatedStorageUrl, Error> {
    reject_raw_dot_segments(raw)?;
    let url = Url::parse(raw).map_err(|_| Error::DestinationNotAllowed {
        reason: "the attachment URL did not parse".to_owned(),
    })?;
    if url.scheme() != "https" {
        return Err(Error::DestinationNotAllowed {
            reason: "only https storage URLs are accepted".to_owned(),
        });
    }
    if url.port().is_some() {
        return Err(Error::DestinationNotAllowed {
            reason: "only the default https port 443 is accepted".to_owned(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::DestinationNotAllowed {
            reason: "storage URLs must not carry userinfo".to_owned(),
        });
    }
    if url.fragment().is_some() {
        return Err(Error::DestinationNotAllowed {
            reason: "storage URLs must not carry fragments".to_owned(),
        });
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host != STORAGE_HOST {
        return Err(Error::DestinationNotAllowed {
            reason: format!("only the exact host {STORAGE_HOST:?} is accepted (found {host:?})"),
        });
    }
    let path = url.path();
    let Some(key) = path.strip_prefix(STORAGE_PATH_PREFIX) else {
        return Err(Error::DestinationNotAllowed {
            reason: "the path is outside the documented attachment storage prefix".to_owned(),
        });
    };
    validate_object_key(key)?;
    Ok(ValidatedStorageUrl { url, host })
}

/// Reject raw dot-segment syntax on the raw URL string before any parsing.
///
/// Reject dot-segment traversal on the RAW url string before any parsing.
///
/// The URL parser collapses `/../`, `/./`, and mixed encoded variants such as
/// `/.%2e/` during normalization, so a post-parse check can never see them.
/// This check extracts the raw path after the authority, percent-decodes it
/// exactly once, and refuses any empty, dot, or double-dot segment, any
/// remaining percent sign (double encoding), and any backslash. The exact
/// host and prefix are then re-verified post-parse.
fn reject_raw_dot_segments(raw: &str) -> Result<(), Error> {
    if raw.contains('\\') {
        return Err(Error::DestinationNotAllowed {
            reason: "the URL must not contain backslashes".to_owned(),
        });
    }
    let path = match raw.split_once("://") {
        Some((_, rest)) => match rest.split_once('/') {
            Some((_, path)) => path,
            // No path at all: the post-parse prefix check rejects it.
            None => return Ok(()),
        },
        None => {
            return Err(Error::DestinationNotAllowed {
                reason: "the URL must be an absolute https URL".to_owned(),
            });
        }
    };
    // Percent-decode the raw path exactly once, failing closed on malformed
    // escapes.
    let bytes = path.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(Error::DestinationNotAllowed {
                    reason: "the URL contains a malformed percent escape".to_owned(),
                });
            }
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    let decoded = String::from_utf8(decoded).map_err(|_| Error::DestinationNotAllowed {
        reason: "the URL path must be valid UTF-8 after decoding".to_owned(),
    })?;
    // A remaining percent sign means double encoding: a literal percent in a
    // real object name arrives as %25, which decodes to '%' — refused.
    if decoded.contains('%') {
        return Err(Error::DestinationNotAllowed {
            reason: "the URL must not contain double-encoded characters".to_owned(),
        });
    }
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::DestinationNotAllowed {
                reason: "the URL must not contain empty or dot segments (raw or encoded)"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

/// Validate the object key after the storage prefix.
fn validate_object_key(key: &str) -> Result<(), Error> {
    if key.is_empty() {
        return Err(Error::DestinationNotAllowed {
            reason: "the object key must not be empty".to_owned(),
        });
    }
    if key.contains('\\') || key.contains('\0') {
        return Err(Error::DestinationNotAllowed {
            reason: "the object key must not contain separators or control bytes".to_owned(),
        });
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::DestinationNotAllowed {
                reason: "the object key must not contain dot or empty segments".to_owned(),
            });
        }
        // Reject percent escapes that decode to separators, controls, or
        // another escape (double encoding). A literal percent sign in a real
        // object name is encoded by the upstream as %25, which this rule also
        // rejects: the conservative subset fails closed.
        let bytes: Vec<u8> = segment.bytes().collect();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return Err(Error::DestinationNotAllowed {
                        reason: "the object key contains a malformed escape".to_owned(),
                    });
                }
                let decoded = (hex_value(bytes[index + 1]) << 4) | hex_value(bytes[index + 2]);
                if decoded == b'/'
                    || decoded == b'\\'
                    || decoded == b'%'
                    || decoded.is_ascii_control()
                {
                    return Err(Error::DestinationNotAllowed {
                        reason: "the object key contains an encoded separator, percent, or \
                                 control byte"
                            .to_owned(),
                    });
                }
                index += 3;
            } else {
                index += 1;
            }
        }
    }
    Ok(())
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

/// Classify resolved addresses for the dialer: every answer must be a public
/// address. Any nonpublic answer — or a mix of public and nonpublic answers,
/// the DNS-rebinding signature — is refused, as is an empty answer set.
pub fn classify_addresses(addrs: &[IpAddr]) -> Result<Vec<IpAddr>, Error> {
    if addrs.is_empty() {
        return Err(Error::DnsRejected {
            reason: "the host resolved to no addresses".to_owned(),
        });
    }
    let mut pinned = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if !is_public(*addr) {
            return Err(Error::DnsRejected {
                reason: "the host resolved to a nonpublic address".to_owned(),
            });
        }
        pinned.push(*addr);
    }
    Ok(pinned)
}

/// A public, global unicast address, judged by hand against the IANA
/// special-purpose registries (`IpAddr::is_global` is still unstable).
/// IPv4-mapped IPv6 is judged by its embedded IPv4 address.
fn is_public(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(v4: std::net::Ipv4Addr) -> bool {
    let [o1, o2, o3, _o4] = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_documentation()
        || v4.is_multicast()
        || o1 == 0                                        // this network
        || (o1 == 100 && (64..128).contains(&o2))         // CGNAT 100.64/10
        || (o1 == 192 && o2 == 0 && o3 == 0)              // IETF protocol assignments
        || (o1 == 192 && o2 == 0 && o3 == 2)              // TEST-NET-1
        || (o1 == 192 && o2 == 88 && o3 == 99)            // 6to4 relay
        || (o1 == 198 && (o2 == 18 || o2 == 19))          // benchmarking
        || (o1 == 198 && o2 == 51 && o3 == 100)           // TEST-NET-2
        || (o1 == 203 && o2 == 0 && o3 == 113)            // TEST-NET-3
        || o1 >= 240) // reserved + broadcast
}

fn is_public_v6(v6: std::net::Ipv6Addr) -> bool {
    let segments = v6.segments();
    // Allowlist: ordinary global unicast 2000::/3 only, minus the special
    // ranges inside it: 2001::/23 (IANA special: Teredo, benchmarking,
    // ORCHID) and 2001:db8::/32 (documentation). Everything else —
    // unspecified, loopback, NAT64, discard-only, 6to4, ULA, link-local,
    // multicast, and the reserved space outside 2000::/3 such as 4000::/1 —
    // is refused.
    let global_unicast = (segments[0] & 0xe000) == 0x2000;
    let iana_special_2001 = segments[0] == 0x2001 && segments[1] < 0x0200;
    let documentation_2001_db8 = segments[0] == 0x2001 && segments[1] == 0x0db8;
    // 3fff::/20 documentation (RFC 9637): the first 20 bits are fixed, so the
    // second hextet's top 4 bits must be zero (values 0x0000..=0x0fff).
    let documentation_3fff = segments[0] == 0x3fff && (segments[1] & 0xf000) == 0;
    let sixto4 = segments[0] == 0x2002;
    global_unicast
        && !iana_special_2001
        && !documentation_2001_db8
        && !documentation_3fff
        && !sixto4
}

/// Resolve the storage host and classify the answers. Production path only.
async fn resolve_and_classify(host: &str, port: u16) -> Result<Vec<IpAddr>, Error> {
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Error::DnsRejected {
            reason: "the host could not be resolved".to_owned(),
        })?
        .map(|socket| socket.ip())
        .collect::<Vec<_>>();
    classify_addresses(&resolved)
}

/// Download the validated storage URL with pinned addresses: no credentials,
/// no redirects, no proxies, one deadline, streamed bytes under a hard cap.
pub async fn download_storage(
    url: ValidatedStorageUrl,
    deadline: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, Error> {
    let pinned = resolve_and_classify(url.host(), 443).await?;
    let sockets: Vec<SocketAddr> = pinned
        .iter()
        .map(|addr| SocketAddr::new(*addr, 443))
        .collect();
    fetch_storage(url, &sockets, deadline, max_bytes, None).await
}

/// Fetch a validated storage URL through explicitly pinned socket addresses.
///
/// Intended for loopback test doubles: tests inject the controlled peer's
/// addresses (and, via `extra_root_der`, the test-only trusted CA) after
/// policy validation. The production entry point derives its sockets from
/// the classified DNS answers at port 443 and never supplies either override.
#[doc(hidden)]
pub async fn fetch_storage(
    url: ValidatedStorageUrl,
    pinned: &[SocketAddr],
    deadline: Duration,
    max_bytes: usize,
    extra_root_der: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let mut builder = crate::http::client_builder();
    // One resolve entry carrying the full validated answer set: the dialer
    // uses exactly these addresses and never re-resolves.
    builder = builder.resolve_to_addrs(url.host(), pinned);
    if let Some(root) = extra_root_der {
        // tls_certs_only, not add_root_certificate: the platform verifier
        // delegates chain validation to the OS store on Windows, where an
        // in-memory root cannot be verified ("the signature of the
        // certificate cannot be verified"). A supplied test root must
        // replace the root store, which is only ever a loopback fixture.
        let cert = reqwest::Certificate::from_der(root).map_err(|_| Error::ClientInit)?;
        builder = builder.tls_certs_only(vec![cert]);
    }
    let client = builder.build().map_err(|_| Error::ClientInit)?;
    let future = async {
        let response = client
            .get(url.url().clone())
            .send()
            .await
            .map_err(|_| Error::Connect)?;
        let status = response.status();
        if status.as_u16() == 200 {
            return crate::http::read_body_limited(
                response,
                max_bytes,
                crate::error::BodyKind::Binary,
            )
            .await;
        }
        if status.is_redirection() {
            return Err(Error::UnexpectedRedirect {
                status: status.as_u16(),
            });
        }
        // Non-200 bodies are dropped unread: never echo storage errors.
        Err(Error::Upstream {
            status: status.as_u16(),
        })
    };
    tokio::time::timeout(deadline, future)
        .await
        .map_err(|_| Error::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str =
        "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/";

    fn accepted(url: &str) -> ValidatedStorageUrl {
        validate_storage_url(url).unwrap_or_else(|e| panic!("{url:?} must be accepted: {e}"))
    }

    fn rejected(url: &str) -> Error {
        validate_storage_url(url).expect_err(&format!("{url:?} must be rejected"))
    }

    #[test]
    fn accepts_the_documented_storage_tuple() {
        let valid = accepted(&format!("{PREFIX}19852343/original/api_attach.png"));
        assert_eq!(valid.host(), "s3.amazonaws.com");
        // Signed query bytes are preserved for transport.
        let signed = accepted(&format!(
            "{PREFIX}9/original/report.pdf?X-Amz-Signature=abc&x=1"
        ));
        assert!(
            signed
                .url()
                .query()
                .unwrap_or_default()
                .contains("X-Amz-Signature")
        );
        // Host case is normalized.
        accepted(
            "https://S3.AMAZONAWS.COM/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
        );
    }

    #[test]
    fn rejects_everything_outside_the_tuple() {
        for hostile in [
            "http://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com:8443/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com/other/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/..%2F..%2Fsecret",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/../../secret",
            "https://evil-s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com.evil.test/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com@evil.test/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png#frag",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a%2F..%2Fb.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a%252e%252e.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a%00.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a%zz.png",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1//a.png",
            // Dot segments in every raw and mixed-case encoded form, including
            // the in-prefix variants the URL parser normalizes away.
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/../b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/./b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/.%2e/b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/.%2E/b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/%2e%2e/b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/a/%2E%2E/b",
            "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/%2e/b",
            "not a url at all",
        ] {
            let err = rejected(hostile);
            assert!(
                matches!(err, Error::DestinationNotAllowed { .. }),
                "{hostile}: {err}"
            );
        }
    }

    #[test]
    fn address_classification_refuses_nonpublic_and_mixed_answers() {
        let public_v4: IpAddr = "93.184.216.34".parse().unwrap();
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert_eq!(
            classify_addresses(&[public_v4, public_v6]).expect("public set"),
            vec![public_v4, public_v6]
        );
        for hostile in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.9",
            "192.168.1.1",
            "169.254.1.2",
            "100.64.0.1",
            "0.0.0.0",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "::1",
            // Special-use ranges inside 2000::/3 (benchmarking, Teredo,
            // documentation) and deprecated 6to4.
            "2001:2::1",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            // Reserved space outside 2000::/3.
            "4000::1",
            // 3fff::/20 documentation (RFC 9637): the whole /20 including
            // boundary values just outside the /28.
            "3fff::1",
            "3fff:1::1",
            "3fff:10::1",
            "3fff:fff::1",
            "3fff:db8::1",
        ] {
            let addr: IpAddr = hostile.parse().unwrap();
            assert!(
                classify_addresses(&[addr]).is_err(),
                "expected rejection of {hostile}"
            );
        }
        // Mixed answers are refused even though one side is public.
        let mixed = [public_v4, "192.168.1.1".parse().unwrap()];
        assert!(classify_addresses(&mixed).is_err());
        assert!(classify_addresses(&[]).is_err());
        // A real global unicast address inside 2000::/3 but outside the
        // special ranges is accepted.
        let global: IpAddr = "2620:0:2d0:2001::1".parse().unwrap();
        assert_eq!(
            classify_addresses(&[global]).expect("global unicast"),
            vec![global]
        );
    }
}
