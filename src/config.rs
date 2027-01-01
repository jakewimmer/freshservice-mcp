// pattern: Functional Core
//! Configuration parsing and validation.
//!
//! The tenant domain and API key arrive through the environment; the remaining
//! knobs arrive through CLI flags. Everything is validated at startup, before
//! the server serves or any network call happens. The API key is held
//! privately and redacted from `Debug` output.

use std::fmt;
use std::path::PathBuf;

use reqwest::Url;

use crate::error::Error;
use crate::limits::{DEFAULT_RESPONSE_BUDGET, MAX_RESPONSE_BUDGET, MIN_RESPONSE_BUDGET};
use crate::origin::{self, ParsedDomain};

pub const ENV_DOMAIN: &str = "FRESHSERVICE_DOMAIN";
pub const ENV_API_KEY: &str = "FRESHSERVICE_API_KEY";

/// Tool categories selectable through `--categories`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    Tickets,
    People,
    Organization,
    Catalog,
    ApiRead,
    ApiWrite,
    ApiDelete,
}

impl Category {
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "tickets" => Some(Self::Tickets),
            "people" => Some(Self::People),
            "organization" => Some(Self::Organization),
            "catalog" => Some(Self::Catalog),
            "api_read" => Some(Self::ApiRead),
            "api_write" => Some(Self::ApiWrite),
            "api_delete" => Some(Self::ApiDelete),
            _ => None,
        }
    }

    /// Number of tools the category contributes once enabled.
    pub fn tool_count(self) -> usize {
        match self {
            Self::Tickets => 10,
            Self::People => 3,
            Self::Organization => 1,
            Self::Catalog => 2,
            Self::ApiRead | Self::ApiWrite | Self::ApiDelete => 1,
        }
    }
}

/// Canonical category order used for tool listing regardless of input order.
const CANONICAL: [Category; 7] = [
    Category::Tickets,
    Category::People,
    Category::Organization,
    Category::Catalog,
    Category::ApiRead,
    Category::ApiWrite,
    Category::ApiDelete,
];

/// Accepted tokens: the seven categories plus the two expansion aliases.
pub const ACCEPTED_TOKENS: [&str; 9] = [
    "tickets",
    "people",
    "organization",
    "catalog",
    "api_read",
    "api_write",
    "api_delete",
    "all",
    "api_all",
];

/// Parse the required comma-separated category selection.
///
/// Members are trimmed, must be nonempty accepted tokens, and are deduplicated
/// into canonical order. `all` expands to the four domain categories;
/// `api_all` expands to the three direct API categories.
pub fn parse_categories(raw: &str) -> Result<Vec<Category>, Error> {
    let mut selected = [false; 7];
    for member in raw.split(',') {
        let token = member.trim();
        if token.is_empty() {
            return Err(Error::InvalidCategories {
                reason: "the list contains an empty member".to_owned(),
            });
        }
        if !ACCEPTED_TOKENS.contains(&token) {
            return Err(Error::InvalidCategories {
                reason: format!(
                    "unknown category {token:?}; accepted tokens are: {}",
                    ACCEPTED_TOKENS.join(", ")
                ),
            });
        }
        match token {
            "all" => {
                selected[0] = true;
                selected[1] = true;
                selected[2] = true;
                selected[3] = true;
            }
            "api_all" => {
                selected[4] = true;
                selected[5] = true;
                selected[6] = true;
            }
            other => {
                let index = CANONICAL
                    .iter()
                    .position(|category| {
                        Category::from_token(other).is_some_and(|parsed| parsed == *category)
                    })
                    .expect("token validated against ACCEPTED_TOKENS");
                selected[index] = true;
            }
        }
    }
    let categories: Vec<Category> = CANONICAL
        .iter()
        .zip(selected)
        .filter_map(|(category, on)| on.then_some(*category))
        .collect();
    Ok(categories)
}

/// Fully resolved startup configuration.
pub struct Config {
    domain: String,
    origin: Url,
    api_key: String,
    categories: Vec<Category>,
    workspace_id: Option<u32>,
    attachment_dir: Option<PathBuf>,
    response_budget: usize,
}

/// Everything validated synchronously at startup, before any network use.
///
/// The tenant value is classified here; a custom portal hostname is only
/// resolved to its canonical tenant later, by startup discovery.
pub struct LocalSettings {
    /// The classified tenant value: canonical (origin already known) or a
    /// custom portal (discovery required).
    pub tenant: ParsedDomain,
    pub api_key: String,
    pub categories: Vec<Category>,
    pub workspace_id: Option<u32>,
    pub attachment_dir: Option<PathBuf>,
    pub response_budget: usize,
}

impl LocalSettings {
    /// Build validated local settings from already-loaded sources.
    ///
    /// `domain` and `api_key` come from the launching process environment.
    /// The remaining values come from CLI flags: `categories_raw` is required,
    /// the others are optional. No network use happens here.
    #[allow(clippy::too_many_arguments)]
    pub fn from_sources(
        domain: Option<&str>,
        api_key: Option<&str>,
        categories_raw: Option<&str>,
        workspace_raw: Option<&str>,
        attachment_dir_raw: Option<&str>,
        response_budget_raw: Option<&str>,
    ) -> Result<Self, Error> {
        let domain = non_empty_env(domain, ENV_DOMAIN)?;
        let tenant = origin::classify(&domain)?;
        let api_key = non_empty_env(api_key, ENV_API_KEY)?;
        validate_api_key(&api_key)?;
        let categories = match categories_raw.map(str::trim) {
            None => {
                return Err(Error::InvalidCategories {
                    reason: "the selection is missing".to_owned(),
                });
            }
            Some("") => {
                return Err(Error::InvalidCategories {
                    reason: "the selection is empty".to_owned(),
                });
            }
            Some(raw) => parse_categories(raw)?,
        };
        let workspace_id = match workspace_raw {
            None => None,
            Some(raw) => Some(validate_workspace_id(raw)?),
        };
        let attachment_dir = match attachment_dir_raw {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(Error::InvalidAttachmentDir {
                        reason: "the directory must not be empty".to_owned(),
                    });
                }
                Some(PathBuf::from(trimmed))
            }
        };
        let response_budget = validate_response_budget(response_budget_raw)?;
        Ok(Self {
            tenant,
            api_key,
            categories,
            workspace_id,
            attachment_dir,
            response_budget,
        })
    }
}

impl Config {
    /// Build configuration from already-loaded sources.
    ///
    /// Synchronous canonical construction: only canonical
    /// `<tenant>.freshservice.com` values finalize here. A custom portal
    /// hostname needs startup discovery and is rejected with guidance.
    #[allow(clippy::too_many_arguments)]
    pub fn from_sources(
        domain: Option<&str>,
        api_key: Option<&str>,
        categories_raw: Option<&str>,
        workspace_raw: Option<&str>,
        attachment_dir_raw: Option<&str>,
        response_budget_raw: Option<&str>,
    ) -> Result<Self, Error> {
        let settings = LocalSettings::from_sources(
            domain,
            api_key,
            categories_raw,
            workspace_raw,
            attachment_dir_raw,
            response_budget_raw,
        )?;
        // Classify first: the host string is owned before settings moves.
        let tenant_host = match &settings.tenant {
            ParsedDomain::Canonical { host } => Ok(host.clone()),
            ParsedDomain::Custom { host } => Err(host.clone()),
        };
        match tenant_host {
            Ok(host) => Self::finalize(settings, &host),
            Err(host) => Err(Error::InvalidDomain {
                reason: format!(
                    "the domain {host:?} is a custom portal whose tenant is discovered at \
                     startup; set FRESHSERVICE_DOMAIN to the canonical \
                     <tenant>.freshservice.com hostname"
                ),
            }),
        }
    }

    /// Finalize configuration from validated local settings plus a resolved
    /// canonical tenant hostname.
    pub fn finalize(settings: LocalSettings, tenant_host: &str) -> Result<Self, Error> {
        let (domain, origin) = origin::tenant_origin(tenant_host)?;
        Ok(Self {
            domain,
            origin,
            api_key: settings.api_key,
            categories: settings.categories,
            workspace_id: settings.workspace_id,
            attachment_dir: settings.attachment_dir,
            response_budget: settings.response_budget,
        })
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn origin(&self) -> &Url {
        &self.origin
    }

    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    pub fn categories(&self) -> &[Category] {
        &self.categories
    }

    pub fn workspace_id(&self) -> Option<u32> {
        self.workspace_id
    }

    pub fn attachment_dir(&self) -> Option<&std::path::Path> {
        self.attachment_dir.as_deref()
    }

    /// Measured serialized CallToolResult byte budget before spilling.
    pub fn response_budget(&self) -> usize {
        self.response_budget
    }

    /// Total number of tools the startup selection enables.
    pub fn tool_count(&self) -> usize {
        self.categories.iter().map(|c| c.tool_count()).sum()
    }
}

/// Resolve final configuration from validated local settings.
///
/// A canonical tenant finalizes with no network use. A custom portal runs
/// portal discovery exactly once; any failure surfaces as a configuration
/// error with guidance to configure the canonical tenant hostname.
pub async fn resolve_config(settings: LocalSettings) -> Result<Config, Error> {
    let tenant = match &settings.tenant {
        ParsedDomain::Canonical { host } => host.clone(),
        ParsedDomain::Custom { host } => {
            crate::portal_discovery::resolve_custom_portal(host).await?
        }
    };
    Config::finalize(settings, &tenant)
}

/// Resolve final configuration with an injected discovery step.
///
/// Intended for tests that must prove canonical tenants never discover and
/// custom portals discover exactly once. The production entry point never
/// supplies the hook.
#[doc(hidden)]
pub async fn resolve_config_with<F, Fut>(
    settings: LocalSettings,
    discover: F,
) -> Result<Config, Error>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, Error>>,
{
    let tenant = match &settings.tenant {
        ParsedDomain::Canonical { host } => host.clone(),
        ParsedDomain::Custom { host } => discover(host.clone()).await?,
    };
    Config::finalize(settings, &tenant)
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("domain", &self.domain)
            .field("api_key", &"<redacted>")
            .field("categories", &self.categories)
            .field("workspace_id", &self.workspace_id)
            .field("attachment_dir", &self.attachment_dir)
            .field("response_budget", &self.response_budget)
            .finish()
    }
}

fn non_empty_env(value: Option<&str>, variable: &'static str) -> Result<String, Error> {
    match value.map(str::trim) {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        _ => Err(Error::MissingEnv { variable }),
    }
}

/// The API key must be printable, nonblank, and bounded; it is sent as the
/// Basic-auth username.
fn validate_api_key(key: &str) -> Result<(), Error> {
    if key.chars().any(char::is_control) {
        return Err(Error::InvalidApiKey {
            reason: "the API key must not contain control characters".to_owned(),
        });
    }
    if key.len() > 256 {
        return Err(Error::InvalidApiKey {
            reason: "the API key is too long".to_owned(),
        });
    }
    if key.chars().all(char::is_whitespace) {
        return Err(Error::InvalidApiKey {
            reason: "the API key is empty".to_owned(),
        });
    }
    Ok(())
}

/// Workspace IDs are positive integers.
pub fn validate_workspace_id(raw: &str) -> Result<u32, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidWorkspace {
            reason: "the workspace ID is empty".to_owned(),
        });
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidWorkspace {
            reason: format!("{trimmed:?} is not a positive integer"),
        });
    }
    let parsed: u64 = trimmed.parse().map_err(|_| Error::InvalidWorkspace {
        reason: format!("{trimmed:?} is out of range"),
    })?;
    u32::try_from(parsed)
        .ok()
        .filter(|value| *value >= 1)
        .ok_or(Error::InvalidWorkspace {
            reason: format!("{trimmed} is not a positive 32-bit integer"),
        })
}

/// Response budgets sit between the fixed minimum and maximum.
pub fn validate_response_budget(raw: Option<&str>) -> Result<usize, Error> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_RESPONSE_BUDGET);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidResponseBudget {
            reason: "the value is empty".to_owned(),
        });
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponseBudget {
            reason: format!("{trimmed:?} is not a byte count"),
        });
    }
    let parsed: usize = trimmed.parse().map_err(|_| Error::InvalidResponseBudget {
        reason: format!("{trimmed:?} is out of range"),
    })?;
    if !(MIN_RESPONSE_BUDGET..=MAX_RESPONSE_BUDGET).contains(&parsed) {
        return Err(Error::InvalidResponseBudget {
            reason: format!(
                "{parsed} is outside the supported range {MIN_RESPONSE_BUDGET}..={MAX_RESPONSE_BUDGET}"
            ),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(
        categories: &str,
        workspace: Option<&str>,
        budget: Option<&str>,
        dir: Option<&str>,
    ) -> Config {
        Config::from_sources(
            Some("mycompany.freshservice.com"),
            Some("synthetic-key"),
            Some(categories),
            workspace,
            dir,
            budget,
        )
        .unwrap_or_else(|e| panic!("valid config must build: {e}"))
    }

    #[test]
    fn categories_parse_dedupe_and_canonicalize() {
        assert_eq!(
            parse_categories("tickets").unwrap_or_else(|e| panic!("must parse: {e}")),
            vec![Category::Tickets]
        );
        assert_eq!(
            parse_categories("api_delete, tickets, people, organization, catalog").unwrap(),
            vec![
                Category::Tickets,
                Category::People,
                Category::Organization,
                Category::Catalog,
                Category::ApiDelete
            ]
        );
        // `all` and `api_all` expand; duplicates dedupe into canonical order.
        assert_eq!(
            parse_categories("all, all, tickets").unwrap(),
            vec![
                Category::Tickets,
                Category::People,
                Category::Organization,
                Category::Catalog
            ]
        );
        assert_eq!(
            parse_categories("api_all, api_read").unwrap(),
            vec![Category::ApiRead, Category::ApiWrite, Category::ApiDelete]
        );
        assert_eq!(
            parse_categories("both").unwrap_err().to_string(),
            "invalid --categories: unknown category \"both\"; accepted tokens are: tickets, people, organization, catalog, api_read, api_write, api_delete, all, api_all"
        );
    }

    #[test]
    fn categories_reject_empty_members_and_missing_value() {
        for hostile in [
            "",
            "   ",
            ",",
            " , ",
            "tickets,,people",
            "tickets, ,people",
            ",",
        ] {
            assert!(
                parse_categories(hostile).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
        let err = Config::from_sources(
            Some("mycompany.freshservice.com"),
            Some("key"),
            None,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--categories"), "error was {err}");
    }

    #[test]
    fn tool_counts_match_the_domain_plan() {
        let cfg = config("all", None, None, None);
        assert_eq!(cfg.tool_count(), 16);
        let cfg = config("api_all", None, None, None);
        assert_eq!(cfg.tool_count(), 3);
        let cfg = config("all, api_all", None, None, None);
        assert_eq!(cfg.tool_count(), 19);
        let cfg = config("tickets, people, organization", None, None, None);
        assert_eq!(cfg.tool_count(), 14);
        let cfg = config("tickets", None, None, None);
        assert_eq!(cfg.tool_count(), 10);
        let cfg = config("api_read", None, None, None);
        assert_eq!(cfg.tool_count(), 1);
    }

    #[test]
    fn workspace_ids_are_positive_integers() {
        assert_eq!(validate_workspace_id("2").unwrap(), 2);
        assert_eq!(validate_workspace_id(" 7 ").unwrap(), 7);
        for hostile in [
            "0",
            "-1",
            "abc",
            "1.5",
            "",
            "4294967296",
            "99999999999999999999",
        ] {
            assert!(
                validate_workspace_id(hostile).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
    }

    #[test]
    fn response_budget_defaults_and_bounds() {
        assert_eq!(validate_response_budget(None).unwrap(), 131_072);
        assert_eq!(validate_response_budget(Some("16384")).unwrap(), 16_384);
        assert_eq!(
            validate_response_budget(Some("1048576")).unwrap(),
            1_048_576
        );
        for hostile in [
            Some("16383"),
            Some("1048577"),
            Some("0"),
            Some("abc"),
            Some("-1"),
            Some(""),
        ] {
            assert!(
                validate_response_budget(hostile).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
    }

    #[test]
    fn config_holds_values_and_redacts_key() {
        let cfg = config(
            "tickets, api_read",
            Some("3"),
            Some("32768"),
            Some("/tmp/exchange"),
        );
        assert_eq!(cfg.domain(), "mycompany.freshservice.com");
        assert_eq!(cfg.api_key(), "synthetic-key");
        assert_eq!(cfg.workspace_id(), Some(3));
        assert_eq!(cfg.response_budget(), 32_768);
        assert_eq!(
            cfg.attachment_dir(),
            Some(std::path::Path::new("/tmp/exchange"))
        );
        assert_eq!(cfg.tool_count(), 11);
        let debug = format!("{cfg:?}");
        assert!(
            !debug.contains("synthetic-key"),
            "debug leaked key: {debug}"
        );
    }

    #[test]
    fn config_requires_domain_and_key_and_rejects_bad_values() {
        let err =
            Config::from_sources(None, Some("k"), Some("tickets"), None, None, None).unwrap_err();
        assert!(err.to_string().contains(ENV_DOMAIN), "error was {err}");
        let err = Config::from_sources(
            Some("mycompany.freshservice.com"),
            None,
            Some("tickets"),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains(ENV_API_KEY), "error was {err}");
        let err = Config::from_sources(
            Some("evil.test"),
            Some("k"),
            Some("tickets"),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("FRESHSERVICE_DOMAIN"),
            "error was {err}"
        );
        let err = Config::from_sources(
            Some("mycompany.freshservice.com"),
            Some("k"),
            Some("tickets"),
            Some("0"),
            None,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("--workspace-id"),
            "error was {err}"
        );
    }
}
