/**
 * The values the package states without loading the compiled module.
 *
 * A caller reads a preset to pass it back to a scrub function, and the version to
 * stamp a log line; none of that needs the WebAssembly module, so none of it may
 * instantiate one. This module imports nothing, and the entry point reads its copies
 * from here.
 *
 * Each rule list mirrors the Rust preset the module applies: the test suite exercises
 * every listed rule family and compares scrubbing through each constant against
 * scrubbing through the module's own preset (add a sample for any new Rust rule
 * family when extending these lists). Both `LOG_RULES_ALL` and `AUTH_HEADER_SCHEMES`
 * have runtime parity checks against the compiled module. `x-release-please-version`
 * is the marker the release tooling bumps in lockstep with `package.json` and the crate.
 */

/** The version of the crate this package was built from, matching `package.json`. */
export const VERSION: string = "0.30.1"; // x-release-please-version

/** The log rules a scrub runs when the caller selects nothing. */
export const LOG_RULES_DEFAULT = [
  "uri_userinfo",
  "pg_detail_lines",
  "auth_headers",
  "cookie_headers",
  "oauth_tokens",
  "jwt_tokens",
  "presigned_url_sigs",
  "uri_query_creds",
  "uri_query_creds_extended",
  "libpq_conninfo_creds",
  "secret_tokens",
] as const;

/** Every log rule: the default set plus the nine opt-in lanes (truncated PEM, full
 * and passwordless userinfo, bare and strict bare bearer, bare query credentials,
 * and the extended, strict, and api-key header grammars). */
export const LOG_RULES_ALL = [
  ...LOG_RULES_DEFAULT,
  "pem_key_truncated",
  "uri_userinfo_full",
  "bare_bearer",
  "uri_query_creds_bare",
  "auth_headers_extended",
  "uri_userinfo_passwordless",
  "auth_headers_strict",
  "bare_bearer_strict",
  "api_key_headers",
] as const;

/** A log rule name. */
export type LogRuleName = (typeof LOG_RULES_ALL)[number];

/**
 * The known HTTP authentication scheme table consulted by every auth-header lane
 * for membership and prefix recognition, including default `auth_headers`
 * ambiguity decisions, and used by `auth_headers_extended` and
 * `auth_headers_strict` as the known-scheme set that selects their per-scheme
 * value grammar. Entries are in canonical display casing and longest-first scanner
 * order. A scheme in this table keeps its prefix in every non-strict lane, while an
 * unknown candidate outside it that the opaque arm also claims fails closed across
 * the whole value. It is the mirror of the crate's known scheme
 * `AUTH_HEADER_SCHEMES` table, and the test suite compares this list against the
 * compiled module's own copy of it, so the two can never drift. Match it ASCII
 * case-insensitively, the way the scanner does.
 */
export const AUTH_HEADER_SCHEMES = [
  "AWS4-HMAC-SHA256",
  "SCRAM-SHA-256",
  "PrivateToken",
  "SCRAM-SHA-1",
  "Concealed",
  "Negotiate",
  "Bearer",
  "Digest",
  "ApiKey",
  "Mutual",
  "OAuth",
  "Basic",
  "Token",
  "vapid",
  "DPoP",
  "GNAP",
  "HOBA",
  "NTLM",
  "Hawk",
] as const;

/** An HTTP authentication scheme name present in the known `AUTH_HEADER_SCHEMES` table. */
export type AuthHeaderScheme = (typeof AUTH_HEADER_SCHEMES)[number];

/** The secret rules a scrub runs when the caller selects nothing. */
export const SECRET_RULES_DEFAULT = [
  "aws_access_key",
  "slack_token",
  "stripe_key",
  "github_token",
  "pem_key",
  "github_pat",
  "airtable_token",
  "sendgrid_key",
  "webhook_secret",
  "huggingface_token",
  "groq_key",
  "npm_token",
  "pypi_token",
  "openai_key",
  "anthropic_key",
  "google_api_key",
  "xai_key",
  "gcp_oauth_token",
  "azure_account_key",
  "gitlab_token",
  "modal_token",
  "fireworks_key",
  "minted_token",
  "jwt_token",
] as const;

/** Every secret rule: adds the legacy GitHub token and the truncated-PEM lane. */
export const SECRET_RULES_ALL = [
  "aws_access_key",
  "slack_token",
  "stripe_key",
  "github_token",
  "pem_key",
  "github_pat",
  "github_legacy_token",
  "pem_key_truncated",
  "airtable_token",
  "sendgrid_key",
  "webhook_secret",
  "huggingface_token",
  "groq_key",
  "npm_token",
  "pypi_token",
  "openai_key",
  "anthropic_key",
  "google_api_key",
  "xai_key",
  "gcp_oauth_token",
  "azure_account_key",
  "gitlab_token",
  "modal_token",
  "fireworks_key",
  "minted_token",
  "jwt_token",
] as const;

/** A secret rule name. */
export type SecretRuleName = (typeof SECRET_RULES_ALL)[number];

/** The PII rules a scrub runs when the caller selects nothing: contacts and keys. */
export const PII_RULES_DEFAULT = ["contact_email", "contact_phone", "api_keys"] as const;

/** The opt-in structured identifiers: never selected by the default preset. */
export const PII_RULES_STRUCTURED = ["iban", "credit_card", "us_ssn", "ipv4"] as const;

/** Every PII rule, in the canonical pipeline order. */
export const PII_RULES_ALL = [
  "api_keys",
  "contact_email",
  "iban",
  "credit_card",
  "us_ssn",
  "ipv4",
  "contact_phone",
] as const;

/** A PII rule name. */
export type PiiRuleName = (typeof PII_RULES_ALL)[number];

/** The digest tag a compiled redactor uses when its spec names no salt. */
export const REDACTOR_DEFAULT_SALT: string = "tors/compiled_redactor/v1";

/** The digest tag `scrubSecrets` uses when the caller passes no salt. */
export const SECRETS_DEFAULT_SALT: string = "tors/scrub_secrets/v1";

/** The digest tag `scrubPii` uses when the caller passes no salt. */
export const PII_DEFAULT_SALT: string = "tors/scrub_pii/v1";
