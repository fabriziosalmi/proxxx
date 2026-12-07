use anyhow::{Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::info;

use crate::util::secret::SecretString;

/// Strip the request URL from a reqwest error before it can reach a log.
///
/// The Telegram Bot API embeds the bot token in the request *path*
/// (`{base}{token}/{method}`), and reqwest's `Error: Display` appends
/// `for url (…)` — so a bare `{e}` / `{e:#}` on a transport failure (a
/// DNS blip, a timeout on the long-poll loop, connection refused) would
/// write the live bot token into the persistent tracing log. The token
/// never belongs in a diagnostic; callers only need the failure kind, so
/// every Telegram request funnels its errors through this scrubber. The
/// panic-hook already covers the crash path; this covers the far more
/// common non-panic error-log path.
fn scrub_url(e: reqwest::Error) -> reqwest::Error {
    e.without_url()
}

/// Default Telegram Bot API base URL. Tests override via
/// `TelegramGateway::with_base_url()` so they can point at a wiremock
/// `MockServer::uri()`. Production code goes through `new()`.
const DEFAULT_TG_API: &str = "https://api.telegram.org/bot";

/// Escape every `MarkdownV2` reserved character with a leading `\`.
///
/// Per <https://core.telegram.org/bots/api#markdownv2-style>, the
/// reserved set is `_*[]()~`>#+-=|{}.!\`. Any of these in
/// non-formatting position must be backslash-escaped or Telegram
/// rejects the message with `400 Bad Request: can't parse entities`.
/// We escape conservatively: every reserved char, regardless of
/// context — over-escaping is harmless because Telegram strips the
/// leading `\` on render.
#[must_use]
pub(crate) fn escape_markdown_v2(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '_' | '*'
                | '['
                | ']'
                | '('
                | ')'
                | '~'
                | '`'
                | '>'
                | '#'
                | '+'
                | '-'
                | '='
                | '|'
                | '{'
                | '}'
                | '.'
                | '!'
                | '\\'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InlineKeyboardButton {
    pub text: String,
    pub callback_data: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct InlineKeyboardMarkup {
    pub inline_keyboard: Vec<Vec<InlineKeyboardButton>>,
}

#[derive(Serialize)]
struct SendMessageReq {
    chat_id: String,
    text: String,
    parse_mode: String,
    reply_markup: InlineKeyboardMarkup,
}

#[derive(Deserialize, Debug)]
struct TgResponse<T> {
    ok: bool,
    result: Option<T>,
    description: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Chat {
    pub id: i64,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Message {
    /// Chat the keyboard message lives in. Compared against the
    /// configured `chat_id` before a callback is honoured, so a keyboard
    /// forwarded into another chat cannot drive the daemon. `Option`
    /// because Telegram omits `message` on callbacks from inline mode,
    /// which proxxx never sends.
    #[serde(default)]
    pub chat: Option<Chat>,
    /// Telegram-assigned id for THIS message. Required for the
    /// lifecycle-edit flow: when a callback arrives, the daemon
    /// reads `cb.message.message_id` and calls `edit_message_text`
    /// to replace the inline-keyboard message with a status footer
    /// (`⏳ Executing…` → `✅ Done` / `❌ Failed`). Without `pub`
    /// the daemon can't access the id from outside the module.
    pub message_id: i64,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct Update {
    pub update_id: i64,
    pub callback_query: Option<CallbackQuery>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct CallbackQuery {
    pub id: String,
    pub from: User,
    pub message: Option<Message>,
    pub data: Option<String>,
}

#[derive(Deserialize, Serialize, Debug, Clone, Default)]
pub struct User {
    /// Telegram numeric user id. This is the ONLY stable identifier for
    /// a Telegram account: `username` is mutable and reassignable, so an
    /// allowlist keyed on it would be forgeable by whoever claims a
    /// released handle. Approver authorisation compares this field.
    #[serde(default)]
    pub id: i64,
    pub username: Option<String>,
    #[serde(default)]
    pub first_name: String,
}

/// HTTP gateway to the Telegram Bot API.
///
/// Phase 5.13 — refactored to take a pre-resolved bot token (so the
/// caller controls the credential hierarchy: env / file / keychain /
/// inline) and an injectable base URL (so tests can point at a
/// wiremock server). The previous shape baked the token + URL into a
/// `TelegramConfig` struct passed by value, which made wiremock-based
/// E2E tests impossible.
pub struct TelegramGateway {
    http: Client,
    /// Pre-resolved bot token. `SecretString`: redacted-in-Debug and
    /// wiped on drop. The Telegram API embeds it in every request URL by
    /// design (`{base}{token}/{method}`) — those are the explicit
    /// `.expose()` sites below. Two nets keep it out of logs: [`scrub_url`]
    /// strips the token-bearing URL from every reqwest error before it can
    /// reach a `tracing` event, and the panic-hook scrubber covers the
    /// crash path.
    bot_token: SecretString,
    chat_id: String,
    /// Telegram Bot API base, e.g. `"https://api.telegram.org/bot"`.
    /// MUST end without a trailing slash and without the token —
    /// the per-request URL is built as `{base}{token}/{method}`.
    base_url: String,
    /// Phase 17 audit fix: HMAC key used to sign outbound
    /// `callback_data`. Auto-bootstrapped on first `new()` /
    /// `from_config()` call. Tests inject a deterministic key via
    /// `with_base_url_and_key`.
    hmac_key: Vec<u8>,
    /// Telegram user ids permitted to act on an approval keyboard.
    /// Empty means "no allowlist configured" — the daemon refuses every
    /// callback in that state rather than accepting anyone who can see
    /// the message (audit 2026-09-09, #249).
    allowed_approvers: Vec<i64>,
}

impl TelegramGateway {
    /// Production constructor — uses the public Telegram API endpoint.
    /// `bot_token` must be the resolved token (caller is responsible
    /// for going through `TelegramConfig::resolve_bot_token`).
    ///
    /// Loads (or auto-generates) the HMAC key from disk on each call.
    /// File I/O here is fine: HITL gateways are constructed once per
    /// process, not per request.
    pub fn new(bot_token: impl Into<SecretString>, chat_id: String) -> Result<Self> {
        let hmac_key = crate::hitl::hmac_key::load_or_generate_hmac_key()?;
        Ok(Self {
            // A request timeout so send/edit/approve can't hang forever on a
            // wedged connection. The long-poll path sets its own (longer)
            // per-request timeout, which overrides this client default.
            http: Client::builder().timeout(Duration::from_secs(30)).build()?,
            bot_token: bot_token.into(),
            chat_id,
            base_url: DEFAULT_TG_API.to_string(),
            hmac_key,
            allowed_approvers: Vec::new(),
        })
    }

    /// Construct a gateway for read-only connectivity and credential probing
    /// (`proxxx doctor`, `#410`, `#411`).
    ///
    /// Unlike [`Self::new`], this seeds a fresh 32-byte random HMAC key in
    /// memory via `getrandom::fill` without reading or writing
    /// `telegram_hmac.key` on disk (a diagnostic run must not create
    /// side-effect files, while keeping `hmac_key` non-empty and unforgeable)
    /// and uses an 8 s request timeout suited to interactive health checks.
    pub fn new_for_probe(bot_token: impl Into<SecretString>, chat_id: String) -> Result<Self> {
        let mut hmac_key = vec![0u8; 32];
        getrandom::fill(&mut hmac_key).context("getrandom failed seeding probe HMAC key")?;
        Ok(Self {
            http: Client::builder().timeout(Duration::from_secs(8)).build()?,
            bot_token: bot_token.into(),
            chat_id,
            base_url: DEFAULT_TG_API.to_string(),
            hmac_key,
            allowed_approvers: Vec::new(),
        })
    }

    /// Test constructor — point at a wiremock `MockServer::uri()` so the
    /// gateway hits the local fixture instead of api.telegram.org.
    /// The `base_url` should be the full URL up to (but not including)
    /// the bot token segment — typically `format!("{}/bot", server.uri())`.
    ///
    /// Uses a fixed all-zeros HMAC key so tests can pre-compute valid
    /// callback signatures without coordinating on a random secret.
    /// Production code must NEVER take this path.
    #[must_use]
    pub fn with_base_url(
        bot_token: impl Into<SecretString>,
        chat_id: String,
        base_url: String,
    ) -> Self {
        Self::with_base_url_and_key(bot_token, chat_id, base_url, vec![0u8; 32])
    }

    /// Test constructor that accepts an explicit HMAC key — used by the
    /// HMAC-specific tests that need to verify cross-instance signing.
    #[must_use]
    pub fn with_base_url_and_key(
        bot_token: impl Into<SecretString>,
        chat_id: String,
        base_url: String,
        hmac_key: Vec<u8>,
    ) -> Self {
        Self {
            http: Client::new(),
            bot_token: bot_token.into(),
            chat_id,
            base_url,
            hmac_key,
            allowed_approvers: Vec::new(),
        }
    }

    /// Read-only handle to the HMAC key. The daemon-side verifier needs
    /// this to validate inbound `callback_data` against the same key
    /// that signed it.
    #[must_use]
    pub fn hmac_key(&self) -> &[u8] {
        &self.hmac_key
    }

    /// Telegram user ids permitted to act on an approval keyboard.
    /// Empty means no allowlist is configured, which the daemon treats
    /// as "refuse every callback" rather than "accept anyone".
    #[must_use]
    pub fn allowed_approvers(&self) -> &[i64] {
        &self.allowed_approvers
    }

    /// The configured destination chat. A callback whose originating
    /// chat differs is refused, so a keyboard forwarded elsewhere cannot
    /// drive the daemon.
    #[must_use]
    pub fn chat_id(&self) -> &str {
        &self.chat_id
    }

    /// Builder used by `from_config` and by tests to install the
    /// approver allowlist.
    #[must_use]
    pub fn with_allowed_approvers(mut self, ids: Vec<i64>) -> Self {
        self.allowed_approvers = ids;
        self
    }

    /// Replace the approver allowlist in place, for a daemon that follows a
    /// config reload: removing an approver takes effect on the next
    /// callback, not at the next restart.
    pub fn set_allowed_approvers(&mut self, ids: Vec<i64>) {
        self.allowed_approvers = ids;
    }

    /// High-level convenience: resolve the bot token via the configured
    /// hierarchy (env / file / inline / keychain) and build the gateway.
    /// Use this from production call sites; tests should prefer
    /// `with_base_url()` and pass an explicit fake token.
    pub async fn from_config(config: &crate::config::TelegramConfig) -> Result<Self> {
        let token = config.resolve_bot_token().await?;
        let gw = Self::new(token, config.chat_id.clone())?;
        Ok(gw.with_allowed_approvers(config.allowed_approvers.clone().unwrap_or_default()))
    }

    /// Redact any occurrence of `self.bot_token` and pass through
    /// [`crate::util::panic_hook::scrub_secrets`] so no error string returned
    /// by this gateway can ever carry the plaintext bot token (`#410`).
    fn scrub_text(&self, s: impl std::fmt::Display) -> String {
        let raw = s.to_string();
        let tok = self.bot_token.expose();
        let without_tok = if tok.is_empty() {
            raw
        } else {
            raw.replace(tok, "[REDACTED]")
        };
        crate::util::panic_hook::scrub_secrets(&without_tok)
    }

    /// Call `getMe` against the configured Telegram Bot API base URL (`#410`, `#411`).
    ///
    /// Succeeds **only** when the HTTP status is `2xx` **and** the JSON body
    /// carries `"ok": true`. Otherwise fails with the HTTP status code and
    /// Telegram's `"description"` (never the request URL or bot token).
    pub async fn get_me(&self) -> Result<User> {
        let url = format!("{}{}/getMe", self.base_url, self.bot_token.expose());
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(scrub_url)
            .map_err(|e| anyhow::anyhow!("{}", self.scrub_text(e)))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(scrub_url)
            .map_err(|e| anyhow::anyhow!("{}", self.scrub_text(e)))?;
        let parsed: Option<TgResponse<User>> = serde_json::from_slice(&bytes).ok();
        if status.is_success() {
            if let Some(tg) = parsed {
                if tg.ok {
                    return Ok(tg.result.unwrap_or_default());
                }
                let desc = tg
                    .description
                    .unwrap_or_else(|| "ok=false in getMe response".to_string());
                anyhow::bail!(
                    "HTTP {} from Telegram getMe: {}",
                    status.as_u16(),
                    self.scrub_text(desc)
                );
            }
            anyhow::bail!(
                "HTTP {} from Telegram getMe: non-JSON response",
                status.as_u16()
            );
        }
        let desc = parsed.and_then(|tg| tg.description).unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("request failed")
                .to_string()
        });
        anyhow::bail!(
            "HTTP {} from Telegram getMe: {}",
            status.as_u16(),
            self.scrub_text(desc)
        )
    }

    /// Build the signed inline keyboard for an approval request (`#336`, `#341`).
    ///
    /// Emits `approve:<id>:<hmac16>` and `deny:<id>:<hmac16>`. Quorum (`require`),
    /// action, target, and operation parameters live in [`crate::hitl::pending::PendingStore`]
    /// (or the TUI coordinator registry) rather than in the 64-byte button payload.
    #[must_use]
    pub fn build_approval_keyboard(&self, txn_id: &str) -> InlineKeyboardMarkup {
        let approve_payload = format!("approve:{txn_id}");
        let approve_tag = crate::hitl::hmac_key::sign(&self.hmac_key, &approve_payload);
        let deny_payload = format!("deny:{txn_id}");
        let deny_tag = crate::hitl::hmac_key::sign(&self.hmac_key, &deny_payload);

        InlineKeyboardMarkup {
            inline_keyboard: vec![vec![
                InlineKeyboardButton {
                    text: "✅ Approve".to_string(),
                    callback_data: format!("{approve_payload}:{approve_tag}"),
                },
                InlineKeyboardButton {
                    text: "❌ Deny".to_string(),
                    callback_data: format!("{deny_payload}:{deny_tag}"),
                },
            ]],
        }
    }

    /// Sends a request for approval to the Telegram chat.
    /// Returns the `message_id` to track it.
    pub async fn request_approval(
        &self,
        action: &str,
        target: &str,
        reason: &str,
        txn_id: &str,
        _require: u8,
    ) -> Result<i64> {
        // Phase 5.13 — escape user-controlled values inserted into the
        // MarkdownV2 message body. Without this, any reason / txn_id /
        // action containing one of MarkdownV2's reserved chars
        // (`[]()~>#+-=|{}.!_*\``) trips Telegram with `400 Bad Request:
        // can't parse entities`. The static prefix is hand-crafted
        // markdown and safe by inspection.
        let text = format!(
            "🚨 *HITL Approval Required*\n\n*Action:* `{}`\n*Target:* `{}`\n*Reason:* {}\n*Txn:* `{}`",
            escape_markdown_v2(action),
            escape_markdown_v2(target),
            escape_markdown_v2(reason),
            escape_markdown_v2(txn_id),
        );

        let req = SendMessageReq {
            chat_id: self.chat_id.clone(),
            text,
            parse_mode: "MarkdownV2".to_string(),
            reply_markup: self.build_approval_keyboard(txn_id),
        };

        let url = format!("{}{}/sendMessage", self.base_url, self.bot_token.expose());
        let resp: TgResponse<Message> = self
            .http
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(scrub_url)?
            .json()
            .await
            .map_err(scrub_url)?;

        if resp.ok {
            if let Some(m) = resp.result {
                info!(
                    "Approval request sent to Telegram (msg_id: {})",
                    m.message_id
                );
                Ok(m.message_id)
            } else {
                anyhow::bail!("No result in successful response");
            }
        } else {
            anyhow::bail!(
                "Telegram API error: {}",
                resp.description.unwrap_or_default()
            );
        }
    }

    /// Sends a simple message to the Telegram chat as plain text.
    ///
    /// Phase 5.13 — dropped `parse_mode: MarkdownV2` here. The callers
    /// are the alert engine and the `watch --notify` path, both of
    /// which produce free-form text containing rule names like
    /// `[node_offline]` — the brackets trip `MarkdownV2`'s parser. Plain
    /// text renders correctly (emojis are inert unicode) and removes
    /// an entire class of "Telegram rejected your alert" failures.
    /// The `request_approval` path KEEPS `MarkdownV2` because it
    /// produces hand-crafted markdown with `*bold*` and `` `code` ``,
    /// and now escapes the user-controlled inserts.
    pub async fn send_message(&self, text: &str) -> Result<()> {
        let req = serde_json::json!({
            "chat_id": self.chat_id,
            "text": text,
        });

        let url = format!("{}{}/sendMessage", self.base_url, self.bot_token.expose());
        let resp: TgResponse<Message> = self
            .http
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(scrub_url)?
            .json()
            .await
            .map_err(scrub_url)?;

        if resp.ok {
            Ok(())
        } else {
            anyhow::bail!(
                "Telegram API error: {}",
                resp.description.unwrap_or_default()
            );
        }
    }

    /// Long-poll for callback queries (button clicks)
    pub async fn poll_updates(&self, offset: i64, timeout: u64) -> Result<Vec<Update>> {
        let url = format!(
            "{}{}/getUpdates?offset={}&timeout={}&allowed_updates=[\"callback_query\"]",
            self.base_url,
            self.bot_token.expose(),
            offset,
            timeout
        );

        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(timeout + 5))
            .send()
            .await
            .map_err(scrub_url)?;

        let tg_resp: TgResponse<Vec<Update>> = resp.json().await.map_err(scrub_url)?;

        if tg_resp.ok {
            Ok(tg_resp.result.unwrap_or_default())
        } else {
            anyhow::bail!(
                "Telegram getUpdates error: {}",
                tg_resp.description.unwrap_or_default()
            );
        }
    }

    /// Replace the body of a previously-sent message — used by the
    /// HITL daemon to reflect outcome state (`⏳`, `✅`, `❌`,
    /// `⚠️ Stale`) on the original approval message instead of
    /// leaving the inline keyboard stale forever.
    ///
    /// Sends `editMessageText` with the inline keyboard EMPTY
    /// (`reply_markup: { inline_keyboard: [[]] }`) so the buttons
    /// disappear from the message after the outcome is recorded.
    /// Telegram silently ignores the edit if the new content is
    /// identical to the previous body — operators can re-emit the
    /// same status safely.
    ///
    /// `text` is sent as plain text (no `parse_mode`) — same
    /// reasoning as `send_message`: lifecycle status strings contain
    /// `[REDACTED]`, action verbs, error fragments that would trip
    /// `MarkdownV2` parsing if any contained reserved chars.
    pub async fn edit_message_text(&self, message_id: i64, text: &str) -> Result<()> {
        let url = format!(
            "{}{}/editMessageText",
            self.base_url,
            self.bot_token.expose()
        );
        let payload = serde_json::json!({
            "chat_id": self.chat_id,
            "message_id": message_id,
            "text": text,
            // Empty keyboard = clear the buttons.
            "reply_markup": { "inline_keyboard": Vec::<Vec<()>>::new() },
        });
        let resp = self
            .http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(scrub_url)?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            // Telegram returns 400 for "message is not modified" —
            // not actually an error from our perspective. Suppress.
            if body.contains("message is not modified") {
                return Ok(());
            }
            anyhow::bail!("Telegram editMessageText {status}: {body}");
        }
        Ok(())
    }

    /// Answer a callback query to remove the loading state on the button
    pub async fn answer_callback(&self, callback_query_id: &str, text: &str) -> Result<()> {
        let url = format!(
            "{}{}/answerCallbackQuery",
            self.base_url,
            self.bot_token.expose()
        );
        let payload = serde_json::json!({
            "callback_query_id": callback_query_id,
            "text": text
        });

        self.http
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(scrub_url)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hermetic proof for the bot-token log-leak fix: a transport failure
    // (connection refused on a dead port) must NOT carry the token into
    // the error's Display, because the token lives in the request URL.
    // Port 1 on loopback refuses fast — no network, no fixture.
    #[tokio::test]
    async fn transport_error_does_not_leak_bot_token_in_display() {
        const SENTINEL: &str = "7654321:AAH-liveBotTokenSENTINEL";
        let gw = TelegramGateway::with_base_url(
            SENTINEL,
            "-100".to_string(),
            "http://127.0.0.1:1/bot".to_string(),
        );

        // Every request path funnels errors through scrub_url; hit a few.
        let errs = [
            gw.send_message("hi").await.unwrap_err(),
            gw.poll_updates(0, 0).await.unwrap_err(),
            gw.answer_callback("cbid", "ok").await.unwrap_err(),
        ];
        for e in errs {
            let display = format!("{e}");
            let alternate = format!("{e:#}");
            let debug = format!("{e:?}");
            for rendered in [&display, &alternate, &debug] {
                assert!(
                    !rendered.contains(SENTINEL),
                    "bot token leaked into a Telegram transport error: {rendered}"
                );
                // And the token-bearing URL itself must be gone.
                assert!(
                    !rendered.contains("/bot"),
                    "token-bearing URL survived scrubbing: {rendered}"
                );
            }
        }
    }

    #[test]
    fn new_for_probe_seeds_distinct_non_zero_32_byte_hmac_keys_in_memory() {
        let gw1 =
            TelegramGateway::new_for_probe("token-1", "100".to_string()).expect("new_for_probe 1");
        let gw2 =
            TelegramGateway::new_for_probe("token-2", "100".to_string()).expect("new_for_probe 2");
        assert_eq!(gw1.hmac_key.len(), 32);
        assert_eq!(gw2.hmac_key.len(), 32);
        assert!(
            gw1.hmac_key.iter().any(|&b| b != 0),
            "probe HMAC key 1 must not be all zeros"
        );
        assert!(
            gw2.hmac_key.iter().any(|&b| b != 0),
            "probe HMAC key 2 must not be all zeros"
        );
        assert_ne!(
            gw1.hmac_key, gw2.hmac_key,
            "two probe gateways must generate distinct random 32-byte keys"
        );
    }

    #[test]
    fn every_markdown_v2_reserved_character_is_escaped() {
        assert_eq!(
            escape_markdown_v2(r"_*[]()~`>#+-=|{}.!\"),
            r"\_\*\[\]\(\)\~\`\>\#\+\-\=\|\{\}\.\!\\"
        );
        assert_eq!(escape_markdown_v2("stop vm 100"), "stop vm 100");
        assert_eq!(escape_markdown_v2("pve-1.lan"), r"pve\-1\.lan");
    }

    #[test]
    fn the_verifier_reads_the_key_the_keyboard_was_signed_with() {
        let gw = TelegramGateway::new_for_probe("token", "100".to_string()).expect("gateway");
        assert_eq!(gw.hmac_key(), gw.hmac_key.as_slice());
        let kb = gw.build_approval_keyboard("0123456789abcdef");
        let data = &kb.inline_keyboard[0][0].callback_data;
        let (payload, tag) = data.rsplit_once(':').expect("signed data");
        assert!(crate::hitl::hmac_key::verify(gw.hmac_key(), payload, tag));
    }

    /// The HTTP timeout of a long poll is the poll timeout plus a margin,
    /// so a poll of 0 s still waits for a slow reply instead of failing.
    #[tokio::test]
    async fn a_long_poll_waits_past_its_poll_timeout() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bottoken/getUpdates"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"ok": true, "result": []}))
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(&server)
            .await;
        let gw = TelegramGateway::with_base_url(
            "token",
            "100".to_string(),
            format!("{}/bot", server.uri()),
        );
        let updates = gw.poll_updates(0, 0).await.expect("poll within the margin");
        assert!(updates.is_empty());
    }

    #[tokio::test]
    async fn editing_a_message_fails_only_on_a_real_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for (status, body, want_ok) in [
            (200, r#"{"ok":true,"result":true}"#, true),
            (
                400,
                r#"{"ok":false,"description":"Bad Request: message is not modified"}"#,
                true,
            ),
            (
                400,
                r#"{"ok":false,"description":"Bad Request: message to edit not found"}"#,
                false,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/bottoken/editMessageText"))
                .respond_with(ResponseTemplate::new(status).set_body_string(body))
                .mount(&server)
                .await;
            let gw = TelegramGateway::with_base_url(
                "token",
                "100".to_string(),
                format!("{}/bot", server.uri()),
            );
            let res = gw.edit_message_text(42, "done").await;
            if want_ok {
                assert!(res.is_ok(), "{status} {body}: {res:?}");
            } else {
                let err = format!("{:#}", res.expect_err("a real error"));
                assert!(
                    err.contains("400") && err.contains("message to edit not found"),
                    "{err}"
                );
            }
        }
    }
}
