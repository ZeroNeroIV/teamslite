use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use session::{App, SPACES, Scope, Session};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::links::{LinkImage, fetch_image_view, trusted_ams_image_url};
use crate::messages::ensure_success;
use crate::pins::transport::{CSA_RESOURCE, CSA_SCOPE, skype_fetch_answer};

const AMS_BASE: &str = "https://de-prod.asyncgw.teams.microsoft.com/";
const AMS_CLIENT_VERSION: &str = "1415/1.0.0.2018090100";
const AUTHZ_URL: &str = "https://teams.cloud.microsoft/api/authsvc/v1.0/authz";
const SKYPE_TOKEN_MARGIN: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(crate) struct NativeSkypeAuth {
    pub(crate) skype_token: Zeroizing<String>,
    pub(crate) chat_service: Option<String>,
    expires_at: Instant,
}

pub(crate) async fn native_skype_token(session: &Session) -> Result<NativeSkypeAuth> {
    static CACHE: OnceLock<Mutex<HashMap<Option<String>, NativeSkypeAuth>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let tenant_key = session.tenant().map(str::to_owned);
    {
        let guard = cache.lock().await;
        if let Some(entry) = guard.get(&tenant_key)
            && entry.expires_at > Instant::now() + SKYPE_TOKEN_MARGIN
        {
            return Ok(entry.clone());
        }
    }

    let spaces_token = session
        .access_token(
            App::Teams,
            &Scope::new(SPACES, "authorization.readwrite"),
            false,
        )
        .await?;
    session::ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| Error::UnexpectedAnswer(format!("authz client build failed: {e}")))?;
    let resp = client
        .post(AUTHZ_URL)
        .bearer_auth(spaces_token)
        .send()
        .await
        .map_err(|e| Error::UnexpectedAnswer(format!("authz request failed: {e}")))?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(Error::UnexpectedAnswer(format!(
            "authz_http_{}: {}",
            status.as_u16(),
            body_text.chars().take(200).collect::<String>()
        )));
    }
    let answer: Value = serde_json::from_str(&body_text)
        .map_err(|e| Error::UnexpectedAnswer(format!("authz_shape: {e}")))?;
    let skype_token = answer
        .pointer("/tokens/skypeToken")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::UnexpectedAnswer("authz_shape: missing skypeToken".into()))?;
    let expires_in = answer
        .pointer("/tokens/expiresIn")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    let chat_service = answer
        .pointer("/regionGtms/chatService")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let entry = NativeSkypeAuth {
        skype_token: Zeroizing::new(skype_token.to_owned()),
        chat_service,
        expires_at: Instant::now() + Duration::from_secs(expires_in),
    };
    cache.lock().await.insert(tenant_key, entry.clone());
    Ok(entry)
}

async fn native_ams_upload(
    session: &Session,
    timeout: Duration,
    create_body: Value,
    content_suffix: &str,
    bytes: &[u8],
) -> Result<String> {
    let auth = native_skype_token(session).await?;
    session::ensure_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|e| Error::UnexpectedAnswer(format!("ams client build failed: {e}")))?;
    let objects_url = format!("{AMS_BASE}v1/objects/");
    let auth_header = format!("skype_token {}", auth.skype_token.as_str());

    let created = client
        .post(&objects_url)
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .header("x-ms-client-version", AMS_CLIENT_VERSION)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&create_body)
        .send()
        .await
        .map_err(|e| Error::UnexpectedAnswer(format!("ams create failed: {e}")))?;
    let created_status = created.status();
    let created_text = created.text().await.unwrap_or_default();
    if !created_status.is_success() {
        return Err(Error::UnexpectedAnswer(format!(
            "ams create HTTP {}: {}",
            created_status.as_u16(),
            created_text.chars().take(300).collect::<String>()
        )));
    }
    let created_json: Value = serde_json::from_str(&created_text)
        .map_err(|e| Error::UnexpectedAnswer(format!("ams create invalid json: {e}")))?;
    let id = uploaded_object_id(&created_json)?;

    let put_url = format!(
        "{objects_url}{}/content/{content_suffix}",
        utf8_percent_encode(&id, NON_ALPHANUMERIC)
    );
    let mut put_req = client
        .put(&put_url)
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .header("x-ms-client-version", AMS_CLIENT_VERSION)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
    if !bytes.is_empty() {
        put_req = put_req.header(
            reqwest::header::CONTENT_RANGE,
            format!("bytes 0-{}/{}", bytes.len() - 1, bytes.len()),
        );
    }
    let stored = put_req
        .body(bytes.to_vec())
        .send()
        .await
        .map_err(|e| Error::UnexpectedAnswer(format!("ams put failed: {e}")))?;
    let stored_status = stored.status();
    if !stored_status.is_success() {
        let stored_text = stored.text().await.unwrap_or_default();
        return Err(Error::UnexpectedAnswer(format!(
            "ams put HTTP {}: {}",
            stored_status.as_u16(),
            stored_text.chars().take(300).collect::<String>()
        )));
    }
    Ok(id)
}
const UPLOAD_BODY: &str = concat!(
    include_str!("../assets/skype_token.js"),
    include_str!("../assets/ams_upload.js")
);
const GROUP_PICTURE_BODY: &str = concat!(
    include_str!("../assets/skype_token.js"),
    include_str!("../assets/ams_group_picture.js")
);
const DOWNLOAD_BODY: &str = concat!(
    include_str!("../assets/skype_token.js"),
    include_str!("../assets/ams_download.js")
);
const FULL_SIZE_VIEW: &str = "/views/imgpsh_fullsize";
const GROUP_PICTURE_VIEW: &str = "/views/avatar_fullsize";
/// An image goes up in one request, so a slow uplink needs time beyond the evaluate timeout.
const SLOW_UPLINK_BYTES_PER_SECOND: u64 = 128 * 1024;

pub(crate) fn upload_allowance(bytes: &[u8]) -> Duration {
    Duration::from_secs(bytes.len() as u64 / SLOW_UPLINK_BYTES_PER_SECOND)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmsImage {
    pub object_id: String,
    pub url: String,
}

pub fn full_size_url(object_id: &str) -> String {
    format!("{AMS_BASE}v1/objects/{object_id}{FULL_SIZE_VIEW}")
}

/// The view a group chat's `picture` thread property points at.
pub fn group_picture_url(object_id: &str) -> String {
    format!("{AMS_BASE}v1/objects/{object_id}{GROUP_PICTURE_VIEW}")
}

pub(crate) fn uploaded_object_id(body: &Value) -> Result<String> {
    let object_id = body
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
        .ok_or_else(|| Error::UnexpectedAnswer("ams upload has no object id".into()))?;
    Ok(object_id.to_owned())
}

fn uploaded_image(body: &Value) -> Result<AmsImage> {
    let object_id = uploaded_object_id(body)?;
    Ok(AmsImage {
        url: full_size_url(&object_id),
        object_id,
    })
}

fn uploaded_group_picture(body: &Value) -> Result<AmsImage> {
    let object_id = uploaded_object_id(body)?;
    Ok(AmsImage {
        url: group_picture_url(&object_id),
        object_id,
    })
}

pub struct Ams {
    session: Session,
}

impl Ams {
    pub fn new(session: &Session) -> Self {
        Ams {
            session: session.clone(),
        }
    }

    /// The image is readable by members of `conversation_id` only.
    pub async fn upload_image(
        &self,
        conversation_id: &str,
        bytes: &[u8],
        filename: &str,
    ) -> Result<AmsImage> {
        if !self.session.supports_cdp() {
            let id = native_ams_upload(
                &self.session,
                Duration::from_secs(60) + upload_allowance(bytes),
                json!({
                    "type": "pish/image",
                    "permissions": { conversation_id: ["read"] },
                    "sharingMode": "Inline",
                    "filename": filename,
                }),
                "imgpsh",
                bytes,
            )
            .await?;
            return uploaded_image(&json!({ "id": id }));
        }
        let arguments = json!({
            "base": AMS_BASE,
            "conversationId": conversation_id,
            "filename": filename,
            "base64": STANDARD.encode(bytes),
        });
        // A large upload can take minutes; on the shared queue it would hold up sync and token refreshes.
        let answer = self
            .session
            .with_independent_page_queue()
            .run_with_token_allowing(
                App::Teams,
                &Scope::new(CSA_RESOURCE, CSA_SCOPE),
                UPLOAD_BODY,
                &arguments,
                false,
                upload_allowance(bytes),
            )
            .await?;
        let answer = skype_fetch_answer(answer);
        ensure_success(&answer)?;
        uploaded_image(&answer.body)
    }

    /// Teams' group chat picture: one `avatar/group` object readable by the chat's members, the picture
    /// uploaded as its `avatar` content; AMS makes the views from it (`avatar_fullsize` and
    /// `avatar_fullsize_transparent`; those two take no upload). Answers the `avatar_fullsize` view the
    /// chat's `picture` property is set to.
    pub async fn upload_group_picture(&self, thread_id: &str, jpeg: &[u8]) -> Result<AmsImage> {
        if !self.session.supports_cdp() {
            let id = native_ams_upload(
                &self.session,
                Duration::from_secs(60),
                json!({
                    "type": "avatar/group",
                    "permissions": { thread_id: ["read"] },
                }),
                "avatar",
                jpeg,
            )
            .await?;
            return uploaded_group_picture(&json!({ "id": id }));
        }
        let arguments = json!({
            "base": AMS_BASE,
            "conversationId": thread_id,
            "jpeg": STANDARD.encode(jpeg),
        });
        let answer = self
            .session
            .run_with_token(
                App::Teams,
                &Scope::new(CSA_RESOURCE, CSA_SCOPE),
                GROUP_PICTURE_BODY,
                &arguments,
                false,
            )
            .await?;
        let answer = skype_fetch_answer(answer);
        ensure_success(&answer)?;
        uploaded_group_picture(&answer.body)
    }

    /// Reads an AMS image view such as `.../v1/objects/{id}/views/imgo` with the Skype token.
    pub async fn download_image(&self, url: &str) -> Result<LinkImage> {
        let Some(url) = trusted_ams_image_url(url) else {
            return Err(Error::UnexpectedAnswer(format!(
                "not an AMS image url: {url}"
            )));
        };
        let scope = Scope::new(CSA_RESOURCE, CSA_SCOPE);
        let args = json!({ "url": url.as_str() });
        fetch_image_view(url.as_str(), || async {
            if !self.session.supports_cdp() {
                let auth = native_skype_token(&self.session).await?;
                session::ensure_crypto_provider();
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(60))
                    .build()
                    .map_err(|e| {
                        Error::UnexpectedAnswer(format!("ams download client build failed: {e}"))
                    })?;
                let resp = client
                    .get(url.as_str())
                    .header(
                        reqwest::header::AUTHORIZATION,
                        format!("skype_token {}", auth.skype_token.as_str()),
                    )
                    .header("x-ms-client-version", AMS_CLIENT_VERSION)
                    .send()
                    .await
                    .map_err(|e| Error::UnexpectedAnswer(format!("ams download failed: {e}")))?;
                let status = resp.status().as_u16();
                let retry_after = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let bytes = resp.bytes().await.map_err(|e| {
                    Error::UnexpectedAnswer(format!("ams download body failed: {e}"))
                })?;
                if !(200..300).contains(&status) {
                    let preview = String::from_utf8_lossy(&bytes)
                        .chars()
                        .take(300)
                        .collect::<String>();
                    return Ok(session::ApiResponse {
                        status,
                        retry_after,
                        body: Value::String(preview),
                    });
                }
                return Ok(session::ApiResponse {
                    status,
                    retry_after,
                    body: json!({
                        "base64": STANDARD.encode(&bytes),
                        "contentType": content_type,
                    }),
                });
            }
            let result = self
                .session
                .run_with_token(App::Teams, &scope, DOWNLOAD_BODY, &args, false)
                .await?;
            Ok(skype_fetch_answer(result))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_uploaded_object_becomes_its_full_size_view() {
        let image = uploaded_image(&json!({"id": "0-weu-d4-abc123"})).unwrap();
        assert_eq!(image.object_id, "0-weu-d4-abc123");
        assert_eq!(
            image.url,
            "https://de-prod.asyncgw.teams.microsoft.com/v1/objects/0-weu-d4-abc123/views/imgpsh_fullsize"
        );
        assert!(uploaded_image(&json!({"id": "../x"})).is_err());
        assert!(uploaded_image(&json!({})).is_err());
    }

    #[test]
    fn an_uploaded_group_picture_becomes_its_avatar_view() {
        let picture = uploaded_group_picture(&json!({"id": "0-weu-d4-abc123"})).unwrap();
        assert_eq!(
            picture.url,
            "https://de-prod.asyncgw.teams.microsoft.com/v1/objects/0-weu-d4-abc123/views/avatar_fullsize"
        );
        assert!(crate::is_ams_object_url(&picture.url));
        assert!(uploaded_group_picture(&json!({"id": "a/b"})).is_err());
    }

    #[test]
    fn the_group_picture_upload_creates_an_avatar_object_with_its_avatar_content() {
        assert!(GROUP_PICTURE_BODY.contains("type: 'avatar/group'"));
        assert!(GROUP_PICTURE_BODY.contains("permissions: {[args.conversationId]: ['read']}"));
        assert!(GROUP_PICTURE_BODY.contains("'/content/avatar'"));
        assert!(GROUP_PICTURE_BODY.contains("atob(args.jpeg)"));
    }
}
