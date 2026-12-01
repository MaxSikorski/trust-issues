//! Drive the real RPC router without binding a socket.
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use serde_json::Value;
use tower::ServiceExt;

pub fn basic(login: &[u8]) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(login)
    )
}

pub async fn request(
    app: &Router,
    path: &str,
    login: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut req = if path == "/" {
        Request::post(path)
    } else {
        Request::get(path)
    };
    if let Some(login) = login {
        req = req.header(header::AUTHORIZATION, login);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}
