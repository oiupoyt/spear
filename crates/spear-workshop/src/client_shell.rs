//! Embedded Workshop browser shell routes (`GET /workshop/`, `app.css`, `app.js`).

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "static/"]
struct WorkshopStaticAssets;

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

fn serve_asset(path: &str, content_type: &'static str) -> Response {
    let Some(file) = WorkshopStaticAssets::get(path) else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

pub fn shell_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/workshop",
            get(|| async { serve_asset("index.html", "text/html; charset=utf-8") }),
        )
        .route(
            "/workshop/",
            get(|| async { serve_asset("index.html", "text/html; charset=utf-8") }),
        )
        .route(
            "/workshop/app.css",
            get(|| async { serve_asset("app.css", "text/css; charset=utf-8") }),
        )
        .route(
            "/workshop/app.js",
            get(|| async { serve_asset("app.js", "application/javascript; charset=utf-8") }),
        )
}
