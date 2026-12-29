//! Glue for the wired `hub-systems` unit. The native hub in `src/` currently
//! implements the systems routes itself; this module exposes the ported
//! helpers for use when routes move into the unit crate.

use std::collections::HashMap;

use axum::extract::Request;
use axum::response::{IntoResponse, Response};

#[allow(dead_code)]
pub async fn handle(_route: &str, _params: HashMap<String, String>, _req: Request) -> Response {
    (
        axum::http::StatusCode::NOT_IMPLEMENTED,
        "hub-systems glue is not routed separately from the native hub",
    )
        .into_response()
}
