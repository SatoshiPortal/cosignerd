//! swagger-ui-dist checked in under `dist/` (see `dist/VERSION`) and served from the binary,
//! so a daemon's `/swagger-ui` works without reaching a CDN.

use std::sync::Arc;

use axum::http::header::CONTENT_TYPE;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use utoipa::openapi::OpenApi;

const JS: &str = include_str!("../dist/swagger-ui-bundle.js");
const CSS: &str = include_str!("../dist/swagger-ui.css");

const HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
<link rel="stylesheet" href="/swagger-ui/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="/swagger-ui/swagger-ui-bundle.js"></script>
<script>
SwaggerUIBundle({ url: "/api-docs/openapi.json", dom_id: "#swagger-ui", deepLinking: true });
</script>
</body>
</html>
"##;

/// `/api-docs/openapi.json` serving `api`, `/swagger-ui` and the two files it loads.
pub fn routes<S>(title: &'static str, api: OpenApi) -> Router<S>
where
	S: Clone + Send + Sync + 'static,
{
	let api = Arc::new(api);
	Router::new()
		.route("/api-docs/openapi.json", get(move || async move { Json(api.as_ref().clone()) }))
		.route("/swagger-ui", get(move || async move { Html(HTML.replace("{{title}}", title)) }))
		.route("/swagger-ui/swagger-ui-bundle.js", get(|| async { text("text/javascript", JS) }))
		.route("/swagger-ui/swagger-ui.css", get(|| async { text("text/css", CSS) }))
}

fn text(content_type: &'static str, body: &'static str) -> Response {
	([(CONTENT_TYPE, content_type)], body).into_response()
}
