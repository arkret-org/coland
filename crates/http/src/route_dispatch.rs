use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::bail;
use salvo::http::Method;
use salvo::prelude::*;
use salvo::routing::FilterInfo;

use crate::util::render_error;

/// Walk the live salvo router and collect every registered `path -> methods`
/// pair. This is the single source of truth for the 404/405 known-route table
/// and is independent of OpenAPI generation.
pub(crate) type RegisteredRoutes = BTreeMap<String, BTreeSet<String>>;

pub(crate) fn collect_registered_routes(router: &Router) -> anyhow::Result<RegisteredRoutes> {
    fn walk(
        router: &Router,
        parent_path: &str,
        parent_method: Option<&str>,
        routes: &mut RegisteredRoutes,
    ) -> anyhow::Result<()> {
        let mut path = parent_path.to_owned();
        let mut method = parent_method.map(str::to_owned);
        for filter in router.filters() {
            match filter.info() {
                FilterInfo::Path(fragment) => path = join_route_path(&path, &fragment),
                FilterInfo::Method(candidate) => {
                    let candidate = candidate.as_str().to_ascii_lowercase();
                    if candidate == "options" {
                        return Ok(());
                    }
                    if let Some(existing) = &method
                        && existing != &candidate
                    {
                        bail!(
                            "route `{path}` has conflicting method filters `{existing}` and `{candidate}`"
                        );
                    }
                    method = Some(candidate);
                }
                FilterInfo::Scheme(_)
                | FilterInfo::Host(_)
                | FilterInfo::Port(_)
                | FilterInfo::Other(_) => {}
            }
        }

        if router.goal.is_some()
            && let Some(method) = &method
            && !path.contains("{**")
        {
            routes
                .entry(path.clone())
                .or_default()
                .insert(method.clone());
        }
        for child in router.routers() {
            walk(child, &path, method.as_deref(), routes)?;
        }
        Ok(())
    }

    let mut routes = RegisteredRoutes::new();
    walk(router, "", None, &mut routes)?;
    Ok(routes)
}

fn join_route_path(parent: &str, fragment: &str) -> String {
    let parent = parent.trim_matches('/');
    let fragment = fragment.trim_matches('/');
    match (parent.is_empty(), fragment.is_empty()) {
        (true, true) => "/".to_owned(),
        (true, false) => format!("/{fragment}"),
        (false, true) => format!("/{parent}"),
        (false, false) => format!("/{parent}/{fragment}"),
    }
}

/// Return the path/method registry from the state-independent production
/// router, including transport-specialized endpoints without OpenAPI metadata.
pub fn product_registered_routes() -> anyhow::Result<BTreeMap<String, BTreeSet<String>>> {
    collect_registered_routes(&crate::routing::application_surface_router(true))
}

/// Catch-all handler under `/_arkret/*` (and the deployment-local
/// `/_coland/*` operator + product namespace, which carries its own
/// catch-all and must answer errors identically).
///
/// Per `arkret/spec/v1/zh/sync/api-conventions.md` §10:
/// * Unknown path -> `404 Not Found` with the `unrecognized_endpoint` Problem.
/// * Known path, wrong method -> `405 Method Not Allowed` with the `method_not_allowed` Problem and
///   an `Allow` header listing supported methods.
///
/// Salvo's own 405 logic doesn't populate `Allow`, so we do the
/// disambiguation using [`KnownRoutes`] for this service instance.
#[handler]
pub async fn api_not_found(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let path = req.uri().path();
    if let Some(methods) = depot
        .get_typed::<KnownRoutes>()
        .ok()
        .and_then(|routes| routes.allow_methods_for_path(path))
    {
        let allow = methods
            .iter()
            .map(|m| m.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(allow_value) = salvo::http::HeaderValue::from_str(&allow) {
            res.headers_mut()
                .insert(salvo::http::header::ALLOW, allow_value);
        }
        crate::error::AppError::param_missing("method not allowed")
            .with_rejection_code(arkret_wire::ReasonCode::METHOD_NOT_ALLOWED)
            .write(req, depot, res)
            .await;
        return;
    }
    crate::error::AppError::not_found("unrecognized endpoint")
        .with_rejection_code(arkret_wire::ReasonCode::UNRECOGNIZED_ENDPOINT)
        .write(req, depot, res)
        .await;
}

/// Path/method patterns from one live application router, never from the
/// documentation. Each mounted service gets its own independent table so the
/// development harness cannot affect a different service in the same process.
#[derive(Clone)]
pub(crate) struct KnownRoutes(Arc<Vec<(String, Vec<Method>)>>);

impl KnownRoutes {
    pub(crate) fn from_registered(registered_routes: &RegisteredRoutes) -> Self {
        Self(Arc::new(
            registered_routes
                .iter()
                .filter(|(path, _)| path.starts_with("/_arkret/") || path.starts_with("/_coland/"))
                .filter_map(|(path, methods)| {
                    let methods: Vec<_> = methods
                        .iter()
                        .filter_map(|method| method_name_to_method(method))
                        .collect();
                    (!methods.is_empty()).then(|| (path.clone(), methods))
                })
                .collect(),
        ))
    }
}

fn method_name_to_method(method: &str) -> Option<Method> {
    Some(match method {
        "get" => Method::GET,
        "post" => Method::POST,
        "put" => Method::PUT,
        "delete" => Method::DELETE,
        "patch" => Method::PATCH,
        "head" => Method::HEAD,
        "options" => Method::OPTIONS,
        // TRACE is not part of the Arkret HTTP binding; exclude it so it
        // doesn't pollute the `Allow` header.
        "trace" => return None,
        _ => return None,
    })
}

/// Resolve a concrete request path to the list of HTTP methods supported
/// by any registered pattern that matches it. Returns `None` when the
/// path doesn't correspond to a known route (→ caller emits 404), or
/// `Some(methods)` otherwise (→ caller emits 405 with `Allow`).
impl KnownRoutes {
    fn allow_methods_for_path(&self, path: &str) -> Option<Vec<Method>> {
        let routes = self.0.iter();
        // `http::Method` doesn't implement `Ord`, so we collect into a `Vec`
        // and de-duplicate by string identity. The ordering used for the
        // emitted `Allow` header is the canonical CRUD order
        // (`METHOD_HEADER_ORDER`) so two distinct route patterns that
        // contribute the same method set yield a stable, comparable header.
        let mut all: Vec<Method> = Vec::new();
        let mut matched = false;
        for (pattern, methods) in routes {
            if pattern_matches_path(pattern, path) {
                matched = true;
                for m in methods {
                    if !all.iter().any(|existing| existing == m) {
                        all.push(m.clone());
                    }
                }
            }
        }
        if !matched {
            return None;
        }
        let mut sorted: Vec<Method> = Vec::with_capacity(all.len());
        for canonical in METHOD_HEADER_ORDER {
            if let Some(idx) = all.iter().position(|m| m == canonical) {
                sorted.push(all.remove(idx));
            }
        }
        // Append anything left over (shouldn't happen — protocol is bounded
        // to the canonical set) so we never silently drop methods.
        sorted.extend(all);
        Some(sorted)
    }

    pub(crate) fn is_registered(&self, method: &Method, path: &str) -> bool {
        self.allow_methods_for_path(path)
            .is_some_and(|methods| methods.iter().any(|item| item == method))
    }
}

/// Canonical order for the `Allow` response header. Matches the order
/// the spec example uses (`Allow: POST, GET, ...`) so produced headers
/// are stable across runs and easy to diff in tests.
const METHOD_HEADER_ORDER: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];

/// Segment-based match between a router path pattern (which may contain
/// `{param}` placeholders) and a concrete request path. Both must have
/// the same segment count; literal segments must compare byte-equal and
/// `{...}` segments accept any non-empty single segment.
///
/// Catchall wildcards (`{**rest}`) intentionally do not appear in the
/// route map — they're only used by the unrecognized-endpoint catch-all
/// itself and so should never participate in 405 disambiguation.
pub fn pattern_matches_path(pattern: &str, path: &str) -> bool {
    let pattern_parts: Vec<&str> = pattern.trim_matches('/').split('/').collect();
    let path_parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if pattern_parts.len() != path_parts.len() {
        return false;
    }
    for (p, q) in pattern_parts.iter().zip(path_parts.iter()) {
        if p.starts_with('{') && p.ends_with('}') {
            // `{...}` placeholder — accept any single non-empty segment.
            if q.is_empty() {
                return false;
            }
            continue;
        }
        if p != q {
            return false;
        }
    }
    true
}

#[handler]
pub async fn error_catcher(res: &mut Response, ctrl: &mut FlowCtrl) {
    let status = res.status_code.unwrap_or(StatusCode::NOT_FOUND);
    if !(status.is_client_error() || status.is_server_error()) {
        return;
    }
    if !(res.body_mut().is_none() || res.body_mut().is_error()) {
        return;
    }

    // error-code-registry.json alignment for typed-body extractor rejections
    // (`JsonBody<T>` surfaces a 400 StatusError caused by
    // `ParseError::SerdeJson`):
    //   * body parses as JSON but violates the declared schema contract (missing field / bad typed
    //     value) → 422 `schema_violation`;
    //   * invalid JSON syntax or EOF → 400 `json_invalid`.
    if status == StatusCode::BAD_REQUEST
        && let salvo::http::ResBody::Error(status_error) = &res.body
        && let Some(parse_error) = status_error
            .cause
            .as_ref()
            .and_then(|cause| cause.downcast_ref::<salvo::http::ParseError>())
        && let salvo::http::ParseError::SerdeJson(serde_error) = parse_error
    {
        if serde_error.classify() == serde_json::error::Category::Data {
            let detail = format!("request body violates the declared schema: {serde_error}");
            render_error(
                res,
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                &detail,
            );
        } else {
            let detail = format!("request body is not valid JSON: {serde_error}");
            crate::error::render_error_with_reason_code(
                res,
                StatusCode::BAD_REQUEST,
                crate::error::ErrorCode::INVALID_REQUEST,
                &detail,
                arkret_wire::ReasonCode::JSON_INVALID,
                None,
            );
        }
        ctrl.skip_rest();
        return;
    }

    let (code, reason_code, message) = match status {
        StatusCode::NOT_FOUND => (crate::error::ErrorCode::NOT_FOUND, None, "not found"),
        StatusCode::METHOD_NOT_ALLOWED => (
            crate::error::ErrorCode::INVALID_REQUEST,
            Some(arkret_wire::ReasonCode::METHOD_NOT_ALLOWED),
            "method not allowed",
        ),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            crate::error::ErrorCode::INVALID_REQUEST,
            None,
            "unsupported media type",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            crate::error::ErrorCode::PAYLOAD_TOO_LARGE,
            None,
            "payload too large",
        ),
        StatusCode::TOO_MANY_REQUESTS => {
            (crate::error::ErrorCode::RATE_LIMITED, None, "rate limited")
        }
        StatusCode::INTERNAL_SERVER_ERROR => (
            crate::error::ErrorCode::INTERNAL_ERROR,
            None,
            "internal server error",
        ),
        _ if status.is_client_error() => (
            crate::error::ErrorCode::INVALID_REQUEST,
            Some(arkret_wire::ReasonCode::PARAM_INVALID),
            "invalid request",
        ),
        _ => (
            crate::error::ErrorCode::INTERNAL_ERROR,
            None,
            "internal server error",
        ),
    };
    if let Some(reason_code) = reason_code {
        crate::error::render_error_with_reason_code(res, status, code, message, reason_code, None);
    } else {
        render_error(res, status, code, message);
    }
    ctrl.skip_rest();
}

#[handler]
pub async fn wait_for_sync_token(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let header_name = salvo::http::header::HeaderName::from_static("x-arkret-wait-for");
    let values: Vec<_> = req.headers().get_all(&header_name).iter().collect();
    let query_alias = req.uri().query().is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .any(|(name, _)| name == "wait_for" || name.starts_with("consistency"))
    });
    if values.is_empty() && !query_alias {
        ctrl.call_next(req, depot, res).await;
        return;
    }
    let operation =
        arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path());
    if query_alias
        || values.len() != 1
        || operation.and_then(|op| op.wait_for_carrier("http_json"))
            != Some(("header", "X-Arkret-Wait-For"))
    {
        crate::error::render_error_with_reason_code(
            res,
            StatusCode::BAD_REQUEST,
            crate::error::ErrorCode::INVALID_REQUEST,
            "unregistered or duplicate wait-for carrier",
            arkret_wire::ReasonCode::PARAM_INVALID,
            None,
        );
        return;
    }
    let Ok(header_value) = values[0].to_str() else {
        crate::error::render_error_code(
            crate::error::ErrorCode::InvalidRequest,
            res,
            "X-Arkret-Wait-For must be ASCII",
        );
        return;
    };
    let token = header_value.trim();
    // The authenticated consumer performs typed purpose/expiry/binding
    // validation. Do not collapse an expired token to cursor_invalid here.
    if arkret_wire::Cursor::new(token.to_owned()).is_err() {
        crate::error::render_error_code(
            crate::error::ErrorCode::InvalidRequest,
            res,
            "exactly one cursor is required",
        );
        return;
    }
    depot.insert_typed(WaitForSyncToken(token.to_owned()));
    ctrl.call_next(req, depot, res).await;
}

#[derive(Clone, Debug)]
pub struct WaitForSyncToken(pub String);

/// Unit tests for the `api_not_found` 404/405 disambiguation logic —
/// specifically [`pattern_matches_path`] and the supporting helpers.
/// Salvo wiring (the actual HTTP shape returned by the catch-all router)
/// is covered by the integration test
/// `framework_errors_use_problem_details` in `tests/http_api/openapi.rs`.
#[cfg(test)]
mod framework_error_routing_tests;
