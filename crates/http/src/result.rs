//! Typed result aliases used by HTTP handlers.

use salvo::prelude::Json;
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// The canonical JSON result shape returned by typed handlers.
pub type JsonResult<T> = Result<Json<T>, AppError>;

/// Plain result for handlers that drive the response by hand.
pub type AppResult<T> = Result<T, AppError>;

/// Empty-payload handlers still emit a JSON object.
pub type EmptyResult = JsonResult<EmptyResponseBody>;

/// Wrap a value in `Json` for `?`-friendly handler returns.
pub fn json_ok<T>(value: T) -> JsonResult<T> {
    Ok(Json(value))
}

/// Return the canonical empty JSON object.
pub fn empty_ok() -> EmptyResult {
    json_ok(EmptyResponseBody {})
}

/// Marker response type used by [`empty_ok`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, salvo::oapi::ToSchema)]
pub struct EmptyResponseBody {}

/// The SDK response retains its schema while its publication owns a live cut.
pub struct GuardedJson<T> {
    value: T,
    guard: Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>,
}

pub type GuardedJsonResult<T> = Result<GuardedJson<T>, AppError>;

pub fn guarded_json_ok<T>(
    value: T,
    guard: Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>,
) -> GuardedJsonResult<T> {
    Ok(GuardedJson { value, guard })
}

impl<T: salvo::oapi::ToSchema> salvo::oapi::ToResponses for GuardedJson<T> {
    fn to_responses(components: &mut salvo::oapi::Components) -> salvo::oapi::Responses {
        <Json<T> as salvo::oapi::ToResponses>::to_responses(components)
    }
}

impl<T: salvo::oapi::ToSchema> salvo::oapi::EndpointOutRegister for GuardedJson<T> {
    fn register(components: &mut salvo::oapi::Components, operation: &mut salvo::oapi::Operation) {
        <Json<T> as salvo::oapi::EndpointOutRegister>::register(components, operation);
    }
}

impl<T: Serialize + Send> salvo::Scribe for GuardedJson<T> {
    fn render(self, res: &mut salvo::Response) {
        let Some(mut guard) = self.guard else {
            salvo::Scribe::render(Json(self.value), res);
            return;
        };
        let bytes = match arkret_canonical::canonical_json_bytes(&self.value) {
            Ok(bytes) => bytes::Bytes::from(bytes),
            Err(_) => {
                salvo::Scribe::render(salvo::http::StatusError::internal_server_error(), res);
                return;
            }
        };
        res.headers_mut().insert(
            salvo::http::header::CONTENT_TYPE,
            salvo::http::HeaderValue::from_static("application/json; charset=utf-8"),
        );
        res.stream(async_stream::stream! {
            if !guard.prepare_handoff().await {
                yield Err(std::io::Error::other("content delivery time authority changed"));
                return;
            }
            yield Ok::<bytes::Bytes, std::io::Error>(bytes);
            if guard.finish().await.is_err() {
                yield Err(std::io::Error::other("content delivery cut could not be released"));
            }
        });
    }
}

#[cfg(test)]
mod guarded_publication_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use futures_util::StreamExt;
    use salvo::Scribe as _;

    use super::guarded_json_ok;

    struct HeldGuard {
        permit: tokio::sync::OwnedSemaphorePermit,
        finished: Arc<AtomicBool>,
        allowed: bool,
    }
    #[async_trait::async_trait]
    impl coland_storage::AccountContentDeliveryGuard for HeldGuard {
        fn permits_handoff(&self) -> bool {
            self.allowed
        }
        async fn finish(self: Box<Self>) -> coland_storage::PersistenceResult<()> {
            self.finished.store(true, Ordering::SeqCst);
            drop(self.permit);
            Ok(())
        }
    }

    #[tokio::test]
    async fn authorized_read_releases_cut_only_after_body_frame() {
        let lock = Arc::new(tokio::sync::Semaphore::new(1));
        let finished = Arc::new(AtomicBool::new(false));
        let guard = HeldGuard {
            permit: lock.clone().acquire_owned().await.unwrap(),
            finished: finished.clone(),
            allowed: true,
        };
        let mut response = salvo::Response::new();
        guarded_json_ok("authorized", Some(Box::new(guard)))
            .unwrap()
            .render(&mut response);
        assert!(lock.clone().try_acquire_owned().is_err());
        let mut body = response.take_body();
        let frame = body.next().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(
            serde_json::from_slice::<String>(&frame).unwrap(),
            "authorized"
        );
        assert!(!finished.load(Ordering::SeqCst));
        assert!(lock.clone().try_acquire_owned().is_err());
        assert!(body.next().await.is_none());
        assert!(finished.load(Ordering::SeqCst));
        assert!(lock.clone().try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn changed_time_authority_never_yields_the_body() {
        let lock = Arc::new(tokio::sync::Semaphore::new(1));
        let finished = Arc::new(AtomicBool::new(false));
        let guard = HeldGuard {
            permit: lock.clone().acquire_owned().await.unwrap(),
            finished: finished.clone(),
            allowed: false,
        };
        let mut response = salvo::Response::new();
        guarded_json_ok("authorized", Some(Box::new(guard)))
            .unwrap()
            .render(&mut response);
        let mut body = response.take_body();
        assert!(body.next().await.unwrap().is_err());
        assert!(!finished.load(Ordering::SeqCst));
        drop(body);
        assert!(lock.clone().try_acquire_owned().is_ok());
    }
}
