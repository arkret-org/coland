//! Public response-body handoff, cancellation and release contracts.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use coland_http::result::guarded_json_ok;
use futures_util::StreamExt;
use salvo::Scribe as _;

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

#[tokio::test]
async fn replacing_or_cancelling_body_releases_cut_before_and_after_first_frame() {
    for consume_frame in [false, true] {
        let lock = Arc::new(tokio::sync::Semaphore::new(1));
        let finished = Arc::new(AtomicBool::new(false));
        let guard = HeldGuard {
            permit: lock.clone().acquire_owned().await.unwrap(),
            finished: finished.clone(),
            allowed: true,
        };
        let mut response = salvo::Response::new();
        guarded_json_ok(Vec::<String>::new(), Some(Box::new(guard)))
            .unwrap()
            .render(&mut response);
        if consume_frame {
            let mut body = response.take_body();
            let frame = body.next().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(frame.as_ref(), b"[]");
            assert!(lock.clone().try_acquire_owned().is_err());
            drop(body);
        } else {
            response.body(bytes::Bytes::from_static(b"replacement"));
        }
        assert!(!finished.load(Ordering::SeqCst));
        assert!(lock.clone().try_acquire_owned().is_ok());
    }
}

#[tokio::test]
async fn serialization_failure_releases_cut_without_a_body_frame() {
    struct InvalidOutput;
    impl serde::Serialize for InvalidOutput {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("invalid output"))
        }
    }
    let lock = Arc::new(tokio::sync::Semaphore::new(1));
    let finished = Arc::new(AtomicBool::new(false));
    let guard = HeldGuard {
        permit: lock.clone().acquire_owned().await.unwrap(),
        finished: finished.clone(),
        allowed: true,
    };
    let mut response = salvo::Response::new();
    guarded_json_ok(InvalidOutput, Some(Box::new(guard)))
        .unwrap()
        .render(&mut response);
    assert_eq!(
        response.status_code,
        Some(salvo::http::StatusCode::INTERNAL_SERVER_ERROR)
    );
    assert!(!finished.load(Ordering::SeqCst));
    assert!(lock.try_acquire_owned().is_ok());
}

#[test]
fn serialization_panic_unwinds_the_guard_before_publication() {
    struct PanickingOutput;
    impl serde::Serialize for PanickingOutput {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            panic!("output serializer panicked");
        }
    }
    let lock = Arc::new(tokio::sync::Semaphore::new(1));
    let finished = Arc::new(AtomicBool::new(false));
    let guard = HeldGuard {
        permit: lock.clone().try_acquire_owned().unwrap(),
        finished: finished.clone(),
        allowed: true,
    };
    let mut response = salvo::Response::new();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        guarded_json_ok(PanickingOutput, Some(Box::new(guard)))
            .unwrap()
            .render(&mut response);
    }));
    assert!(result.is_err());
    assert!(!finished.load(Ordering::SeqCst));
    assert!(lock.try_acquire_owned().is_ok());
}

#[tokio::test]
async fn cancelling_pending_handoff_drops_its_guard_without_publishing() {
    struct WaitingGuard(tokio::sync::OwnedSemaphorePermit);
    #[async_trait::async_trait]
    impl coland_storage::AccountContentDeliveryGuard for WaitingGuard {
        async fn prepare_handoff(&mut self) -> bool {
            std::future::pending().await
        }
        async fn finish(self: Box<Self>) -> coland_storage::PersistenceResult<()> {
            drop(self.0);
            panic!("cancelled handoff must not finish publication");
        }
    }
    let lock = Arc::new(tokio::sync::Semaphore::new(1));
    let mut response = salvo::Response::new();
    guarded_json_ok(
        "authorized",
        Some(Box::new(WaitingGuard(
            lock.clone().acquire_owned().await.unwrap(),
        ))),
    )
    .unwrap()
    .render(&mut response);
    let mut body = response.take_body();
    {
        let next = body.next();
        tokio::pin!(next);
        assert!(futures_util::poll!(next).is_pending());
    }
    assert!(lock.clone().try_acquire_owned().is_err());
    drop(body);
    assert!(lock.try_acquire_owned().is_ok());
}

#[tokio::test]
async fn failed_release_reports_stream_error_and_drops_the_guard() {
    struct FailingGuard(tokio::sync::OwnedSemaphorePermit);
    #[async_trait::async_trait]
    impl coland_storage::AccountContentDeliveryGuard for FailingGuard {
        fn permits_handoff(&self) -> bool {
            true
        }
        async fn finish(self: Box<Self>) -> coland_storage::PersistenceResult<()> {
            drop(self.0);
            Err(coland_storage::PersistenceError::Conflict(
                "release failed".into(),
            ))
        }
    }
    let lock = Arc::new(tokio::sync::Semaphore::new(1));
    let mut response = salvo::Response::new();
    guarded_json_ok(
        "authorized",
        Some(Box::new(FailingGuard(
            lock.clone().acquire_owned().await.unwrap(),
        ))),
    )
    .unwrap()
    .render(&mut response);
    let mut body = response.take_body();
    assert!(body.next().await.unwrap().unwrap().into_data().is_ok());
    assert!(lock.clone().try_acquire_owned().is_err());
    assert!(body.next().await.unwrap().is_err());
    assert!(lock.clone().try_acquire_owned().is_ok());
    assert!(body.next().await.is_none());
}
