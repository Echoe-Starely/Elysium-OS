//! Authenticated, cached usage observation without a resident scan thread.
use super::*;
use crate::package_submission::refuse;

pub(super) const PATH: &str = "/api/v1/storage/usage";
pub(super) const CATEGORIES: &str = "/api/v1/storage/usage/categories";

pub(super) fn route(
    request: AuthRequest<'_>,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    categories: bool,
) -> Response {
    let error = |status, code| auth_response(refuse(status, code));
    if !authentication.enabled() {
        return error(503, "authentication_required");
    }
    if request.method != "GET" {
        return error(405, "method_not_allowed");
    }
    if let Err(response) = authentication.authorize(request, Capability::SystemRead) {
        return auth_response(response);
    }
    if !request.body.is_empty() {
        return error(400, "unexpected_request_body");
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return error(503, "live_source_required");
    }
    observation(categories)
}

#[cfg(not(target_os = "linux"))]
fn observation(_: bool) -> Response {
    auth_response(refuse(503, "storage_usage_unavailable"))
}

#[cfg(target_os = "linux")]
use live::observation;

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::system_update_install::{file_upload, storage_usage};
    use std::{sync::Mutex, time::Instant};

    const CACHE_TTL: Duration = Duration::from_secs(5);
    static CACHE: Mutex<Cache> = Mutex::new(Cache::Idle);
    static CATEGORY_CACHE: Mutex<Cache> = Mutex::new(Cache::Idle);

    enum Cache {
        Idle,
        Running,
        Ready(Instant, bool, serde_json::Value),
        Failed(Instant),
    }

    pub(super) fn observation(categories: bool) -> Response {
        let store = if categories { &CATEGORY_CACHE } else { &CACHE };
        let Ok(mut cache) = store.lock() else {
            return auth_response(refuse(503, "storage_usage_unavailable"));
        };
        if matches!(&*cache, Cache::Idle)
            || matches!(&*cache, Cache::Ready(time, ..) | Cache::Failed(time) if time.elapsed() >= CACHE_TTL)
        {
            *cache = Cache::Running;
            if std::thread::Builder::new()
                .name("storage-usage".into())
                .spawn(move || refresh(store, categories))
                .is_err()
            {
                *cache = Cache::Failed(Instant::now());
            }
        }
        let (state, report) = match &*cache {
            Cache::Ready(_, true, report) => ("complete", Some(report)),
            Cache::Ready(_, false, report) => ("limited", Some(report)),
            Cache::Failed(_) | Cache::Idle => ("failed", None),
            Cache::Running => ("running", None),
        };
        let mut result = serde_json::json!({
            "schemaVersion": 1, "state": state, "report": report, "cacheSeconds": CACHE_TTL.as_secs(),
        });
        if !categories {
            result["reservedUploadBytes"] = serde_json::json!(file_upload::reserved_upload_bytes());
        }
        json_response(200, "OK", result)
    }

    fn refresh(store: &Mutex<Cache>, categories: bool) {
        let result = std::panic::catch_unwind(|| {
            if categories {
                storage_usage::categories::collect().map(|r| (r.complete(), serde_json::json!(r)))
            } else {
                storage_usage::collect().map(|r| (r.complete, serde_json::json!(r)))
            }
        });
        if let Ok(mut cache) = store.lock() {
            let now = Instant::now();
            *cache = match result {
                Ok(Ok((complete, report))) => Cache::Ready(now, complete, report),
                _ => Cache::Failed(now),
            };
        }
    }
}
