//! Selected procd counters through the existing bounded registry capture.
#[cfg(any(target_os = "linux", test))]
use crate::{native_applications::Catalogue, package_service_state::Snapshot};
use serde_json::{Value, json};

#[cfg(target_os = "linux")]
pub fn local_runtime(id: &str) -> (u16, Value) {
    use std::{
        sync::Mutex,
        time::{SystemTime, UNIX_EPOCH},
    };
    static OBSERVATION: Mutex<()> = Mutex::new(());
    let Ok(_guard) = OBSERVATION.try_lock() else {
        return (503, json!({"error":"native_application_runtime_busy"}));
    };
    evaluate(
        id,
        crate::native_applications::local,
        crate::package_service_state::capture,
        || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|time| time.as_secs())
                .map_err(|_| "clock_unavailable")
        },
    )
}

#[cfg(not(target_os = "linux"))]
pub fn local_runtime(_id: &str) -> (u16, Value) {
    (
        503,
        json!({"error":"native_application_runtime_unavailable"}),
    )
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn evaluate(
    id: &str,
    mut observe: impl FnMut() -> Result<Catalogue, &'static str>,
    capture: impl FnOnce(&str) -> Result<Snapshot, &'static str>,
    now: impl FnOnce() -> Result<u64, &'static str>,
) -> (u16, Value) {
    let fail = |status, error| (status, json!({"error":error}));
    if !crate::native_applications::valid_id(id) {
        return fail(400, "invalid_native_application_id");
    }
    let application = match observe() {
        Ok(catalogue) => match catalogue.installed(id) {
            Ok(application) => application,
            Err((status, error)) => return fail(status, error),
        },
        Err(_) => return fail(503, "native_applications_unavailable"),
    };
    let revision = application.revision();
    // The private snapshot comparison tag binds this observation to the app.
    // No package-plan receipt, registry body, command, PID or env is returned.
    let snapshot = match capture(&revision[4..]) {
        Ok(snapshot) => snapshot,
        Err(_) => return fail(503, "native_application_runtime_unavailable"),
    };
    let after = match observe() {
        Ok(catalogue) => catalogue.installed(id),
        Err(_) => return fail(503, "native_applications_unavailable"),
    };
    if !after.is_ok_and(|after| after == application) {
        return fail(409, "native_application_changed");
    }
    let observed = match now() {
        Ok(observed) => observed,
        Err(_) => return fail(503, "native_application_runtime_unavailable"),
    };
    (
        200,
        json!({
            "schemaVersion":1,"source":"openwrt","readOnly":true,"canExecute":false,
            "scope":"procdRuntimeObservationOnly","healthStatus":"notEvaluated",
            "observedAtEpochSeconds":observed,"applicationRevision":revision,
            "services":snapshot.service_runtime(application.services()),"application":application
        }),
    )
}
