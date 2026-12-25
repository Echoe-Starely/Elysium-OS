//! Bind a native application observation to the existing read-only package solver.
use crate::{
    native_applications::{Application, Catalogue},
    package_plan_review::Review,
    package_preflight::{Action, Intent, Preflight},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Expected {
    application_revision: String,
    plan_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    // Required field, with null representing an initial review.
    #[serde(deserialize_with = "Option::deserialize")]
    expected: Option<Expected>,
}

pub fn valid_revision(value: &str) -> bool {
    value
        .strip_prefix("app-")
        .is_some_and(crate::package_transaction::fingerprint)
}

pub fn parse_request(body: &[u8]) -> Result<Request, &'static str> {
    if body.len() > 512 {
        return Err("invalid_native_application_review");
    }
    let request: Request =
        serde_json::from_slice(body).map_err(|_| "invalid_native_application_review")?;
    if request.expected.as_ref().is_some_and(|expected| {
        !valid_revision(&expected.application_revision)
            || !crate::package_plan_review::valid_id(&expected.plan_id)
    }) {
        return Err("invalid_native_application_review");
    }
    Ok(request)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationReview {
    schema_version: u8,
    read_only: bool,
    can_execute: bool,
    application_revision: String,
    application: Application,
    review: Review,
}

pub fn local_review(id: &str, request: Request) -> (u16, Value) {
    evaluate(
        id,
        request,
        crate::native_applications::local,
        crate::package_preflight::local_preflight,
    )
}

pub(crate) fn evaluate(
    id: &str,
    request: Request,
    mut observe: impl FnMut() -> Result<Catalogue, &'static str>,
    solve: impl FnOnce(Intent) -> Preflight,
) -> (u16, Value) {
    fn selected(
        catalogue: Result<Catalogue, &'static str>,
        id: &str,
    ) -> Result<Application, (u16, &'static str)> {
        catalogue
            .map_err(|_| (503, "native_applications_unavailable"))?
            .installed(id)
    }
    let fail = |(status, error)| (status, json!({"error":error}));
    if !crate::native_applications::valid_id(id) {
        return fail((400, "invalid_native_application_id"));
    }
    let application = match selected(observe(), id) {
        Ok(application) => application,
        Err(error) => return fail(error),
    };
    let application_revision = application.revision();
    if request
        .expected
        .as_ref()
        .is_some_and(|expected| expected.application_revision != application_revision)
    {
        return fail((409, "native_application_changed"));
    }
    let review = Review::from_preflight(solve(Intent {
        action: Action::Upgrade,
        package: application.package().into(),
    }));
    let after = match selected(observe(), id) {
        Ok(after) => after,
        Err((503, _)) => return fail((503, "native_applications_unavailable")),
        Err(_) => return fail((409, "native_application_changed")),
    };
    if after != application {
        return fail((409, "native_application_changed"));
    }
    if !review.matches_expected(
        request
            .expected
            .as_ref()
            .map(|expected| expected.plan_id.as_str()),
    ) {
        return fail((409, "package_plan_changed"));
    }
    let response = ApplicationReview {
        schema_version: 1,
        read_only: true,
        can_execute: false,
        application_revision,
        application,
        review,
    };
    (
        200,
        serde_json::to_value(response).expect("serializable application review"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_requests_accept_only_paired_server_observations() {
        let expected = json!({"applicationRevision":format!("app-{}", "a".repeat(64)),"planId":format!("tx-{}", "b".repeat(64))});
        for valid in [json!({"expected":null}), json!({"expected":expected})] {
            assert!(parse_request(&serde_json::to_vec(&valid).unwrap()).is_ok());
        }
        for invalid in [
            json!({}),
            json!({"expected":null,"package":"rpcd"}),
            json!({"expected":null,"action":"remove"}),
            json!({"expected":{"applicationRevision":expected["applicationRevision"]}}),
            json!({"expected":{"applicationRevision":"app-no","planId":expected["planId"]}}),
            json!({"expected":{"applicationRevision":expected["applicationRevision"],"planId":"tx-no"}}),
            json!({"expected":{"applicationRevision":expected["applicationRevision"],"planId":expected["planId"],"trusted":true}}),
        ] {
            assert!(parse_request(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }
        assert!(parse_request(&vec![b' '; 513]).is_err());
        assert!(!valid_revision(&format!("app-{}\n", "a".repeat(64))));
    }
}
