//! Server-observed plan identity and revalidation. Never an execution permit.
use crate::package_preflight::{Intent, Preflight, parse_intent};
use crate::package_transaction::{Plan, fingerprint};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReviewRequest {
    pub intent: Intent,
    pub expected_plan_id: Option<String>,
}

pub fn valid_id(value: &str) -> bool {
    value.strip_prefix("tx-").is_some_and(fingerprint)
}

pub fn parse_request(body: &[u8]) -> Result<ReviewRequest, &'static str> {
    if body.len() > 2048 {
        return Err("invalid_plan_review");
    }
    let request: ReviewRequest = serde_json::from_slice(body).map_err(|_| "invalid_plan_review")?;
    parse_intent(&serde_json::to_vec(&request.intent).map_err(|_| "invalid_plan_review")?)
        .map_err(|_| "invalid_plan_review")?;
    if request
        .expected_plan_id
        .as_deref()
        .is_some_and(|id| !valid_id(id))
    {
        return Err("invalid_plan_review");
    }
    Ok(request)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub schema_version: u8,
    pub read_only: bool,
    pub can_execute: bool,
    pub plan_id: Option<String>,
    pub preflight: Preflight,
}

impl Review {
    pub fn from_preflight(preflight: Preflight) -> Self {
        let plan_id = Plan::from_preflight(&preflight)
            .ok()
            .map(|plan| format!("tx-{}", plan.digest()));
        Self {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            plan_id,
            preflight,
        }
    }

    pub fn matches_expected(&self, expected: Option<&str>) -> bool {
        expected.is_none_or(|id| self.plan_id.as_deref() == Some(id))
    }
}

pub fn local_review(request: ReviewRequest) -> (u16, serde_json::Value) {
    // Re-run the original bounded, offline solver and before/after observation.
    // The caller supplies only intent and a comparison value, never a Plan.
    let review = Review::from_preflight(crate::package_preflight::local_preflight(request.intent));
    if !review.matches_expected(request.expected_plan_id.as_deref()) {
        return (
            409,
            serde_json::json!({"error":"package_plan_changed","review":review}),
        );
    }
    (
        200,
        serde_json::to_value(review).expect("serializable review"),
    )
}

/// Internal admission helper. The input must be freshly server-observed while
/// the caller retains its native lock; this comparison alone grants no scope.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn matching_plan(preflight: &Preflight, expected: &str) -> Result<Plan, &'static str> {
    if !valid_id(expected) {
        return Err("invalid_reviewed_plan_id");
    }
    let plan = Plan::from_preflight(preflight)?;
    if expected != format!("tx-{}", plan.digest()) {
        return Err("reviewed_package_plan_changed");
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_preflight::{Action, Change};

    fn preview() -> Preflight {
        Preflight {
            schema_version: 1,
            read_only: true,
            can_execute: false,
            intent: Intent {
                action: Action::Install,
                package: "example".into(),
            },
            catalog_status: "verifiedFrozenIndexes",
            dependency_status: "solved",
            state_fingerprint: Some("a".repeat(64)),
            changes: vec![Change {
                action: "install",
                package: "example".into(),
                from_version: None,
                to_version: Some("1-r0".into()),
            }],
            blockers: vec!["executionDisabled", "recoveryUnavailable"],
            recovery: "unavailable",
        }
    }

    #[test]
    fn preparation_comparison_requires_exact_fresh_plan_and_keeps_original_blockers() {
        let original = preview();
        let id = Review::from_preflight(preview()).plan_id.unwrap();
        assert_eq!(
            matching_plan(&original, &id).unwrap(),
            Plan::from_preflight(&original).unwrap()
        );
        assert_eq!(
            matching_plan(&original, "tx-invalid").unwrap_err(),
            "invalid_reviewed_plan_id"
        );
        for mutation in 0..4 {
            let mut changed = preview();
            match mutation {
                0 => changed.state_fingerprint = Some("b".repeat(64)),
                1 => changed.changes[0].to_version = Some("2-r0".into()),
                2 => changed.intent.action = Action::Upgrade,
                _ => changed.changes.push(Change {
                    action: "install",
                    package: "dependency".into(),
                    from_version: None,
                    to_version: Some("1-r0".into()),
                }),
            }
            assert_eq!(
                matching_plan(&changed, &id).unwrap_err(),
                "reviewed_package_plan_changed"
            );
        }
        let mut blocked = preview();
        blocked.blockers.push("coreSystemChange");
        assert_eq!(
            matching_plan(&blocked, &id).unwrap_err(),
            "preflight_not_eligible"
        );
        blocked = preview();
        blocked.can_execute = true;
        assert_eq!(
            matching_plan(&blocked, &id).unwrap_err(),
            "preflight_not_eligible"
        );
    }

    #[test]
    fn identity_binds_server_plan_and_changed_observations_cannot_match() {
        let original = preview();
        let id = format!("tx-{}", Plan::from_preflight(&original).unwrap().digest());
        let review = Review::from_preflight(original);
        assert_eq!(review.plan_id.as_deref(), Some(id.as_str()));
        assert!(review.matches_expected(Some(&id)) && review.matches_expected(None));
        assert!(review.read_only && !review.can_execute && !review.preflight.can_execute);
        for mutation in 0..5 {
            let mut next = preview();
            match mutation {
                0 => next.state_fingerprint = Some("b".repeat(64)),
                1 => next.changes[0].to_version = Some("2-r0".into()),
                2 => next.changes.push(Change {
                    action: "install",
                    package: "dependency".into(),
                    from_version: None,
                    to_version: Some("1-r0".into()),
                }),
                3 => next.intent.package = "another".into(),
                _ => next.intent.action = Action::Upgrade,
            }
            assert!(!Review::from_preflight(next).matches_expected(Some(&id)));
        }
    }

    #[test]
    fn unavailable_blocked_or_empty_preview_has_no_comparable_plan() {
        let expected = Review::from_preflight(preview()).plan_id.unwrap();
        for reason in [
            "coreSystemChange",
            "noChanges",
            "targetRetained",
            "preflightBusy",
            "stateChanged",
        ] {
            let mut value = preview();
            value.blockers.push(reason);
            let review = Review::from_preflight(value);
            assert!(review.plan_id.is_none() && !review.matches_expected(Some(&expected)));
        }
        let mut value = preview();
        value.changes.clear();
        assert!(Review::from_preflight(value).plan_id.is_none());
        let mut value = preview();
        value.catalog_status = "unavailable";
        assert!(Review::from_preflight(value).plan_id.is_none());
    }

    #[test]
    fn comparison_request_cannot_supply_plan_trust_paths_or_unknown_fields() {
        let id = format!("tx-{}", "a".repeat(64));
        let valid = serde_json::json!({"intent":{"action":"install","package":"example"},"expectedPlanId":id});
        assert!(parse_request(&serde_json::to_vec(&valid).unwrap()).is_ok());
        assert!(parse_request(br#"{"intent":{"action":"install","package":"example"}}"#).is_ok());
        for value in [
            serde_json::json!({"intent":{"action":"install","package":"../example"}}),
            serde_json::json!({"intent":{"action":"install","package":"example","trusted":true}}),
            serde_json::json!({"intent":{"action":"install","package":"example"},"expectedPlanId":"tx-not-a-digest"}),
            serde_json::json!({"intent":{"action":"install","package":"example"},"plan":{"changes":[]}}),
            serde_json::json!({"intent":{"action":"install","package":"example"},"canExecute":true}),
        ] {
            assert!(parse_request(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        assert!(parse_request(&vec![b' '; 2049]).is_err());
    }
}
