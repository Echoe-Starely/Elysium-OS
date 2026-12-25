//! In-process, single-use authorization at trusted launch initiation only.
//! HTTP uses the original live session; no wire or durable dispatch token.
use super::*;
use crate::{package_plan_review, package_preflight::Intent};

const DISPATCH_SECONDS: u64 = 30;

/// Only the original live authentication service can create this handle.
/// It is deliberately neither cloneable nor serializable. Moving it to dispatch
/// consumes it even when authorization fails or the trusted callback fails.
///
/// ```compile_fail
/// fn duplicate(grant: elysiumd::auth::PackageDispatch<'_>) {
///     let _ = grant.clone();
/// }
/// ```
pub struct PackageDispatch<'a> {
    state: &'a Mutex<AuthState>,
    clock: &'a dyn AuthClock,
    token: String,
    generation: u64,
    issued_at: u64,
    expires_at: u64,
    intent: Intent,
    plan_id: String,
}

impl<C: AuthClock, R: SecureRandom> LocalAuthenticationService<C, R> {
    /// Issue a grant for the controlled submission adapter.
    /// The body uses the original review schema but requires expectedPlanId;
    /// caller-supplied Plans, paths and commands remain invalid fields.
    pub fn prepare_package_dispatch(
        &self,
        request: AuthRequest<'_>,
    ) -> Result<PackageDispatch<'_>, AuthHttpResponse> {
        if request.method != "POST" {
            return Err(response(405, json!({"error":"method_not_allowed"})));
        }
        let mut state = self.state.lock().map_err(|_| internal_auth_error())?;
        let now = self.now()?;
        if session_cookie(request.cookie)
            .and_then(|token| state.sessions.get(token))
            .is_some_and(|s| now < s.issued_at || now < s.last_seen_at)
        {
            return Err(response(401, json!({"error":"package_dispatch_expired"})));
        }
        let session = authorize_session(&mut state, now, request, Capability::PackageWrite)?;
        require_json(request.content_type)?;
        let parsed = package_plan_review::parse_request(request.body)
            .map_err(|_| response(400, json!({"error":"invalid_package_dispatch"})))?;
        let plan_id = parsed
            .expected_plan_id
            .ok_or_else(|| response(400, json!({"error":"reviewed_package_plan_required"})))?;
        let expires_at = now
            .checked_add(DISPATCH_SECONDS)
            .zip(session.issued_at.checked_add(SESSION_ABSOLUTE_SECONDS))
            .map(|(short, absolute)| short.min(absolute))
            .ok_or_else(internal_auth_error)?;
        Ok(PackageDispatch {
            state: &self.state,
            clock: &self.clock,
            token: session_cookie(request.cookie)
                .expect("original authorized cookie")
                .to_owned(),
            generation: session.generation,
            issued_at: now,
            expires_at,
            intent: parsed.intent,
            plan_id,
        })
    }
}

impl PackageDispatch<'_> {
    pub(crate) fn intent(&self) -> &Intent {
        &self.intent
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn plan_id(&self) -> &str {
        &self.plan_id
    }

    /// Recheck and initiate once, serialized with session logout/replacement.
    /// `begin` is trusted, bounded launch initiation only: no solver, resource
    /// preparation, child wait or reentry into this authentication service.
    /// Logout after initiation does not cancel an already admitted operation.
    /// The receiver must still use original prepare_reviewed/resource checks.
    pub fn dispatch<T>(
        self,
        begin: impl FnOnce(&Intent, &str) -> T,
    ) -> Result<T, AuthHttpResponse> {
        let mut state = self.state.lock().map_err(|_| internal_auth_error())?;
        // Read after acquiring the mutex: time spent queued counts as well.
        let now = self
            .clock
            .now_epoch_seconds()
            .map_err(|_| internal_auth_error())?;
        if now < self.issued_at || now >= self.expires_at {
            return Err(response(401, json!({"error":"package_dispatch_expired"})));
        }
        prune_expired(&mut state.sessions, now);
        let session = state
            .sessions
            .get(&self.token)
            .ok_or_else(unauthenticated)?;
        if session.generation != self.generation
            || now < session.issued_at
            || now < session.last_seen_at
        {
            return Err(unauthenticated());
        }
        if !session.capabilities.contains(&Capability::PackageWrite) {
            return Err(response(
                403,
                json!({"error":"capability_required","requiredCapability":"package.write"}),
            ));
        }
        // No idle refresh: queued background work cannot extend the session.
        let result = begin(&self.intent, &self.plan_id);
        drop(state);
        Ok(result)
    }
}
