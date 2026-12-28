use super::*;
use crate::system_update_install::DownloadRoute;

pub(super) const PATH: &str = "/api/v1/system/update/release";

fn release_route(query: Option<&str>) -> Option<DownloadRoute> {
    match query {
        None | Some("route=world") => Some(DownloadRoute::World),
        Some("route=direct") => Some(DownloadRoute::Direct),
        _ => None,
    }
}

pub(super) fn route(
    request: &Request,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
) -> Response {
    if !authentication.enabled() {
        return auth_response(crate::package_submission::refuse(
            503,
            "authentication_required",
        ));
    }
    if let Err(response) = authentication.authorize(request.auth_at(PATH), Capability::SystemRead) {
        return auth_response(response);
    }
    if request.method != "GET" {
        return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
    }
    if source != RuntimeSource::Openwrt || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
        return auth_response(crate::package_submission::refuse(
            503,
            "live_source_required",
        ));
    }
    if !request.body.is_empty() {
        return auth_response(crate::package_submission::refuse(
            400,
            "unexpected_request_body",
        ));
    }
    let Some(route) = release_route(request.path.split_once('?').map(|(_, query)| query)) else {
        return auth_response(crate::package_submission::refuse(
            400,
            "invalid_update_route",
        ));
    };
    json_response(
        200,
        "OK",
        crate::system_update_install::release_snapshot(route),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_check_defaults_to_world_and_requires_an_explicit_direct_route() {
        assert_eq!(release_route(None), Some(DownloadRoute::World));
        assert_eq!(
            release_route(Some("route=world")),
            Some(DownloadRoute::World)
        );
        assert_eq!(
            release_route(Some("route=direct")),
            Some(DownloadRoute::Direct)
        );
        for invalid in ["", "route=auto", "route=direct&route=world", "proxy=direct"] {
            assert_eq!(release_route(Some(invalid)), None);
        }
    }
}
