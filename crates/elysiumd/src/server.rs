use crate::auth::{
    AuthHttpResponse, AuthRequest, AuthenticationService, Capability, DisabledAuthenticationService,
};
use crate::network_gateway::{DisabledNetworkBusinessGateway, NetworkBusinessGateway};
use crate::package_preview::{PackagePreview, PreviewError, Submission};
use crate::package_recovery::{DisabledRecovery, RecoveryProvider};
use crate::provider::RuntimeSource;
use serde_json::json;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const MAX_REQUEST_LINE_BYTES: usize = 4_096;
const MAX_HEADER_BYTES: usize = 16_384;
const MAX_BODY_BYTES: usize = 64 * 1024;
const PACKAGE_TASKS_PATH: &str = "/api/v1/ecosystem/tasks";
const PACKAGE_CAPABILITIES_PATH: &str = "/api/v1/ecosystem/capabilities";

#[path = "chat_http.rs"]
mod chat_http;
#[path = "system_configuration_backup_http.rs"]
mod configuration_backup;
#[path = "console_http.rs"]
mod console_http;
#[cfg(target_os = "linux")]
#[path = "container_image_import_http.rs"]
mod container_image_import;
#[path = "container_management_http.rs"]
mod container_management;
#[path = "container_runtime_http.rs"]
mod container_runtime;
#[cfg(target_os = "linux")]
#[path = "storage_capacity_http.rs"]
mod storage_capacity;
#[path = "storage_directories_http.rs"]
mod storage_directories;
#[path = "storage_disks_http.rs"]
mod storage_disks;
#[path = "storage_external_http.rs"]
mod storage_external;
#[cfg(target_os = "linux")]
#[path = "storage_file_download_http.rs"]
mod storage_file_download;
#[path = "storage_file_import_http.rs"]
mod storage_file_import;
#[path = "storage_file_move_http.rs"]
mod storage_file_move;
#[path = "storage_file_page_http.rs"]
mod storage_file_page;
#[path = "storage_file_policy_http.rs"]
mod storage_file_policy;
#[cfg(target_os = "linux")]
#[path = "storage_file_upload_http.rs"]
mod storage_file_upload;
#[path = "storage_files_http.rs"]
mod storage_files;
#[path = "storage_filesystem_preview_http.rs"]
mod storage_filesystem_preview;
#[path = "storage_partition_query.rs"]
mod storage_partition_query;
#[path = "storage_recycle_http.rs"]
mod storage_recycle;
#[cfg(target_os = "linux")]
#[path = "storage_repartition_http.rs"]
mod storage_repartition_http;
#[path = "storage_upload_reserve_http.rs"]
mod storage_upload_reserve;
#[path = "storage_usage_http.rs"]
mod storage_usage;
#[path = "network_diagnostics.rs"]
mod network_diagnostics;
#[path = "system_boot_http.rs"]
mod system_boot;
#[cfg(target_os = "linux")]
#[path = "app_update_http.rs"]
mod app_update;
#[path = "system_locale_http.rs"]
mod system_locale;
#[path = "system_ssh_http.rs"]
mod system_ssh;
#[cfg(target_os = "linux")]
#[path = "system_power_http.rs"]
mod system_power;
#[cfg(target_os = "linux")]
#[path = "system_restart_http.rs"]
mod system_restart;
#[cfg(target_os = "linux")]
#[path = "system_update_remote_http.rs"]
mod update_remote;
#[cfg(target_os = "linux")]
#[path = "system_update_tasks.rs"]
mod update_tasks;
#[cfg(target_os = "linux")]
#[path = "system_update_upload_http.rs"]
mod update_upload;
#[path = "world_http.rs"]
mod world_http;
#[cfg(target_os="linux")]
#[path="app_rpc.rs"]
mod app_rpc;
#[cfg(target_os="linux")]
#[path="app_platform_http.rs"]
mod app_platform_http;
#[cfg(target_os="linux")]
pub fn run_application<const WORLD: bool>()->io::Result<()>{app_rpc::serve::<WORLD>()}

pub fn serve(bind_address: &str, source: RuntimeSource) -> io::Result<()> {
    serve_with_gateways(
        bind_address,
        source,
        Arc::new(DisabledNetworkBusinessGateway),
        Arc::new(DisabledAuthenticationService),
    )
}

pub fn serve_with_network_gateway(
    bind_address: &str,
    source: RuntimeSource,
    network_gateway: Arc<dyn NetworkBusinessGateway>,
) -> io::Result<()> {
    serve_with_gateways(
        bind_address,
        source,
        network_gateway,
        Arc::new(DisabledAuthenticationService),
    )
}

pub fn serve_with_gateways(
    bind_address: &str,
    source: RuntimeSource,
    network_gateway: Arc<dyn NetworkBusinessGateway>,
    authentication: Arc<dyn AuthenticationService>,
) -> io::Result<()> {
    serve_with_recovery(
        bind_address,
        source,
        network_gateway,
        authentication,
        Arc::new(DisabledRecovery),
    )
}

pub fn serve_with_recovery(
    bind_address: &str,
    source: RuntimeSource,
    network_gateway: Arc<dyn NetworkBusinessGateway>,
    authentication: Arc<dyn AuthenticationService>,
    recovery: Arc<dyn RecoveryProvider>,
) -> io::Result<()> {
    serve_with_package_submission(
        bind_address,
        source,
        network_gateway,
        authentication,
        recovery,
        None,
    )
}

pub fn serve_with_package_submission(
    bind_address: &str,
    source: RuntimeSource,
    network_gateway: Arc<dyn NetworkBusinessGateway>,
    authentication: Arc<dyn AuthenticationService>,
    recovery: Arc<dyn RecoveryProvider>,
    submission: Option<Arc<dyn crate::package_submission::SubmissionGateway>>,
) -> io::Result<()> {
    let preview = package_preview_enabled(source, bind_address)
        .then(PackagePreview::new)
        .transpose()?
        .map(Arc::new);
    let listener = TcpListener::bind(bind_address)?;
    let console = console_http::Console::configured(source, authentication.enabled())?;
    source.start_resource_sampling();
    #[cfg(target_os = "linux")]
    if source == RuntimeSource::Openwrt
        && authentication.enabled()
        && std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_none()
    {
        if let Err(e)=crate::system_update_install::app_platform::boot(){
            eprintln!("Application registry unavailable: {e}");
        }
        crate::system_update_install::app_update::resume();
    }
    eprintln!(
        "elysiumd listening on http://{bind_address} with source={}",
        source.name()
    );

    crate::http_transport::serve(listener, move |connection| {
        handle_connection(
            connection,
            source,
            network_gateway.as_ref(),
            &authentication,
            recovery.as_ref(),
            (preview.as_deref(), console.as_ref()),
            submission.as_deref(),
        )
    })
}

pub fn package_preview_enabled(source: RuntimeSource, bind_address: &str) -> bool {
    source == RuntimeSource::Mock
        && bind_address
            .parse::<SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback())
        && std::env::var("ELYSIUMD_PACKAGE_PREVIEW").is_ok_and(|value| value == "1")
}

fn handle_connection(
    connection: &mut crate::http_transport::Connection,
    source: RuntimeSource,
    network_gateway: &dyn NetworkBusinessGateway,
    authentication_service: &Arc<dyn AuthenticationService>,
    recovery: &dyn RecoveryProvider,
    local: (Option<&PackagePreview>, Option<&console_http::Console>),
    submission: Option<&dyn crate::package_submission::SubmissionGateway>,
) -> io::Result<()> {
    let (preview, console) = local;
    let authentication = authentication_service.as_ref();
    let can_reuse = connection.may_reuse();
    let stream = &mut connection.stream;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut reader = BufReader::new(crate::http_transport::DeadlineReader::new(
        stream,
        connection.accepted,
    ));
    // A browser may close an idle socket without sending another request.
    if reader.fill_buf()?.is_empty() {
        return Ok(());
    }
    let (mut request, length, encodings, persistent) = parse_headers(&mut reader)?;
    // Only complete, bodyless, non-pipelined reads can return to the wait set.
    // Never discard read-ahead and then interpret a suffix as a new request.
    let reuse = can_reuse && persistent && reader.buffer().is_empty();
    let activity = crate::system_observability::activity::identify(&request.method, &request.path);
    let mut respond = |stream: &mut TcpStream, response: Response| {
        if let Some(action) = &activity {
            action.record(response.status);
        }
        let keep = reuse
            && response.status == 200
            && !response.headers.iter().any(|(name, _)| {
                name.eq_ignore_ascii_case("content-disposition")
                    || name.eq_ignore_ascii_case("connection")
            });
        write_response(stream, response, keep)?;
        connection.reuse = keep;
        Ok(())
    };
    #[cfg(target_os="linux")]
    if source==RuntimeSource::Openwrt && std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_none(){
        let path=request.path.split('?').next().unwrap_or("");
        if matches!(path,"/assets/elysium-world.js"|"/assets/elysium-chat.js"){
            request.path=if path.ends_with("world.js"){"/api/v1/apps/world/ui".into()}else{"/api/v1/apps/chat/ui".into()};
        }
        let path=request.path.split('?').next().unwrap_or("");
        if path==app_platform_http::BASE||path.starts_with("/api/v1/apps/"){
            reader.get_mut().set_deadline(std::time::Instant::now()+Duration::from_secs(180));
            reader.get_mut().set_idle_timeout(Duration::from_secs(12));
            let reply=app_platform_http::route(&mut request,length,authentication,&mut reader);
            return respond(stream,reply)
        }
        if path.starts_with("/api/v1/world/")||chat_http::handles(path){
            if !authentication.enabled(){return respond(stream,json_response(503,"Service Unavailable",json!({"error":"authentication_required"})))}
            let id=if path.starts_with("/api/v1/world/"){"world"}else{"chat"};
            let cap=app_rpc::capability(id,&request.method);
            if let Err(e)=authentication.authorize(request.auth_at(path),cap){return respond(stream,auth_response(e))}
            let limit=match path{
                world_http::VALIDATE|world_http::IMPORT=>8*1024*1024,
                chat_http::SEND_MEDIA_PATH|chat_http::LIBRARY_UPLOAD_PATH=>{
                    match chat_http::media_upload_length(request.auth_at(path),length,authentication){
                        Ok(n)=>n,Err(e)=>return respond(stream,e)
                    }
                }
                _=>MAX_BODY_BYTES,
            };
            let n=length.unwrap_or(0);
            if n>limit as u64{return respond(stream,json_response(413,"Payload Too Large",json!({"error":"upload_too_large"})))}
            if limit>MAX_BODY_BYTES{
                reader.get_mut().set_deadline(std::time::Instant::now()+Duration::from_secs(45));
                reader.get_mut().set_idle_timeout(Duration::from_secs(5));
            }
            request.body.resize(n as usize,0);
            reader.read_exact(&mut request.body)?;
            return app_rpc::proxy(id,request,stream,authentication_service,respond);
        }
    }
    #[cfg(any(test,debug_assertions,not(target_os="linux")))]
    if request.path.split('?').next() == Some(world_http::VALIDATE) {
        let response = world_http::validate(
            &request,
            length,
            source,
            authentication_service,
            &mut reader,
        );
        return respond(stream, response);
    }
    #[cfg(any(test,debug_assertions,not(target_os="linux")))]
    if request.path.split('?').next() == Some(world_http::IMPORT) {
        let (response, start) = world_http::upload(
            &request,
            length,
            source,
            authentication_service,
            &mut reader,
        );
        respond(stream, response)?;
        if let Some(start) = start {
            let _ = start.send(());
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if request.path == update_upload::PATH {
        let response = update_upload::route(&request, length, source, authentication, &mut reader);
        return respond(stream, response);
    }
    #[cfg(target_os = "linux")]
    {
        let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
        if path == storage_file_upload::PATH {
            let response = storage_file_upload::route(
                &request,
                query,
                length,
                source,
                authentication,
                &mut reader,
            );
            return respond(stream, response);
        }
        if matches!(
            path,
            storage_file_download::PATH | storage_file_download::EXTERNAL_PATH
        ) {
            return storage_file_download::serve(
                &request,
                query,
                length,
                source,
                authentication,
                stream,
            );
        }
    }
    #[cfg(any(test,debug_assertions,not(target_os="linux")))]
    if matches!(request.path.as_str(), chat_http::SEND_MEDIA_PATH | chat_http::LIBRARY_UPLOAD_PATH) {
        let admission =
            chat_http::media_upload_length(request.auth_at(&request.path), length, authentication);
        let size = match admission {
            Ok(size) => size,
            Err(response) => return respond(stream, response),
        };
        #[cfg(target_os = "linux")]
        {
            reader
                .get_mut()
                .set_deadline(std::time::Instant::now() + Duration::from_secs(45));
            reader.get_mut().set_idle_timeout(Duration::from_secs(5));
        }
        request.body.resize(size, 0);
        if reader.read_exact(&mut request.body).is_err() {
            return respond(
                stream,
                json_response(
                    400,
                    "Bad Request",
                    json!({"error":"upload_interrupted","message":"图片上传中断，请重试。"}),
                ),
            );
        }
        let response = chat_http::route(request.auth_at(&request.path), source, authentication);
        return respond(stream, response);
    }
    read_body(&mut request, length, &mut reader)?;
    #[cfg(any(test,debug_assertions,not(target_os="linux")))]
    if world_http::handles(request.path.split('?').next().unwrap_or(&request.path)) {
        let (response, start) = world_http::route(&request, source, authentication_service);
        respond(stream, response)?;
        if let Some(start) = start {
            let _ = start.send(());
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let (path, query) = request
            .path
            .split_once('?')
            .map_or((request.path.as_str(), None), |(path, query)| {
                (path, Some(query))
            });
        if path == container_image_import::PATH {
            let (response, start) =
                container_image_import::route(&request, query, source, authentication_service);
            respond(stream, response)?;
            if let Some(start) = start {
                let _ = start.send(());
            }
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    if request.path.split('?').next() == Some(update_remote::PATH) {
        return respond(
            stream,
            update_remote::route(&request, source, authentication),
        );
    }
    #[cfg(target_os = "linux")]
    if request.path == storage_capacity::PATH {
        let (response, start) = storage_capacity::route(&request, source, authentication_service);
        respond(stream, response)?;
        if let Some(start) = start {
            storage_capacity::release(&request, authentication, start);
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if request.path == storage_repartition_http::PATH {
        return respond(
            stream,
            storage_repartition_http::route(&request, source, authentication_service),
        );
    }
    #[cfg(target_os = "linux")]
    if request.path == system_power::PATH {
        let (response, start) = system_power::route(&request, source, authentication_service);
        respond(stream, response)?;
        if let Some(start) = start {
            system_power::release(&request, authentication, start);
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if request.path == system_restart::PATH {
        let (response, start) = system_restart::route(&request, source, authentication);
        respond(stream, response)?;
        if let Some(start) = start {
            system_restart::release(&request, authentication, start);
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if matches!(
        request.path.as_str(),
        update_tasks::PATH | update_tasks::RESTORE_PATH | update_tasks::RESTORE_STATUS_PATH
    ) {
        let (response, start) = update_tasks::route(&request, source, authentication);
        respond(stream, response)?;
        if let Some(start) = start {
            update_tasks::release(&request, authentication, start);
        }
        return Ok(());
    }
    let response = console
        .and_then(|console| console.route(&request, encodings))
        .or_else(|| route_package_submission(&request, source, authentication, submission))
        .unwrap_or_else(|| {
            route_request_with_recovery(
                &request,
                source,
                network_gateway,
                authentication,
                recovery,
                preview,
            )
        });
    respond(stream, response)
}

#[derive(Debug, Clone)]
struct Request {
    method: String,
    path: String,
    content_type: Option<String>,
    host: Option<String>,
    origin: Option<String>,
    cookie: Option<String>,
    csrf_token: Option<String>,
    #[cfg(target_os = "linux")]
    range: Option<String>,
    #[cfg(target_os = "linux")]
    if_range: Option<String>,
    body: Vec<u8>,
}
impl Request {
    fn auth_at<'a>(&'a self, path: &'a str) -> AuthRequest<'a> {
        AuthRequest {
            method: &self.method,
            path,
            content_type: self.content_type.as_deref(),
            host: self.host.as_deref(),
            origin: self.origin.as_deref(),
            cookie: self.cookie.as_deref(),
            csrf_token: self.csrf_token.as_deref(),
            body: &self.body,
        }
    }
}

#[cfg(test)]
fn parse_request(reader: &mut impl BufRead) -> io::Result<Request> {
    let (mut request, length, _, _) = parse_headers(reader)?;
    read_body(&mut request, length, reader)?;
    Ok(request)
}

fn read_body(request: &mut Request, length: Option<u64>, reader: &mut impl Read) -> io::Result<()> {
    let length = length.unwrap_or(0);
    if length > MAX_BODY_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body is too large",
        ));
    }
    request.body.resize(length as usize, 0);
    reader.read_exact(&mut request.body)
}

fn parse_headers(
    reader: &mut impl BufRead,
) -> io::Result<(Request, Option<u64>, console_http::AcceptEncoding, bool)> {
    let request_line = crate::http_transport::line(reader, MAX_REQUEST_LINE_BYTES)?;

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let version = parts.next().unwrap_or_default();
    if method.is_empty() || path.is_empty() || !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP request line",
        ));
    }

    let mut persistent = method == "GET"
        && version == "HTTP/1.1"
        && parts.next().is_none()
        && request_line.ends_with("\r\n");
    let mut header_bytes = 0;
    let mut content_length = None;
    let mut content_type = None;
    let mut host = None;
    let mut origin = None;
    let mut cookie = None;
    let mut csrf_token = None;
    let mut range = None;
    let mut if_range = None;
    let mut encodings = console_http::AcceptEncoding::default();
    loop {
        let line = crate::http_transport::line(reader, (MAX_HEADER_BYTES - header_bytes).max(2))?;
        persistent &= line.ends_with("\r\n");
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers are too large",
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP header",
            ));
        };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP header name",
            ));
        }
        if name.eq_ignore_ascii_case("connection") {
            // Honor close in any field, including repeated and mixed-case lists.
            persistent &= value
                .split(',')
                .all(|option| option.trim().eq_ignore_ascii_case("keep-alive"));
        } else if name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            persistent = false;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate content length",
                ));
            }
            let parsed = value.trim().parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid content length")
            })?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate content type",
                ));
            }
            content_type = Some(value.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("host") {
            set_unique_header(&mut host, value, "host")?;
        } else if name.eq_ignore_ascii_case("origin") {
            set_unique_header(&mut origin, value, "origin")?;
        } else if name.eq_ignore_ascii_case("cookie") {
            set_unique_header(&mut cookie, value, "cookie")?;
        } else if name.eq_ignore_ascii_case(crate::auth::CSRF_HEADER_NAME) {
            set_unique_header(&mut csrf_token, value, "request verification token")?;
        } else if name.eq_ignore_ascii_case("range") {
            set_unique_header(&mut range, value, "range")?;
        } else if name.eq_ignore_ascii_case("if-range") {
            set_unique_header(&mut if_range, value, "if-range")?;
        } else if name.eq_ignore_ascii_case("accept-encoding") {
            encodings.add(value);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transfer encoding is not supported",
            ));
        }
    }

    persistent &= host.is_some() && content_length.unwrap_or(0) == 0;
    Ok((
        Request {
            method,
            path,
            content_type,
            host,
            origin,
            cookie,
            csrf_token,
            #[cfg(target_os = "linux")]
            range,
            #[cfg(target_os = "linux")]
            if_range,
            body: Vec::new(),
        },
        content_length,
        encodings,
        persistent,
    ))
}

fn set_unique_header(destination: &mut Option<String>, value: &str, label: &str) -> io::Result<()> {
    if destination.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("duplicate {label} header"),
        ));
    }
    let value = value.trim();
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {label} header"),
        ));
    }
    *destination = Some(value.to_owned());
    Ok(())
}

#[derive(Debug)]
struct Response {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

#[cfg(test)]
fn route_request(
    request: &Request,
    source: RuntimeSource,
    network_gateway: &dyn NetworkBusinessGateway,
    authentication: &dyn AuthenticationService,
) -> Response {
    route_request_with_recovery(
        request,
        source,
        network_gateway,
        authentication,
        &DisabledRecovery,
        None,
    )
}

fn route_request_with_recovery(
    request: &Request,
    source: RuntimeSource,
    network_gateway: &dyn NetworkBusinessGateway,
    authentication: &dyn AuthenticationService,
    recovery: &dyn RecoveryProvider,
    preview: Option<&PackagePreview>,
) -> Response {
    if let Some(response) = route_package_submission(request, source, authentication, None) {
        return response;
    }
    let method = request.method.as_str();
    let path = request.path.split('?').next().unwrap_or(&request.path);
    let task_id = path.strip_prefix(PACKAGE_TASKS_PATH).and_then(|suffix| {
        if suffix.is_empty() {
            Some("")
        } else {
            suffix.strip_prefix('/')
        }
    });
    let auth_request = request.auth_at(path);
    #[cfg(target_os = "linux")]
    if path.starts_with(app_update::PREFIX) {
        return app_update::route(auth_request, source, authentication);
    }
    if path == network_diagnostics::PATH {
        return network_diagnostics::route(auth_request, source, authentication, request.path != path);
    }
    if path == system_locale::PATH {
        return system_locale::route(auth_request, source, authentication);
    }
    if path == system_ssh::PATH {
        return system_ssh::route(auth_request, source, authentication);
    }
    if matches!(path, system_boot::PATH | system_boot::DIAGNOSTICS) {
        return system_boot::route(auth_request, source, authentication);
    }
    if matches!(path, container_runtime::PATH | container_runtime::RECOVERY) {
        return container_runtime::route(auth_request, source, authentication);
    }
    if container_management::handles(path) {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return container_management::route(auth_request, query, source, authentication);
    }
    #[cfg(any(test,debug_assertions,not(target_os="linux")))]
    if chat_http::handles(path) {
        return chat_http::route(auth_request, source, authentication);
    }
    if path == configuration_backup::PATH {
        return configuration_backup::route(auth_request, source, authentication);
    }
    if path == storage_directories::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_directories::route(auth_request, query, source, authentication);
    }
    if path == storage_upload_reserve::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_upload_reserve::route(auth_request, query, source, authentication);
    }
    if path == storage_file_import::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_file_import::route(auth_request, query, source, authentication);
    }
    if path == storage_external::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_external::route(auth_request, query, source, authentication);
    }
    if path == storage_filesystem_preview::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_filesystem_preview::route(auth_request, query, source, authentication);
    }
    if path == storage_disks::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_disks::route(auth_request, query, source, authentication);
    }
    if matches!(path, storage_usage::PATH | storage_usage::CATEGORIES) {
        return storage_usage::route(
            auth_request,
            source,
            authentication,
            path == storage_usage::CATEGORIES,
        );
    }
    if path == storage_file_policy::PATH {
        return storage_file_policy::route(auth_request, source, authentication);
    }
    if matches!(
        path,
        storage_recycle::PATH | storage_recycle::RESTORE | storage_recycle::REMOVAL
    ) {
        return storage_recycle::route(auth_request, source, authentication);
    }
    if path == storage_file_move::PATH {
        return storage_file_move::route(auth_request, source, authentication);
    }
    if path == storage_file_page::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_file_page::route(auth_request, query, source, authentication);
    }
    if path == storage_files::PATH {
        let query = request.path.split_once('?').map(|(_, query)| query);
        return storage_files::route(auth_request, query, source, authentication);
    }

    if path == "/api/v1/ecosystem/preview" || path.starts_with("/api/v1/ecosystem/preview/") {
        return match preview.filter(|_| source == RuntimeSource::Mock) {
            Some(preview) => route_package_preview(preview, authentication, auth_request),
            None => preview_error(PreviewError(404, "not_found")),
        };
    }

    if matches!(
        path,
        "/api/v1/auth/session"
            | "/api/v1/auth/login"
            | "/api/v1/auth/logout"
            | "/api/v1/auth/setup"
            | "/api/v1/auth/credentials"
    ) {
        if method != "GET" && method != "POST" {
            return json_response(
                405,
                "Method Not Allowed",
                json!({ "error": "method_not_allowed", "message": "authentication accepts only GET and POST" }),
            );
        }
        return auth_response(authentication.handle(auth_request));
    }

    let required_capability = match path {
        "/api/v1/ecosystem/plan-review" => Some(Capability::PackageWrite),
        _ if path.starts_with("/api/v1/ecosystem/native-applications/")
            && path.ends_with("/runtime") =>
        {
            Some(Capability::SystemRead)
        }
        _ if path.starts_with("/api/v1/ecosystem/native-applications/") => {
            Some(Capability::PackageWrite)
        }
        "/api/v1/system/snapshot"
        | "/api/v1/system/performance"
        | "/api/v1/system/traffic"
        | "/api/v1/system/status"
        | "/api/v1/system/update/status"
        | "/api/v1/storage/pool"
        | "/api/v1/containers/status"
        | "/api/v1/ecosystem/packages"
        | "/api/v1/ecosystem/tasks"
        | "/api/v1/ecosystem/native-applications"
        | "/api/v1/ecosystem/recovery"
        | "/api/v1/ecosystem/transactions"
        | "/api/v1/ecosystem/release"
        | "/api/v1/ecosystem/preflight" => Some(Capability::SystemRead),
        _ if task_id.is_some() => Some(Capability::SystemRead),
        "/api/v1/network/ports" => Some(Capability::NetworkRead),
        "/api/v1/network/change" => Some(if method == "GET" {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        }),
        "/api/v1/network/uplinks" => Some(Capability::NetworkRead),
        "/api/v1/network/home" => Some(if method == "GET" {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        }),
        "/api/v1/network/access" => Some(if method == "GET" {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        }),
        _ if path.starts_with("/api/v1/network/uplinks/") => Some(if method == "GET" {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        }),
        _ if path.starts_with("/api/v1/network/change/") => Some(if method == "GET" {
            Capability::NetworkRead
        } else {
            Capability::NetworkWrite
        }),
        _ => None,
    };
    if let Some(capability) = required_capability
        && let Err(response) = authentication.authorize(auth_request, capability)
    {
        return auth_response(response);
    }
    if path == "/api/v1/containers/status" {
        if !authentication.enabled() {
            return auth_response(crate::package_submission::refuse(
                503,
                "authentication_required",
            ));
        }
        if method != "GET" {
            return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
        }
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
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
        #[cfg(target_os = "linux")]
        if let Ok(value) = crate::system_update_install::container_snapshot() {
            return json_response(200, "OK", value);
        }
        return auth_response(crate::package_submission::refuse(
            503,
            "container_runtime_unavailable",
        ));
    }
    if path == "/api/v1/storage/pool" {
        if !authentication.enabled() {
            return auth_response(crate::package_submission::refuse(
                503,
                "authentication_required",
            ));
        }
        if method != "GET" {
            return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
        }
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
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
        #[cfg(target_os = "linux")]
        if let Ok(value) = crate::system_update_install::storage_pool_snapshot() {
            return json_response(200, "OK", value);
        }
        return auth_response(crate::package_submission::refuse(
            503,
            "storage_pool_unavailable",
        ));
    }
    if path == "/api/v1/system/update/status" {
        if !authentication.enabled() {
            return auth_response(crate::package_submission::refuse(
                503,
                "authentication_required",
            ));
        }
        if method != "GET" {
            return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
        }
        return match crate::system_update::snapshot(source) {
            Ok(value) => json_response(200, "OK", value),
            Err(error) => auth_response(crate::package_submission::refuse(503, error)),
        };
    }
    if let Some(suffix) = path.strip_prefix("/api/v1/ecosystem/native-applications/") {
        let refuse =
            |status, error| auth_response(crate::package_submission::refuse(status, error));
        if !authentication.enabled() {
            return refuse(503, "authentication_required");
        }
        if let Some(id) = suffix.strip_suffix("/runtime") {
            if !crate::native_applications::valid_id(id) {
                return refuse(400, "invalid_native_application_id");
            }
            if method != "GET" {
                return refuse(405, "method_not_allowed");
            }
            if source != RuntimeSource::Openwrt
                || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
            {
                return refuse(503, "live_source_required");
            }
            let (status, body) = crate::native_application_runtime::local_runtime(id);
            return auth_response(AuthHttpResponse {
                status,
                body,
                headers: vec![],
            });
        }
        let Some(id) = suffix.strip_suffix("/upgrade-review") else {
            return refuse(404, "not_found");
        };
        if !crate::native_applications::valid_id(id) {
            return refuse(400, "invalid_native_application_id");
        }
        if method != "POST" {
            return refuse(405, "method_not_allowed");
        }
        if !request
            .content_type
            .as_deref()
            .is_some_and(|value| value.split(';').next() == Some("application/json"))
        {
            return refuse(415, "json_required");
        }
        let review_request = match crate::native_application_review::parse_request(&request.body) {
            Ok(request) => request,
            Err(error) => return refuse(400, error),
        };
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
            return refuse(503, "live_source_required");
        }
        let (status, body) = crate::native_application_review::local_review(id, review_request);
        return auth_response(crate::auth::AuthHttpResponse {
            status,
            body,
            headers: vec![],
        });
    }
    if path == "/api/v1/ecosystem/native-applications" {
        if !authentication.enabled() {
            return auth_response(crate::package_submission::refuse(
                503,
                "authentication_required",
            ));
        }
        if method != "GET" {
            return auth_response(crate::package_submission::refuse(405, "method_not_allowed"));
        }
        if source == RuntimeSource::Mock {
            return json_response(200, "OK", crate::native_applications::mock());
        }
        if std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some() {
            return auth_response(crate::package_submission::refuse(
                503,
                "live_source_required",
            ));
        }
        return match crate::native_applications::local() {
            Ok(catalogue) => json_response(200, "OK", catalogue),
            Err(error) => auth_response(crate::package_submission::refuse(503, error)),
        };
    }
    if task_id.is_some()
        || matches!(
            path,
            "/api/v1/ecosystem/recovery"
                | "/api/v1/ecosystem/transactions"
                | "/api/v1/ecosystem/release"
        )
    {
        if !authentication.enabled() {
            return json_response(
                503,
                "Service Unavailable",
                json!({"error":"authentication_required"}),
            );
        }
        if method != "GET" {
            return json_response(
                405,
                "Method Not Allowed",
                json!({"error":"method_not_allowed"}),
            );
        }
        if let Some(id) = task_id {
            if id.is_empty() && path == PACKAGE_TASKS_PATH {
                return match recovery.task_list() {
                    Ok(tasks) => json_response(200, "OK", tasks),
                    Err(error) => json_response(503, "Service Unavailable", json!({"error":error})),
                };
            }
            if !crate::package_plan_review::valid_id(id) {
                return json_response(
                    400,
                    "Bad Request",
                    json!({"error":"invalid_package_task_id"}),
                );
            }
            return match recovery.task_status(id) {
                Ok(Some(task)) => json_response(200, "OK", task),
                Ok(None) => {
                    json_response(404, "Not Found", json!({"error":"package_task_not_found"}))
                }
                Err(error) => json_response(503, "Service Unavailable", json!({"error":error})),
            };
        }
        if path == "/api/v1/ecosystem/release" {
            return match recovery.release_status() {
                Ok(status) => json_response(200, "OK", status),
                Err(error) => json_response(503, "Service Unavailable", json!({"error":error})),
            };
        }
        if path == "/api/v1/ecosystem/transactions" {
            return match recovery.operation_history() {
                Ok(history) => json_response(200, "OK", history),
                Err(error) => json_response(503, "Service Unavailable", json!({"error":error})),
            };
        }
        return match recovery.status() {
            Ok(status) => json_response(200, "OK", status),
            Err(error) => json_response(503, "Service Unavailable", json!({"error":error})),
        };
    }
    if matches!(
        path,
        "/api/v1/ecosystem/preflight" | "/api/v1/ecosystem/plan-review"
    ) {
        if !authentication.enabled() {
            return json_response(
                503,
                "Service Unavailable",
                json!({"error":"authentication_required"}),
            );
        }
        if method != "POST" {
            return json_response(
                405,
                "Method Not Allowed",
                json!({"error":"method_not_allowed"}),
            );
        }
        if !request
            .content_type
            .as_deref()
            .is_some_and(|value| value.split(';').next() == Some("application/json"))
        {
            return json_response(
                415,
                "Unsupported Media Type",
                json!({"error":"json_required"}),
            );
        }
        enum Evaluation {
            Review(crate::package_plan_review::ReviewRequest),
            Preflight(crate::package_preflight::Intent),
        }
        let evaluation = if path == "/api/v1/ecosystem/plan-review" {
            match crate::package_plan_review::parse_request(&request.body) {
                Ok(value) => Evaluation::Review(value),
                Err(error) => return json_response(400, "Bad Request", json!({"error":error})),
            }
        } else {
            match crate::package_preflight::parse_intent(&request.body) {
                Ok(intent) => Evaluation::Preflight(intent),
                Err(_) => {
                    return json_response(400, "Bad Request", json!({"error":"invalid_intent"}));
                }
            }
        };
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
            return json_response(
                503,
                "Service Unavailable",
                json!({"error":"live_source_required"}),
            );
        }
        return match evaluation {
            Evaluation::Review(review_request) => {
                let (status, body) = crate::package_plan_review::local_review(review_request);
                json_response(status, if status == 409 { "Conflict" } else { "OK" }, body)
            }
            Evaluation::Preflight(intent) => {
                json_response(200, "OK", crate::package_preflight::local_preflight(intent))
            }
        };
    }
    if path == "/api/v1/network/change"
        || path.starts_with("/api/v1/network/change/")
        || path == "/api/v1/network/uplinks"
        || path.starts_with("/api/v1/network/uplinks/")
        || path == "/api/v1/network/home"
        || path == "/api/v1/network/access"
    {
        if method != "GET" && method != "POST" {
            return json_response(
                405,
                "Method Not Allowed",
                json!({ "error": "method_not_allowed", "message": "network operations accept only GET and POST" }),
            );
        }
        if method == "POST"
            && !request
                .content_type
                .as_deref()
                .is_some_and(|value| value.split(';').next() == Some("application/json"))
        {
            return json_response(
                415,
                "Unsupported Media Type",
                json!({ "error": "json_required", "message": "network operations require application/json" }),
            );
        }
        let result = network_gateway.handle(method, path, &request.body);
        return json_response(result.status, reason(result.status), result.body);
    }

    if method != "GET" {
        return json_response(
            405,
            "Method Not Allowed",
            json!({ "error": "method_not_allowed", "message": "elysiumd M0 API is read-only" }),
        );
    }

    match path {
        "/healthz" => json_response(
            200,
            "OK",
            json!({
                "status": "ok",
                "service": "elysiumd",
                "source": source.name(),
                "readOnly": !network_gateway.enabled(),
                "networkGatewayEnabled": network_gateway.enabled(),
                "authenticationEnabled": authentication.enabled(),
            }),
        ),
        "/api/v1/system/snapshot" => match source.snapshot() {
            Ok(snapshot) => json_response(200, "OK", snapshot),
            Err(error) => json_response(
                503,
                "Service Unavailable",
                json!({ "error": "source_unavailable", "message": error.message() }),
            ),
        },
        "/api/v1/system/traffic" => {
            let since = match request.path.split_once('?') {
                None => None,
                Some((_, query)) => {
                    let Some(cursor) = query.strip_prefix("since=")
                        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|v| v.parse::<u64>().ok())
                    else {
                        return json_response(400, "Bad Request", json!({"error":"invalid_cursor"}));
                    };
                    Some(cursor)
                }
            };
            match source.traffic(since) {
                Some(traffic) => json_response(200, "OK", traffic),
                None => json_response(503, "Service Unavailable", json!({"error":"traffic_unavailable"})),
            }
        }
        "/api/v1/system/performance" => match source.performance() {
            Ok(value) => json_response(200, "OK", value),
            Err(_) => json_response(
                503,
                "Service Unavailable",
                json!({"error":"performance_unavailable"}),
            ),
        },
        "/api/v1/system/status" => match source.system_status() {
            Ok(mut status) => {
                // Existing consoles validate a closed set of response keys.
                if request.path != "/api/v1/system/status?coverage=1" {
                    status.event_coverage = None;
                }
                json_response(200, "OK", status)
            }
            Err(error) => json_response(
                503,
                "Service Unavailable",
                json!({ "error": "source_unavailable", "message": error.message() }),
            ),
        },
        "/api/v1/ecosystem/packages" => match source.package_inventory() {
            Ok(mut inventory) => {
                if let Some(preview) = preview.filter(|_| source == RuntimeSource::Mock)
                    && let Err(error) = preview.apply_to_inventory(&mut inventory)
                {
                    return preview_error(error);
                }
                json_response(200, "OK", inventory)
            }
            Err(error) => json_response(
                503,
                "Service Unavailable",
                json!({ "error": "source_unavailable", "message": error.message() }),
            ),
        },
        "/api/v1/network/ports" => match source.network_port_inventory() {
            Ok(inventory) => json_response(200, "OK", inventory),
            Err(error) => json_response(
                503,
                "Service Unavailable",
                json!({ "error": "source_unavailable", "message": error.message() }),
            ),
        },
        _ => json_response(
            404,
            "Not Found",
            json!({ "error": "not_found", "message": "unknown elysiumd endpoint" }),
        ),
    }
}

fn route_package_submission(
    request: &Request,
    source: RuntimeSource,
    authentication: &dyn AuthenticationService,
    submission: Option<&dyn crate::package_submission::SubmissionGateway>,
) -> Option<Response> {
    use crate::package_submission::{refuse, supported};
    let path = request.path.split('?').next().unwrap_or(&request.path);
    if path == PACKAGE_CAPABILITIES_PATH {
        if !authentication.enabled() {
            return Some(auth_response(refuse(503, "authentication_required")));
        }
        let auth_request = AuthRequest {
            method: &request.method,
            path,
            content_type: request.content_type.as_deref(),
            host: request.host.as_deref(),
            origin: request.origin.as_deref(),
            cookie: request.cookie.as_deref(),
            csrf_token: request.csrf_token.as_deref(),
            body: &request.body,
        };
        if let Err(error) = authentication.authorize(auth_request, Capability::SystemRead) {
            return Some(auth_response(error));
        }
        if request.method != "GET" {
            return Some(auth_response(refuse(405, "method_not_allowed")));
        }
        let enabled = source == RuntimeSource::Openwrt
            && std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_none()
            && submission.is_some();
        let intents = if enabled {
            json!([{"action":"upgrade","package":"rpcd"}])
        } else {
            json!([])
        };
        return Some(json_response(
            200,
            "OK",
            json!({"schemaVersion":1,"source":source.name(),
            "submissionEnabled":enabled,"supportedIntents":intents,
            "requiresCapability":"package.write","requiresReviewedPlan":true}),
        ));
    }
    if path != PACKAGE_TASKS_PATH || request.method == "GET" {
        return None;
    }
    let result = (|| {
        if !authentication.enabled() {
            return Err(refuse(503, "authentication_required"));
        }
        let auth_request = AuthRequest {
            method: &request.method,
            path,
            content_type: request.content_type.as_deref(),
            host: request.host.as_deref(),
            origin: request.origin.as_deref(),
            cookie: request.cookie.as_deref(),
            csrf_token: request.csrf_token.as_deref(),
            body: &request.body,
        };
        if request.method != "POST" {
            authentication.authorize(auth_request, Capability::PackageWrite)?;
            return Err(refuse(405, "method_not_allowed"));
        }
        let grant = authentication.prepare_package_dispatch(auth_request)?;
        if !supported(&grant) {
            return Err(refuse(400, "unsupported_package_submission"));
        }
        if source != RuntimeSource::Openwrt
            || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        {
            return Err(refuse(503, "live_source_required"));
        }
        let gateway = submission.ok_or_else(|| refuse(503, "package_submission_unconfigured"))?;
        gateway.submit(grant)
    })();
    Some(match result {
        Ok(accepted) => json_response(202, "Accepted", accepted),
        Err(error) => auth_response(error),
    })
}

fn route_package_preview(
    preview: &PackagePreview,
    authentication: &dyn AuthenticationService,
    request: AuthRequest<'_>,
) -> Response {
    let (method, capability) = match request.path {
        "/api/v1/ecosystem/preview" => ("GET", Capability::SystemRead),
        "/api/v1/ecosystem/preview/preflight" => ("POST", Capability::SystemRead),
        "/api/v1/ecosystem/preview/tasks" => ("POST", Capability::PackageWrite),
        _ => return preview_error(PreviewError(404, "not_found")),
    };
    if !authentication.enabled() {
        return preview_error(PreviewError(503, "authentication_required"));
    }
    if request.method != method {
        return preview_error(PreviewError(405, "method_not_allowed"));
    }
    if let Err(error) = authentication.authorize(request, capability) {
        return auth_response(error);
    }
    if method == "POST"
        && !request
            .content_type
            .is_some_and(|value| value.split(';').next() == Some("application/json"))
    {
        return preview_error(PreviewError(415, "json_required"));
    }
    let result = match request.path {
        "/api/v1/ecosystem/preview" => preview
            .snapshot()
            .map(|snapshot| json_response(200, "OK", snapshot)),
        "/api/v1/ecosystem/preview/preflight" => {
            crate::package_preflight::parse_intent(request.body)
                .map_err(|error| PreviewError(400, error))
                .and_then(|intent| preview.preflight(intent))
                .map(|plan| json_response(200, "OK", plan))
        }
        _ => serde_json::from_slice::<Submission>(request.body)
            .map_err(|_| PreviewError(400, "invalid_preview_task"))
            .and_then(|submission| preview.submit(submission))
            .map(|task| json_response(202, "Accepted", task)),
    };
    result.unwrap_or_else(preview_error)
}

fn preview_error(PreviewError(status, code): PreviewError) -> Response {
    json_response(status, reason(status), json!({ "error": code }))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    }
}

fn json_response(status: u16, reason: &'static str, value: impl serde::Serialize) -> Response {
    match serde_json::to_vec(&value) {
        Ok(body) => Response {
            status,
            reason,
            body,
            headers: Vec::new(),
        },
        Err(_) => Response {
            status: 500,
            reason: "Internal Server Error",
            body: br#"{"error":"serialization_failed"}"#.to_vec(),
            headers: Vec::new(),
        },
    }
}

fn auth_response(value: AuthHttpResponse) -> Response {
    let mut response = json_response(value.status, reason(value.status), value.body);
    response.headers = value.headers;
    response
}

fn write_response(stream: &mut TcpStream, response: Response, keep_alive: bool) -> io::Result<()> {
    // Write headers and small JSON bodies together on a reused connection.
    let mut stream = std::io::BufWriter::new(stream);
    write_response_headers(
        &mut stream,
        response.status,
        response.reason,
        response.body.len() as u64,
        &response.headers,
        keep_alive,
    )?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn write_response_headers(
    stream: &mut impl Write,
    status: u16,
    reason: &str,
    content_length: u64,
    headers: &[(String, String)],
    keep_alive: bool,
) -> io::Result<()> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map_or("application/json; charset=utf-8", |(_, value)| {
            value.as_str()
        });
    let cache_control = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
        .map_or("no-store", |(_, value)| value.as_str());
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\nConnection: {connection}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n",
        status, reason, content_type, content_length, cache_control
    )?;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("cache-control")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        write!(stream, "{name}: {value}\r\n")?;
    }
    write!(stream, "\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_reuse_is_limited_to_single_bodyless_http11_reads() {
        let reusable = |line: &str, headers: &str| {
            let wire = format!("{line}\r\nHost: router.test\r\n{headers}\r\n");
            parse_headers(&mut wire.as_bytes()).unwrap().3
        };
        let get = "GET /healthz HTTP/1.1";
        assert!(reusable(get, ""));
        assert!(reusable(get, "Connection: Keep-Alive\r\nContent-Length: 0\r\n"));
        for headers in [
            "Connection: close\r\n",
            "Connection: keep-alive, CLOSE\r\n",
            "Connection: close\r\nConnection: Keep-Alive\r\n",
            "Upgrade: example\r\n",
            "Proxy-Connection: Keep-Alive\r\n",
            "Expect: 100-continue\r\n",
            "Content-Length: 2\r\n",
        ] {
            assert!(!reusable(get, headers), "{headers}");
        }
        for line in ["GET /healthz HTTP/1.0", "POST /healthz HTTP/1.1"] {
            assert!(!reusable(line, "Connection: keep-alive\r\n"));
        }
        assert!(!parse_headers(&mut b"GET / HTTP/1.1\r\n\r\n".as_slice()).unwrap().3);
        assert!(!parse_headers(&mut b"GET / HTTP/1.1\nHost: router.test\n\n".as_slice()).unwrap().3);
    }

    #[test]
    fn http_response_framing_is_owned_by_the_transport() {
        for keep in [true, false] {
            let mut wire = Vec::new();
            write_response_headers(&mut wire, 200, "OK", 29, &[
                ("Connection".into(), "ignored".into()),
                ("Content-Length".into(), "12".into()),
                ("Transfer-Encoding".into(), "chunked".into()),
            ], keep).unwrap();
            let headers = String::from_utf8(wire).unwrap();
            assert_eq!(headers.matches("Connection:").count(), 1);
            assert_eq!(headers.matches("Content-Length:").count(), 1);
            assert!(headers.contains("Content-Length: 29\r\n"));
            assert!(headers.contains("Cache-Control: no-store\r\n"));
            assert!(!headers.contains("Transfer-Encoding:"));
            assert!(headers.contains(if keep { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" }));
        }
    }

    #[test]
    fn http_request_parser_bounds_lines_headers_and_body_before_dispatch() {
        use std::io::Cursor;
        let valid=b"POST /api/v1/auth/login HTTP/1.1\r\nHost: router.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_request(&mut Cursor::new(valid)).unwrap().body, b"{}");
        let mut oversized = vec![b'x'; MAX_REQUEST_LINE_BYTES + 1];
        assert!(parse_request(&mut Cursor::new(&oversized)).is_err());
        oversized = b"GET /healthz HTTP/1.1\r\nX: ".to_vec();
        oversized.extend(vec![b'x'; MAX_HEADER_BYTES + 1]);
        assert!(parse_request(&mut Cursor::new(&oversized)).is_err());
        for request in [
            "GET /healthz HTTP/1.1\r\nHost: one\r\nHost: two\r\n\r\n".into(),
            "GET /healthz HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".into(),
            "GET /healthz HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".into(),
            format!(
                "POST /api/v1/auth/login HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            ),
            "GET /healthz HTTP/1.1\r\nHost: unfinished".into(),
        ] {
            assert!(parse_request(&mut Cursor::new(request)).is_err());
        }
        let prefix = "GET /healthz HTTP/1.1\r\n";
        let headers = format!("X: {}\r\n", "a".repeat(MAX_HEADER_BYTES - 5));
        assert_eq!(headers.len(), MAX_HEADER_BYTES);
        assert!(parse_request(&mut Cursor::new(format!("{prefix}{headers}\r\n"))).is_ok());
        assert!(parse_request(&mut Cursor::new(format!("{prefix}{headers}X: b\r\n\r\n"))).is_err());
    }

    #[test]
    fn package_native_applications_require_read_access_and_do_not_expose_execution() {
        struct Reader;
        impl AuthenticationService for Reader {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                Ok(())
            }
        }
        let call = |method, authentication: &dyn AuthenticationService| {
            route_request_with_recovery(
                &request(method, "/api/v1/ecosystem/native-applications"),
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                authentication,
                &DisabledRecovery,
                None,
            )
        };
        assert_eq!(call("GET", &RejectingAuthentication).status, 401);
        assert_eq!(call("GET", &DisabledAuthenticationService).status, 503);
        assert_eq!(call("POST", &Reader).status, 405);
        let response = call("GET", &Reader);
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            body,
            json!({"schemaVersion":1,"source":"mock","observedAtEpochSeconds":0,"readOnly":true,"grantsCapabilities":false,"applications":[]})
        );
    }

    #[test]
    fn package_capabilities_are_authenticated_observation_of_configured_live_support() {
        use crate::package_submission::{Accepted, SubmissionGateway};
        struct Reader(bool);
        impl AuthenticationService for Reader {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                if self.0 {
                    Ok(())
                } else {
                    Err(crate::package_submission::refuse(
                        403,
                        "capability_required",
                    ))
                }
            }
        }
        struct NeverSubmit;
        impl SubmissionGateway for NeverSubmit {
            fn submit(
                &self,
                _: crate::auth::PackageDispatch<'_>,
            ) -> Result<Accepted, AuthHttpResponse> {
                panic!("capability observation must never submit")
            }
        }
        let req = request("GET", PACKAGE_CAPABILITIES_PATH);
        let read = Reader(true);
        for (auth, status) in [
            (
                &DisabledAuthenticationService as &dyn AuthenticationService,
                503,
            ),
            (&RejectingAuthentication, 401),
            (&Reader(false), 403),
        ] {
            assert_eq!(
                route_package_submission(&req, RuntimeSource::Openwrt, auth, Some(&NeverSubmit))
                    .unwrap()
                    .status,
                status
            );
        }
        for (source, configured, enabled) in [
            (RuntimeSource::Openwrt, false, false),
            (RuntimeSource::Openwrt, true, true),
            (RuntimeSource::Mock, true, false),
        ] {
            let gateway = configured.then_some(&NeverSubmit as &dyn SubmissionGateway);
            let response = route_package_submission(&req, source, &read, gateway).unwrap();
            assert_eq!(response.status, 200);
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(
                body,
                json!({"schemaVersion":1,"source":source.name(),"submissionEnabled":enabled,
                "supportedIntents":if enabled {json!([{"action":"upgrade","package":"rpcd"}])} else {json!([])},
                "requiresCapability":"package.write","requiresReviewedPlan":true})
            );
        }
        let req = request("POST", PACKAGE_CAPABILITIES_PATH);
        assert_eq!(
            route_package_submission(&req, RuntimeSource::Openwrt, &read, Some(&NeverSubmit))
                .unwrap()
                .status,
            405
        );
    }

    #[test]
    fn package_submission_requires_original_session_csrf_and_review_before_admission() {
        use crate::{
            auth::{
                LocalAuthenticationService, PackageDispatch, PasswordCredential, SystemAuthClock,
                SystemSecureRandom,
            },
            package_submission::{Accepted, SubmissionGateway, refuse},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Gateway(AtomicUsize);
        impl SubmissionGateway for Gateway {
            fn submit(&self, grant: PackageDispatch<'_>) -> Result<Accepted, AuthHttpResponse> {
                grant.dispatch(|_, id| {
                    if self.0.fetch_add(1, Ordering::SeqCst) != 0 {
                        return Err(refuse(409, "package_task_already_known"));
                    }
                    Ok(Accepted {
                        schema_version: 1,
                        task_id: id.into(),
                        state: "running",
                        status_url: format!("{PACKAGE_TASKS_PATH}/{id}"),
                    })
                })?
            }
        }
        let login = |write| {
            let mut credential =
                PasswordCredential::create_admin(b"submit-password", &SystemSecureRandom).unwrap();
            if write {
                credential.capabilities.push("package.write".into());
            }
            let auth = LocalAuthenticationService::new(
                credential,
                SystemAuthClock,
                SystemSecureRandom,
                false,
            );
            let response = auth.handle(AuthRequest {
                method: "POST",
                path: "/api/v1/auth/login",
                content_type: Some("application/json"),
                host: Some("router.test"),
                origin: Some("http://router.test"),
                cookie: None,
                csrf_token: None,
                body: br#"{"username":"Elysium","password":"submit-password"}"#,
            });
            assert_eq!(response.status, 200);
            let cookie = response.headers[0].1.split(';').next().unwrap().to_owned();
            let csrf = response.body["csrfToken"].as_str().unwrap().to_owned();
            (auth, cookie, csrf)
        };
        let (auth, cookie, csrf) = login(true);
        let (read_auth, read_cookie, read_csrf) = login(false);
        let id = format!("tx-{}", "a".repeat(64));
        let mut valid = request("POST", PACKAGE_TASKS_PATH);
        valid.content_type = Some("application/json".into());
        valid.host = Some("router.test".into());
        valid.origin = Some("http://router.test".into());
        valid.cookie = Some(cookie);
        valid.csrf_token = Some(csrf);
        valid.body = serde_json::to_vec(
            &json!({"intent":{"action":"upgrade","package":"rpcd"},"expectedPlanId":id}),
        )
        .unwrap();
        let gateway = Gateway(AtomicUsize::new(0));
        let call = |req: &Request,
                    service: &dyn AuthenticationService,
                    source,
                    gateway: Option<&dyn SubmissionGateway>| {
            route_package_submission(req, source, service, gateway).unwrap()
        };
        assert_eq!(
            call(
                &valid,
                &DisabledAuthenticationService,
                RuntimeSource::Openwrt,
                Some(&gateway)
            )
            .status,
            503
        );
        let mut bad = valid.clone();
        bad.cookie = None;
        assert_eq!(
            call(&bad, &auth, RuntimeSource::Openwrt, Some(&gateway)).status,
            401
        );
        bad = valid.clone();
        bad.cookie = Some(read_cookie);
        bad.csrf_token = Some(read_csrf);
        assert_eq!(
            call(&bad, &read_auth, RuntimeSource::Openwrt, Some(&gateway)).status,
            403
        );
        for edit in [0, 1, 2] {
            bad = valid.clone();
            match edit {
                0 => bad.csrf_token = None,
                1 => bad.origin = Some("http://other.test".into()),
                _ => bad.csrf_token = Some("wrong".into()),
            }
            assert_eq!(
                call(&bad, &auth, RuntimeSource::Openwrt, Some(&gateway)).status,
                403
            );
        }
        bad = valid.clone();
        bad.content_type = Some("text/plain".into());
        assert_eq!(
            call(&bad, &auth, RuntimeSource::Openwrt, Some(&gateway)).status,
            415
        );
        for body in [
            json!({"intent":{"action":"upgrade","package":"rpcd"}}),
            json!({"intent":{"action":"upgrade","package":"rpcd"},"expectedPlanId":id,"command":"sh"}),
            json!({"intent":{"action":"upgrade","package":"rpcd"},"expectedPlanId":"bad"}),
            json!({"intent":{"action":"install","package":"rpcd"},"expectedPlanId":id}),
            json!({"intent":{"action":"upgrade","package":"other"},"expectedPlanId":id}),
        ] {
            bad = valid.clone();
            bad.body = serde_json::to_vec(&body).unwrap();
            assert_eq!(
                call(&bad, &auth, RuntimeSource::Openwrt, Some(&gateway)).status,
                400
            );
        }
        assert_eq!(
            call(&valid, &auth, RuntimeSource::Mock, Some(&gateway)).status,
            503
        );
        assert_eq!(
            call(&valid, &auth, RuntimeSource::Openwrt, None).status,
            503
        );
        bad = valid.clone();
        bad.method = "GET".into();
        assert!(
            route_package_submission(&bad, RuntimeSource::Openwrt, &auth, Some(&gateway)).is_none()
        );
        assert_eq!(gateway.0.load(Ordering::SeqCst), 0);
        let accepted = call(&valid, &auth, RuntimeSource::Openwrt, Some(&gateway));
        assert_eq!(accepted.status, 202);
        let body: serde_json::Value = serde_json::from_slice(&accepted.body).unwrap();
        assert_eq!(body["taskId"], id);
        assert_eq!(body["state"], "running");
        assert_eq!(body["statusUrl"], format!("{PACKAGE_TASKS_PATH}/{id}"));
        assert_eq!(body.as_object().unwrap().len(), 4);
        assert_eq!(
            call(&valid, &auth, RuntimeSource::Openwrt, Some(&gateway)).status,
            409
        );
    }

    fn request(method: &str, path: &str) -> Request {
        Request {
            method: method.to_owned(),
            path: path.to_owned(),
            content_type: None,
            host: None,
            origin: None,
            cookie: None,
            csrf_token: None,
            #[cfg(target_os = "linux")]
            range: None,
            #[cfg(target_os = "linux")]
            if_range: None,
            body: Vec::new(),
        }
    }

    fn route(method: &str, path: &str, source: RuntimeSource) -> Response {
        route_request(
            &request(method, path),
            source,
            &DisabledNetworkBusinessGateway,
            &DisabledAuthenticationService,
        )
    }

    #[test]
    fn packages_are_read_only_and_explicitly_mark_mock_data() {
        let response = route("GET", "/api/v1/ecosystem/packages", RuntimeSource::Mock);
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["source"], "mock");
        assert_eq!(body["readOnly"], true);
        assert_eq!(body["packages"].as_array().unwrap().len(), 2);
        assert_eq!(body["schemaVersion"], 2);
        assert_eq!(
            body["packages"][0]["metadata"]["repositoryStatus"],
            "unknown"
        );
        assert_eq!(body["packages"][1]["metadata"]["role"], "compatibility");
        for method in ["POST", "PUT", "DELETE"] {
            assert_eq!(
                route(method, "/api/v1/ecosystem/packages", RuntimeSource::Mock).status,
                405
            );
        }
        assert_eq!(
            route_request(
                &request("GET", "/api/v1/ecosystem/packages"),
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &RejectingAuthentication
            )
            .status,
            401
        );
        assert_eq!(
            route("GET", "/api/v1/ecosystem/packages", RuntimeSource::Openwrt).status,
            503
        );
    }

    #[test]
    fn package_recovery_requires_authentication_is_read_only_and_hides_failures() {
        use crate::package_recovery::RecoveryStatus;
        struct Authorized;
        impl AuthenticationService for Authorized {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                Ok(())
            }
        }
        struct NeverRead;
        impl RecoveryProvider for NeverRead {
            fn release_status(
                &self,
            ) -> Result<crate::package_recovery::ReleaseStatus, &'static str> {
                panic!("unauthorized or mutating request reached service release state")
            }
            fn status(&self) -> Result<RecoveryStatus, &'static str> {
                panic!("unauthorized or mutating request reached journals")
            }
            fn operation_history(
                &self,
            ) -> Result<crate::package_recovery::OperationHistory, &'static str> {
                panic!("unauthorized or mutating request reached operation history")
            }
        }
        for path in [
            "/api/v1/ecosystem/recovery",
            "/api/v1/ecosystem/transactions",
            "/api/v1/ecosystem/release",
        ] {
            let call =
                |method, auth: &dyn AuthenticationService, recovery: &dyn RecoveryProvider| {
                    route_request_with_recovery(
                        &request(method, path),
                        RuntimeSource::Openwrt,
                        &DisabledNetworkBusinessGateway,
                        auth,
                        recovery,
                        None,
                    )
                };
            assert_eq!(
                call("GET", &RejectingAuthentication, &NeverRead).status,
                401
            );
            assert_eq!(
                call("GET", &DisabledAuthenticationService, &NeverRead).status,
                503
            );
            for method in ["POST", "PUT", "DELETE"] {
                assert_eq!(call(method, &Authorized, &NeverRead).status, 405);
            }
            let response = call("GET", &Authorized, &DisabledRecovery);
            assert_eq!(response.status, 503);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["error"],
                if path.ends_with("/release") {
                    "package_release_unconfigured"
                } else {
                    "package_recovery_unconfigured"
                }
            );
            struct Ready;
            impl RecoveryProvider for Ready {
                fn release_status(
                    &self,
                ) -> Result<crate::package_recovery::ReleaseStatus, &'static str> {
                    Ok(crate::package_recovery::ReleaseStatus {
                        schema_version: 1,
                        active_release: "v1".into(),
                        pending_release: Some("v2".into()),
                        read_only: true,
                        can_execute: false,
                    })
                }
                fn operation_history(
                    &self,
                ) -> Result<crate::package_recovery::OperationHistory, &'static str>
                {
                    Ok(crate::package_recovery::OperationHistory {
                        schema_version: 1,
                        read_only: true,
                        can_execute: false,
                        operations: vec![],
                    })
                }
                fn status(&self) -> Result<RecoveryStatus, &'static str> {
                    Ok(RecoveryStatus {
                        schema_version: 1,
                        status: "recoveryRequired",
                        transactions: 2,
                        cancelled: 1,
                        succeeded: 0,
                        rolled_back: 0,
                        recovery_required: 1,
                        incomplete: 0,
                        read_only: true,
                        can_execute: false,
                    })
                }
            }
            let response = call("GET", &Authorized, &Ready);
            assert_eq!(response.status, 200);
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            if path.ends_with("/release") {
                assert_eq!(body["activeRelease"], "v1");
                assert_eq!(body["pendingRelease"], "v2");
                assert_eq!(body["readOnly"], true);
            } else if path.ends_with("/recovery") {
                assert_eq!(body["recoveryRequired"], 1);
            } else {
                assert_eq!(body["operations"], json!([]));
                assert_eq!(body["readOnly"], true);
            }
            assert_eq!(body["canExecute"], false);
            assert!(body.get("path").is_none());
        }
    }

    #[test]
    fn package_task_collection_authorizes_read_before_observing_either_source() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct History(AtomicUsize);
        impl RecoveryProvider for History {
            fn status(&self) -> Result<crate::package_recovery::RecoveryStatus, &'static str> {
                unreachable!()
            }
            fn operation_history(
                &self,
            ) -> Result<crate::package_recovery::OperationHistory, &'static str> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(crate::package_recovery::OperationHistory {
                    schema_version: 1,
                    read_only: true,
                    can_execute: false,
                    operations: vec![],
                })
            }
        }
        struct Access;
        impl AuthenticationService for Access {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                Ok(())
            }
        }
        let history = History(AtomicUsize::new(0));
        let req = request("GET", PACKAGE_TASKS_PATH);
        let call = |auth: &dyn AuthenticationService, recovery: &dyn RecoveryProvider| {
            route_request_with_recovery(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                auth,
                recovery,
                None,
            )
        };
        assert_eq!(call(&RejectingAuthentication, &history).status, 401);
        assert_eq!(call(&DisabledAuthenticationService, &history).status, 503);
        assert_eq!(history.0.load(Ordering::Relaxed), 0);
        let response = call(&Access, &history);
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            body,
            json!({"schemaVersion":1,"readOnly":true,"canExecute":false,"queue":{"capacity":16,"tasks":null},"journal":{"capacity":256,"tasks":[]}})
        );
        assert_eq!(history.0.load(Ordering::Relaxed), 1);
        assert_eq!(call(&Access, &DisabledRecovery).status, 503);
    }

    #[test]
    fn package_task_status_authorizes_before_lookup_and_distinguishes_missing_history() {
        use crate::package_recovery::{Operation, OperationHistory, RecoveryStatus};
        use crate::package_transaction::State;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Access(bool);
        impl AuthenticationService for Access {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                if self.0 {
                    Ok(())
                } else {
                    Err(AuthHttpResponse {
                        status: 403,
                        body: json!({"error":"capability_required"}),
                        headers: vec![],
                    })
                }
            }
        }
        struct Journal(AtomicUsize);
        impl RecoveryProvider for Journal {
            fn status(&self) -> Result<RecoveryStatus, &'static str> {
                unreachable!()
            }
            fn operation_history(&self) -> Result<OperationHistory, &'static str> {
                self.0.fetch_add(1, Ordering::Relaxed);
                let operations = [
                    ('a', State::Applying),
                    ('b', State::Succeeded),
                    ('c', State::RolledBack),
                    ('d', State::RecoveryRequired),
                ]
                .into_iter()
                .map(|(letter, state)| Operation {
                    id: format!("tx-{}", letter.to_string().repeat(64)),
                    action: crate::package_preflight::Action::Upgrade,
                    package: "rpcd".into(),
                    state,
                    change_count: 1,
                    target_change: None,
                })
                .collect();
                Ok(OperationHistory {
                    schema_version: 1,
                    read_only: true,
                    can_execute: false,
                    operations,
                })
            }
        }
        let journal = Journal(AtomicUsize::new(0));
        let access = Access(true);
        let call = |method,
                    path: &str,
                    auth: &dyn AuthenticationService,
                    provider: &dyn RecoveryProvider| {
            route_request_with_recovery(
                &request(method, path),
                RuntimeSource::Openwrt,
                &DisabledNetworkBusinessGateway,
                auth,
                provider,
                None,
            )
        };
        let path =
            |letter: char| format!("{PACKAGE_TASKS_PATH}/tx-{}", letter.to_string().repeat(64));
        assert_eq!(
            call("GET", &path('a'), &RejectingAuthentication, &journal).status,
            401
        );
        assert_eq!(
            call("GET", &path('a'), &Access(false), &journal).status,
            403
        );
        assert_eq!(
            call("GET", &path('a'), &DisabledAuthenticationService, &journal).status,
            503
        );
        for method in ["POST", "PUT", "DELETE"] {
            assert_eq!(call(method, &path('a'), &access, &journal).status, 405);
        }
        for malformed in [
            format!("{PACKAGE_TASKS_PATH}/%2e%2e"),
            format!("{}/extra", path('a')),
            path('A'),
        ] {
            assert_eq!(call("GET", &malformed, &access, &journal).status, 400);
        }
        assert_eq!(journal.0.load(Ordering::Relaxed), 0);
        assert_eq!(call("GET", &path('f'), &access, &journal).status, 404);
        assert_eq!(
            call("GET", &path('f'), &access, &DisabledRecovery).status,
            503
        );
        for (letter, state) in [
            ('a', "unconfirmed"),
            ('b', "succeeded"),
            ('c', "rolledBack"),
            ('d', "recoveryRequired"),
        ] {
            let route = path(letter);
            let response = call("GET", &route, &access, &journal);
            assert_eq!(response.status, 200);
            let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(
                body,
                json!({"schemaVersion":1,"taskId":route.rsplit('/').next().unwrap(),"source":"journal","state":state,"readOnly":true,"canExecute":false})
            );
        }
    }

    #[test]
    fn package_native_application_runtime_requires_only_authenticated_read_access() {
        struct Access;
        impl AuthenticationService for Access {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                Ok(())
            }
        }
        let mut req = request(
            "GET",
            "/api/v1/ecosystem/native-applications/elysium.system/runtime",
        );
        let call = |req: &Request, auth: &dyn AuthenticationService| {
            route_request(
                req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                auth,
            )
        };
        for (auth, expected) in [
            (
                &DisabledAuthenticationService as &dyn AuthenticationService,
                503,
            ),
            (&RejectingAuthentication, 401),
            (&Access, 503),
        ] {
            assert_eq!(call(&req, auth).status, expected);
        }
        req.method = "POST".into();
        assert_eq!(call(&req, &Access).status, 405);
        req.method = "GET".into();
        req.path = "/api/v1/ecosystem/native-applications/elysium.system/extra/runtime".into();
        assert_eq!(call(&req, &Access).status, 400);
    }

    #[test]
    fn package_native_application_review_requires_write_authorization_and_live_source() {
        struct Access(bool);
        impl AuthenticationService for Access {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::PackageWrite);
                if self.0 {
                    Ok(())
                } else {
                    Err(crate::package_submission::refuse(
                        403,
                        "capability_required",
                    ))
                }
            }
        }
        let mut req = request(
            "POST",
            "/api/v1/ecosystem/native-applications/elysium.system/upgrade-review",
        );
        req.content_type = Some("application/json".into());
        req.body = br#"{"expected":null}"#.to_vec();
        let call = |req: &Request, auth: &dyn AuthenticationService| {
            route_request(
                req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                auth,
            )
        };
        for (auth, expected) in [
            (
                &DisabledAuthenticationService as &dyn AuthenticationService,
                503,
            ),
            (&RejectingAuthentication, 401),
            (&Access(false), 403),
            (&Access(true), 503),
        ] {
            assert_eq!(call(&req, auth).status, expected);
        }
        req.body = br#"{"expected":null,"package":"rpcd"}"#.to_vec();
        assert_eq!(call(&req, &Access(true)).status, 400);
        req.body = br#"{"expected":null}"#.to_vec();
        req.content_type = Some("text/plain".into());
        assert_eq!(call(&req, &Access(true)).status, 415);
        req.method = "GET".into();
        assert_eq!(call(&req, &Access(true)).status, 405);
        req.method = "POST".into();
        req.path = "/api/v1/ecosystem/native-applications/%2e%2e/upgrade-review".into();
        assert_eq!(call(&req, &Access(true)).status, 400);
        req.path = "/api/v1/ecosystem/native-applications/elysium.system/install".into();
        assert_eq!(call(&req, &Access(true)).status, 404);
    }

    #[test]
    fn package_plan_review_requires_its_own_capability_and_live_source() {
        struct Authorized;
        impl AuthenticationService for Authorized {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::PackageWrite);
                Ok(())
            }
        }
        let mut req = request("POST", "/api/v1/ecosystem/plan-review");
        req.content_type = Some("application/json".into());
        req.body =
            br#"{"intent":{"action":"install","package":"mwan3"},"expectedPlanId":null}"#.to_vec();
        for (auth, expected) in [
            (
                &DisabledAuthenticationService as &dyn AuthenticationService,
                503,
            ),
            (&RejectingAuthentication, 401),
            (&Authorized, 503),
        ] {
            assert_eq!(
                route_request(
                    &req,
                    RuntimeSource::Mock,
                    &DisabledNetworkBusinessGateway,
                    auth
                )
                .status,
                expected
            );
        }
        req.body =
            br#"{"intent":{"action":"install","package":"mwan3"},"canExecute":true}"#.to_vec();
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            400
        );
        req.content_type = Some("text/plain".into());
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            415
        );
        req.method = "GET".into();
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            405
        );
    }

    #[test]
    fn package_preflight_needs_real_authentication_and_live_source() {
        struct Authorized;
        impl AuthenticationService for Authorized {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                Ok(())
            }
        }
        let mut req = request("POST", "/api/v1/ecosystem/preflight");
        req.body = br#"{"action":"install","package":"mwan3"}"#.to_vec();
        req.content_type = Some("application/json".into());
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &DisabledAuthenticationService
            )
            .status,
            503
        );
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &RejectingAuthentication
            )
            .status,
            401
        );
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            503
        );
        req.body = br#"{"action":"install","package":"mwan3","allowUntrusted":true}"#.to_vec();
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            400
        );
        req.content_type = Some("text/plain".into());
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            415
        );
        req.method = "GET".into();
        assert_eq!(
            route_request(
                &req,
                RuntimeSource::Mock,
                &DisabledNetworkBusinessGateway,
                &Authorized
            )
            .status,
            405
        );
    }

    #[test]
    fn mock_snapshot_route_matches_public_contract() {
        let response = route("GET", "/api/v1/system/snapshot", RuntimeSource::Mock);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON body");

        assert_eq!(response.status, 200);
        assert_eq!(body["schemaVersion"], 2);
        assert_eq!(body["source"], "mock");
    }

    #[test]
    fn mock_system_status_is_normalized_and_read_only() {
        let response = route("GET", "/api/v1/system/status", RuntimeSource::Mock);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON body");

        assert_eq!(response.status, 200);
        assert_eq!(body["schemaVersion"], 1);
        assert_eq!(body["source"], "mock");
        assert!(
            body["checks"]
                .as_array()
                .is_some_and(|checks| !checks.is_empty())
        );
        assert!(
            body["services"]
                .as_array()
                .is_some_and(|services| !services.is_empty())
        );
        assert_eq!(
            route("POST", "/api/v1/system/status", RuntimeSource::Mock).status,
            405
        );
    }

    #[test]
    fn openwrt_route_is_unavailable_until_configured() {
        let response = route("GET", "/api/v1/system/snapshot", RuntimeSource::Openwrt);

        assert_eq!(response.status, 503);
    }

    #[test]
    fn live_traffic_is_read_only_and_never_uses_fixture_rates() {
        let endpoint = "/api/v1/system/traffic";
        let read = request("GET", &format!("{endpoint}?since=1234"));
        assert_eq!(
            route_request(&read, RuntimeSource::Mock, &Gateway, &RejectingAuthentication).status,
            401
        );
        assert_eq!(route("POST", endpoint, RuntimeSource::Mock).status, 405);
        assert_eq!(route("GET", endpoint, RuntimeSource::Mock).status, 503);
        for cursor in ["?since=", "?since=-1", "?since=a", "?since=1&a=1", "?other=1"] {
            assert_eq!(route("GET", &format!("{endpoint}{cursor}"), RuntimeSource::Mock).status, 400);
        }
    }

    #[test]
    fn mock_network_port_inventory_is_read_only() {
        let response = route("GET", "/api/v1/network/ports", RuntimeSource::Mock);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON body");

        assert_eq!(response.status, 200);
        assert_eq!(body["schemaVersion"], 2);
        assert_eq!(body["readOnly"], true);
        assert_eq!(body["ports"][0]["kernelName"], "eth0");
        assert_eq!(body["ports"][0]["defaultRole"], "WAN");
        assert_eq!(body["ports"][0]["currentRole"], "WAN");
        assert_eq!(body["ports"][0]["roleSource"], "default");
    }

    #[test]
    fn mutation_methods_are_rejected() {
        let response = route("POST", "/api/v1/system/snapshot", RuntimeSource::Mock);

        assert_eq!(response.status, 405);
    }

    struct Gateway;
    impl NetworkBusinessGateway for Gateway {
        fn enabled(&self) -> bool {
            true
        }

        fn handle(
            &self,
            _method: &str,
            _path: &str,
            _body: &[u8],
        ) -> crate::network_gateway::GatewayHttpResponse {
            crate::network_gateway::GatewayHttpResponse {
                status: 200,
                body: json!({ "schemaVersion": 1, "change": null }),
            }
        }
    }

    struct RejectingAuthentication;
    impl AuthenticationService for RejectingAuthentication {
        fn enabled(&self) -> bool {
            true
        }

        fn handle(&self, _request: AuthRequest<'_>) -> AuthHttpResponse {
            AuthHttpResponse {
                status: 200,
                body: json!({ "schemaVersion": 1, "authenticated": false }),
                headers: vec![("Set-Cookie".to_owned(), "test=1".to_owned())],
            }
        }

        fn authorize(
            &self,
            _request: AuthRequest<'_>,
            capability: Capability,
        ) -> Result<(), AuthHttpResponse> {
            Err(AuthHttpResponse {
                status: if capability == Capability::NetworkWrite {
                    403
                } else {
                    401
                },
                body: json!({ "error": "rejected" }),
                headers: Vec::new(),
            })
        }
    }

    #[test]
    fn authentication_protects_management_reads_and_network_writes_but_not_health() {
        let snapshot = request("GET", "/api/v1/system/snapshot");
        assert_eq!(
            route_request(
                &snapshot,
                RuntimeSource::Mock,
                &Gateway,
                &RejectingAuthentication,
            )
            .status,
            401
        );
        let mut mutation = request("POST", "/api/v1/network/change");
        mutation.content_type = Some("application/json".to_owned());
        assert_eq!(
            route_request(
                &mutation,
                RuntimeSource::Mock,
                &Gateway,
                &RejectingAuthentication,
            )
            .status,
            403
        );
        let health = request("GET", "/healthz");
        assert_eq!(
            route_request(
                &health,
                RuntimeSource::Mock,
                &Gateway,
                &RejectingAuthentication,
            )
            .status,
            200
        );
    }

    #[test]
    fn authentication_endpoint_can_attach_a_cookie_header() {
        let session = request("GET", "/api/v1/auth/session");
        let response = route_request(
            &session,
            RuntimeSource::Mock,
            &Gateway,
            &RejectingAuthentication,
        );
        assert_eq!(response.status, 200);
        assert_eq!(response.headers[0].0, "Set-Cookie");
    }
    #[test]
    fn storage_observation_requires_system_read_and_never_writes_or_fakes_a_pool() {
        struct Reader(bool);
        impl AuthenticationService for Reader {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                if self.0 {
                    Ok(())
                } else {
                    Err(crate::package_submission::refuse(
                        403,
                        "capability_required",
                    ))
                }
            }
        }
        for path in ["/api/v1/storage/pool", storage_usage::PATH, storage_usage::CATEGORIES] {
            let call = |method, auth: &dyn AuthenticationService| {
                route_request(&request(method, path), RuntimeSource::Mock, &Gateway, auth)
            };
            assert_eq!(call("GET", &RejectingAuthentication).status, 401);
            assert_eq!(call("GET", &DisabledAuthenticationService).status, 503);
            assert_eq!(call("GET", &Reader(false)).status, 403);
            assert_eq!(call("POST", &Reader(true)).status, 405);
            assert_eq!(call("GET", &Reader(true)).status, 503);
        }
    }

    #[test]
    fn system_update_observation_requires_authenticated_system_read_and_rejects_writes() {
        struct Reader(bool);
        impl AuthenticationService for Reader {
            fn enabled(&self) -> bool {
                true
            }
            fn handle(&self, _: AuthRequest<'_>) -> AuthHttpResponse {
                unreachable!()
            }
            fn authorize(
                &self,
                _: AuthRequest<'_>,
                capability: Capability,
            ) -> Result<(), AuthHttpResponse> {
                assert_eq!(capability, Capability::SystemRead);
                if self.0 {
                    Ok(())
                } else {
                    Err(crate::package_submission::refuse(
                        403,
                        "capability_required",
                    ))
                }
            }
        }
        let call = |method, auth: &dyn AuthenticationService| {
            route_request(
                &request(method, "/api/v1/system/update/status"),
                RuntimeSource::Mock,
                &Gateway,
                auth,
            )
        };
        assert_eq!(call("GET", &RejectingAuthentication).status, 401);
        assert_eq!(call("GET", &DisabledAuthenticationService).status, 503);
        assert_eq!(call("GET", &Reader(false)).status, 403);
        assert_eq!(call("POST", &Reader(true)).status, 405);
        let response = call("GET", &Reader(true));
        assert_eq!(response.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["readOnly"], true);
        assert_eq!(body["writeEnabled"], false);
        assert_eq!(body["environment"], "preview");
        assert_eq!(body["available"], false);
        assert!(body["current"].is_null());
        assert!(body["operation"].is_null());
    }

    #[test]
    fn network_gateway_requires_json_for_every_mutation() {
        let mut missing_type = request("POST", "/api/v1/network/change/tx/undo");
        missing_type.body = b"{}".to_vec();
        assert_eq!(
            route_request(
                &missing_type,
                RuntimeSource::Mock,
                &Gateway,
                &DisabledAuthenticationService,
            )
            .status,
            415
        );

        let json_request = Request {
            content_type: Some("application/json; charset=utf-8".to_owned()),
            ..missing_type
        };
        assert_eq!(
            route_request(
                &json_request,
                RuntimeSource::Mock,
                &Gateway,
                &DisabledAuthenticationService,
            )
            .status,
            200
        );
    }

    #[test]
    fn health_reports_when_the_default_read_only_boundary_is_explicitly_lifted() {
        let request = request("GET", "/healthz");
        let response = route_request(
            &request,
            RuntimeSource::Mock,
            &Gateway,
            &DisabledAuthenticationService,
        );
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["readOnly"], false);
        assert_eq!(body["networkGatewayEnabled"], true);
    }
}
