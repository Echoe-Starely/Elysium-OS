use elysiumd::{
    auth::{
        AuthenticationService, DisabledAuthenticationService, LocalAuthenticationService,
        PasswordCredential, SystemAuthClock, SystemSecureRandom,
    },
    network_gateway::{DisabledNetworkBusinessGateway, NetworkBusinessGateway},
    provider::RuntimeSource,
    server,
};
use std::{io::Read, path::PathBuf, sync::Arc};

const SNAPSHOT_ARGUMENT: &str = "--snapshot";
const CREATE_ADMIN_CREDENTIAL_ARGUMENT: &str = "--create-admin-credential";
const DEFAULT_ADMIN_CREDENTIAL_PATH: &str = "/etc/elysium/auth/admin.json";

// procd may start multiple app helpers alongside the boot verifier. Wait
// only for its short writer lock, and never retry invalid app data. HTTP
// and nested calls must stay non-blocking.
#[cfg(target_os = "linux")]
fn boot_read<T>(read: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..40 {
        match read() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => return result,
        }
    }
    read()
}

fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if matches!(arguments.as_slice(), [mode] if mode == "--system-bootstrap-apps" || mode == "--repair-factory-apps") {
        if let Err(e) = elysiumd::system_update_install::bootstrap_applications(arguments[0] == "--repair-factory-apps") {
            eprintln!("Application bootstrap: {e}");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--storage-maintenance-boot"] {
        if let Err(error) = elysiumd::maintenance_boot::boot() {
            eprintln!("storage maintenance: {error}");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|arg| arg == "--system-expand-data-partition")
    {
        let result = match arguments.as_slice() {
            [_] => elysiumd::system_update_install::data_partition_plan(),
            [_, action, plan] if action == "--apply" => {
                elysiumd::system_update_install::expand_data_partition(plan)
            }
            _ => Err(std::io::Error::other("expected plan or --apply <planId>")),
        };
        match result {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("Data partition expansion refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|arg| arg == "--system-repair-factory-gpt")
    {
        let result = match arguments.as_slice() {
            [_] => elysiumd::system_update_install::repair_factory_gpt(false),
            [_, option] if option == "--apply" => {
                elysiumd::system_update_install::repair_factory_gpt(true)
            }
            _ => Err(std::io::Error::other("invalid factory repair arguments")),
        };
        match result {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("Factory recovery refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|value| value == "--storage-external-file")
    {
        let result = match arguments.as_slice() {
            [_, partition, token] => {
                elysiumd::system_update_install::external_file_cli(partition, token)
            }
            _ => Err(std::io::Error::other(
                "invalid external file helper invocation",
            )),
        };
        if result.is_err() {
            eprintln!("external file handoff refused");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|value| value == "--storage-external-page")
    {
        let result = match arguments.as_slice() {
            [_, partition, directory, cursor] => {
                elysiumd::system_update_install::browse_external_page_cli(
                    partition,
                    (directory != "-").then_some(directory.as_str()),
                    (cursor != "-").then_some(cursor.as_str()),
                )
            }
            _ => {
                serde_json::json!({"status":400,"body":{"error":"invalid_storage_external_query"}})
            }
        };
        println!("{}", serde_json::to_string(&result).unwrap());
        return;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        arguments.first().map(String::as_str),
        Some("--system-config-restore-prepare" | "--system-config-restore-arm")
    ) {
        let result = match arguments.as_slice() {
            [action, point, bundle] if action == "--system-config-restore-prepare" => {
                elysiumd::system_update_install::prepare_configuration_restore(
                    std::path::Path::new(bundle),
                    point,
                )
            }
            [action, point] if action == "--system-config-restore-arm" => {
                elysiumd::system_update_install::arm_configuration_restore(point)
            }
            _ => Err(std::io::Error::other(
                "expected a recovery point and, for preparation, a signed bundle",
            )),
        };
        match result {
            Ok(receipt) => println!("{}", serde_json::to_string(&receipt).unwrap()),
            Err(error) => {
                eprintln!("configuration restore refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if matches!(arguments.as_slice(), [action] if action == "--system-config-backup-create" || action == "--system-config-backup-list")
    {
        let result = if arguments[0] == "--system-config-backup-create" {
            elysiumd::system_update_install::create_recovery_point()
                .and_then(|point| serde_json::to_value(point).map_err(std::io::Error::other))
        } else {
            elysiumd::system_update_install::list_recovery_points()
                .and_then(|points| serde_json::to_value(points).map_err(std::io::Error::other))
        };
        match result {
            Ok(receipt) => println!("{receipt}"),
            Err(error) => {
                eprintln!("configuration recovery point unavailable: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if matches!(arguments.as_slice(), [action] if action == "--system-boot-journal-start" || action == "--system-boot-journal-observe")
    {
        let result = if arguments[0] == "--system-boot-journal-start" {
            elysiumd::system_update_install::initialize_boot_journal()
        } else {
            elysiumd::system_update_install::observe_boot_journal()
        };
        if let Err(error) = result {
            eprintln!("boot diagnostics unavailable: {error}");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if matches!(arguments.as_slice(), [action] if action == "--system-boot-initialize" || action == "--system-boot-status")
    {
        let result = if arguments[0] == "--system-boot-initialize" {
            elysiumd::system_update_install::initialize_boot_mode()
        } else {
            elysiumd::system_update_install::boot_mode_snapshot()
        };
        match result {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("boot mode unavailable: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--restore-native-network-services"] {
        match elysiumd::native_network_services::restore_on_startup() {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("native network startup failed: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--containers-runtime-configuration"]
        || (arguments.len() == 2
            && arguments[0] == "--containers-set-enabled"
            && matches!(arguments[1].as_str(), "true" | "false"))
    {
        let result = if arguments.len() == 1 {
            elysiumd::system_update_install::container_runtime_configuration()
        } else {
            elysiumd::system_update_install::set_containers_enabled(arguments[1] == "true")
        };
        match result {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("container runtime refused: {error}");
                std::process::exit(2)
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--world-runtime-configuration"] {
        match boot_read(elysiumd::system_update_install::world_runtime_configuration) {
            Ok(value) => println!("{value}"),
            Err(_) => {
                eprintln!("World runtime configuration unavailable");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--world-boot-guard"] {
        match boot_read(elysiumd::system_update_install::world_boot_guard_required) {
            Ok(true) => println!("BLOCK"),
            Ok(false) => println!("DIRECT"),
            Err(_) => std::process::exit(2),
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.len() == 2 && arguments[0] == "--application-data-directory" {
        match boot_read(|| elysiumd::system_update_install::application_data_directory(&arguments[1])) {
            Ok(path) => println!("{}", path.display()),
            Err(error) => {
                eprintln!("application data unavailable: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--console-listen-address"] {
        match elysiumd::management_lan::address() {
            Ok(address) => println!("{address}:80"),
            Err(error) => {
                eprintln!("console LAN address unavailable: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--system-apply-access-policy"] {
        match elysiumd::system_update_install::apply_access_policy() {
            Ok(receipt) => println!("{receipt}"),
            Err(error) => {
                eprintln!("system access policy refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--system-mount-data"]
        || arguments.as_slice() == ["--system-grow-data"]
        || arguments.as_slice() == ["--system-grow-root"]
    {
        let result = if arguments[0] == "--system-grow-root" {
            elysiumd::system_update_install::grow_root_volume()
        } else if arguments[0] == "--system-grow-data" {
            elysiumd::system_update_install::grow_data_volume()
        } else {
            elysiumd::system_update_install::mount_data_volume()
        };
        match result {
            Ok(receipt) => println!("{receipt}"),
            Err(error) => {
                eprintln!("system data mount refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.as_slice() == ["--system-update-arm"]
        || arguments.as_slice() == ["--system-update-health"]
        || arguments.as_slice() == ["--system-update-inherit-configuration"]
        || arguments.as_slice() == ["--system-update-cancel"]
    {
        let result = if arguments[0] == "--system-update-arm" {
            elysiumd::system_update_install::arm()
                .and_then(|r| serde_json::to_value(r).map_err(std::io::Error::other))
        } else if arguments[0] == "--system-update-cancel" {
            elysiumd::system_update_install::cancel()
        } else if arguments[0] == "--system-update-inherit-configuration" {
            elysiumd::system_update_install::inherit_configuration()
        } else {
            elysiumd::system_update_install::health()
        };
        match result {
            Ok(receipt) => println!("{receipt}"),
            Err(error) => {
                eprintln!("system update boot refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|arg| arg == "--system-update-prepare")
    {
        let result = if arguments.len() == 2 {
            elysiumd::system_update_install::prepare(std::path::Path::new(&arguments[1]))
        } else {
            Err(std::io::Error::other("expected one signed bundle path"))
        };
        match result {
            Ok(receipt) => println!("{}", serde_json::to_string(&receipt).unwrap()),
            Err(error) => {
                eprintln!("system update preparation refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    if arguments.as_slice() == ["--first-boot-network"] {
        match elysiumd::first_boot::network() {
            Ok(batch) => print!("{batch}"),
            Err(error) => {
                eprintln!("elysiumd first boot failed: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if let Some(entry) = arguments.first().map(String::as_str) {
        use elysiumd::{package_dispatch_transport as dispatch, package_managed_rpcd as rpcd};
        let result = match entry {
            dispatch::ACTIVE_ENTRY => Some(dispatch::receive_active_inherited(
                &arguments[1..],
                rpcd::complete,
            )),
            rpcd::START if arguments.len() == 1 => Some(rpcd::start()),
            rpcd::STOP if arguments.len() == 1 => Some(rpcd::stop()),
            rpcd::PROCESS if arguments.len() == 2 => Some(rpcd::run_process(&arguments[1])),
            _ => None,
        };
        if let Some(result) = result {
            if let Err(error) = result {
                eprintln!("elysiumd managed rpcd refused: {error}");
                std::process::exit(2);
            }
            return;
        }
    }
    #[cfg(target_os = "linux")]
    if arguments.first().is_some_and(|s| {
        s == elysiumd::package_dispatch_transport::ENTRY
            || s == elysiumd::package_dispatch_transport::PREPARE_ENTRY
            || s == elysiumd::package_dispatch_transport::EXECUTE_ENTRY
    }) {
        let result = if arguments[0] == elysiumd::package_dispatch_transport::EXECUTE_ENTRY {
            elysiumd::package_dispatch_transport::receive_isolated_inherited(&arguments[1..])
        } else if arguments[0] == elysiumd::package_dispatch_transport::PREPARE_ENTRY {
            elysiumd::package_dispatch_transport::receive_prepared_inherited(&arguments[1..])
        } else {
            elysiumd::package_dispatch_transport::receive_inherited(&arguments[1..])
        };
        if let Err(error) = result {
            eprintln!("elysiumd dispatch receiver refused: {error}");
            std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments.first().is_some_and(|value| {
        value == elysiumd::package_candidate_entry::SUPERVISOR
            || value == elysiumd::package_candidate_entry::WORKER
    }) {
        use elysiumd::package_candidate_entry as entry;
        let supervisor = arguments[0] == entry::SUPERVISOR;
        let report = if supervisor {
            entry::supervise(&arguments[1..])
        } else {
            entry::work(&arguments[1..])
        };
        match report.and_then(|report| Ok((entry::bounded_report(&report)?, report))) {
            Ok((text, report)) => {
                println!("{text}");
                if supervisor && report["workerSuccess"] != true {
                    eprintln!("elysiumd candidate entry refused: worker failed after cleanup");
                    std::process::exit(2);
                }
            }
            Err(error) => {
                eprintln!("elysiumd candidate entry refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|value| value == "--package-candidate-apk")
    {
        use std::io::Write;
        if arguments.len() != 1 {
            eprintln!("elysiumd candidate APK refused: internal protocol required");
            std::process::exit(2);
        }
        let (stdout, stderr, code) = match elysiumd::package_candidate_apk::execute() {
            Ok(Ok(output)) => (
                output.stdout,
                output.stderr,
                output.status.code().unwrap_or(2),
            ),
            Ok(Err(error)) => {
                let mut stderr = error.stderr;
                stderr.extend_from_slice(
                    format!("\ncandidate APK capture refused: {:?}\n", error.failure).as_bytes(),
                );
                (error.stdout, stderr, 2)
            }
            Err(error) => {
                eprintln!("elysiumd candidate APK refused: {error}");
                std::process::exit(2);
            }
        };
        if std::io::stdout().write_all(&stdout).is_err()
            || std::io::stderr().write_all(&stderr).is_err()
        {
            std::process::exit(2);
        }
        std::process::exit(code);
    }
    #[cfg(target_os = "linux")]
    if arguments
        .first()
        .is_some_and(|value| value == "--package-guardian")
    {
        match elysiumd::package_workload_guardian::receive_inherited(&arguments[1..]) {
            Ok(report) => println!(
                "{}",
                serde_json::to_string(&report).expect("guardian report")
            ),
            Err(error) => {
                eprintln!("elysiumd package guardian refused: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    if arguments.len() == 1 && arguments[0] == SNAPSHOT_ARGUMENT {
        print_snapshot();
        return;
    }
    if arguments.len() == 1 && arguments[0] == CREATE_ADMIN_CREDENTIAL_ARGUMENT {
        create_admin_credential();
        return;
    }
    if !arguments.is_empty() {
        eprintln!("usage: elysiumd [{SNAPSHOT_ARGUMENT}|{CREATE_ADMIN_CREDENTIAL_ARGUMENT}]");
        std::process::exit(2);
    }

    let bind_address =
        std::env::var("ELYSIUMD_BIND").unwrap_or_else(|_| "127.0.0.1:9080".to_owned());
    let source = configured_source();

    #[cfg(target_os = "linux")]
    if source == RuntimeSource::Openwrt
        && let Err(error) = elysiumd::system_update_install::world_recover_interrupted_trial()
    {
        eprintln!("World interrupted activation recovery failed: {error}");
    }

    let authentication =
        configured_authentication(server::package_preview_enabled(source, &bind_address));
    let network_gateway = configured_network_gateway(authentication.enabled());
    let recovery = configured_package_recovery(source, authentication.enabled());
    let (recovery, submission) =
        configured_package_submission(source, authentication.enabled(), recovery);

    if let Err(error) = server::serve_with_package_submission(
        &bind_address,
        source,
        network_gateway,
        authentication,
        recovery,
        submission,
    ) {
        eprintln!("elysiumd stopped: {error}");
        std::process::exit(1);
    }
}

fn create_admin_credential() {
    let path = std::env::var_os("ELYSIUMD_AUTH_CREDENTIAL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_ADMIN_CREDENTIAL_PATH));
    let mut input = Vec::new();
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut input)
        .unwrap_or_else(|error| {
            eprintln!("cannot read administrator password: {error}");
            std::process::exit(1);
        });
    if input.len() > 4096 {
        input.fill(0);
        eprintln!("administrator password input is too large");
        std::process::exit(2);
    }
    let mut lines = input.split(|byte| *byte == b'\n');
    let mut password = lines.next().unwrap_or_default().to_vec();
    let mut confirmation = lines.next().unwrap_or_default().to_vec();
    if password.last() == Some(&b'\r') {
        password.pop();
    }
    if confirmation.last() == Some(&b'\r') {
        confirmation.pop();
    }
    input.fill(0);
    if password != confirmation {
        password.fill(0);
        confirmation.fill(0);
        eprintln!("administrator passwords do not match");
        std::process::exit(2);
    }
    confirmation.fill(0);
    let credential = PasswordCredential::create_admin(&password, &SystemSecureRandom)
        .unwrap_or_else(|error| {
            password.fill(0);
            eprintln!("cannot create administrator credential: {error}");
            std::process::exit(2);
        });
    password.fill(0);
    credential.write_new(&path).unwrap_or_else(|error| {
        eprintln!("cannot save administrator credential: {error}");
        std::process::exit(1);
    });
    println!("administrator credential created at {}", path.display());
}

fn configured_authentication(preview_package_write: bool) -> Arc<dyn AuthenticationService> {
    let Ok(path) = std::env::var("ELYSIUMD_AUTH_CREDENTIAL") else {
        return Arc::new(DisabledAuthenticationService);
    };
    if path.trim().is_empty() {
        eprintln!("elysiumd authentication credential path must not be empty");
        std::process::exit(2);
    }
    let allow_setup = std::env::var("ELYSIUMD_AUTH_SETUP").is_ok_and(|value| value == "1");
    let secure_cookie = std::env::var("ELYSIUMD_SECURE_COOKIE").is_ok_and(|value| value == "1");
    Arc::new(
        LocalAuthenticationService::from_credential_file(
            PathBuf::from(path),
            allow_setup,
            SystemAuthClock,
            SystemSecureRandom,
            secure_cookie,
        )
        .unwrap_or_else(|error| {
            eprintln!("elysiumd authentication configuration error: {error}");
            std::process::exit(2);
        })
        .with_preview_package_write(preview_package_write),
    )
}

fn configured_network_gateway(authentication_enabled: bool) -> Arc<dyn NetworkBusinessGateway> {
    let enabled = std::env::var("ELYSIUMD_NETWORK_GATEWAY")
        .map(|value| value == "1")
        .unwrap_or(false);
    if !enabled {
        return Arc::new(DisabledNetworkBusinessGateway);
    }
    if !authentication_enabled {
        eprintln!("elysiumd network gateway requires authentication");
        std::process::exit(2);
    }
    #[cfg(unix)]
    {
        use elysiumd::network_control::DEFAULT_SOCKET_PATH;
        use elysiumd::network_gateway::{
            LocalNetworkBusinessGateway, SystemNetworkGatewayClock, UnixNetworkControlTransport,
        };
        Arc::new(LocalNetworkBusinessGateway::new(
            UnixNetworkControlTransport::new(DEFAULT_SOCKET_PATH),
            SystemNetworkGatewayClock,
        ))
    }
    #[cfg(not(unix))]
    {
        eprintln!("elysiumd network gateway requires a Unix-compatible operating system");
        std::process::exit(2);
    }
}

fn configured_source() -> RuntimeSource {
    RuntimeSource::from_environment().unwrap_or_else(|error| {
        eprintln!("elysiumd configuration error: {error}");
        std::process::exit(2);
    })
}

fn print_snapshot() {
    let snapshot = configured_source().snapshot().unwrap_or_else(|error| {
        eprintln!("elysiumd snapshot failed: {}", error.message());
        std::process::exit(1);
    });
    serde_json::to_writer(std::io::stdout(), &snapshot).unwrap_or_else(|error| {
        eprintln!("elysiumd snapshot serialization failed: {error}");
        std::process::exit(1);
    });
    println!();
}

fn configured_package_recovery(
    source: RuntimeSource,
    authenticated: bool,
) -> Arc<dyn elysiumd::package_recovery::RecoveryProvider> {
    let recovery = configured_journal_recovery(source, authenticated);
    let Some(root) = std::env::var_os("ELYSIUMD_PACKAGE_RELEASE_ROOT") else {
        return recovery;
    };
    if !authenticated
        || source != RuntimeSource::Openwrt
        || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        || root.is_empty()
    {
        eprintln!(
            "elysiumd release status requires authentication, live OpenWrt and a provisioned release root"
        );
        std::process::exit(2);
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(
            elysiumd::package_recovery::ReleaseStatusProvider::open(&PathBuf::from(root), recovery)
                .unwrap_or_else(|error| {
                    eprintln!("elysiumd package release status refused: {error}");
                    std::process::exit(2);
                }),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("elysiumd package release status requires Linux");
        std::process::exit(2);
    }
}

type PackageServices = (
    Arc<dyn elysiumd::package_recovery::RecoveryProvider>,
    Option<Arc<dyn elysiumd::package_submission::SubmissionGateway>>,
);

fn configured_package_submission(
    source: RuntimeSource,
    authenticated: bool,
    recovery: Arc<dyn elysiumd::package_recovery::RecoveryProvider>,
) -> PackageServices {
    match std::env::var_os("ELYSIUMD_PACKAGE_RPCD_UPGRADE") {
        None => return (recovery, None),
        Some(value) if value == "1" => {}
        _ => {
            eprintln!("elysiumd package submission setting must be 1 or unset");
            std::process::exit(2);
        }
    }
    if !authenticated
        || source != RuntimeSource::Openwrt
        || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        || std::env::var_os("ELYSIUMD_PACKAGE_JOURNAL_ROOT").as_deref()
            != Some(std::ffi::OsStr::new("/etc/elysium/package-transactions"))
        || std::env::var_os("ELYSIUMD_PACKAGE_RELEASE_ROOT").as_deref()
            != Some(std::ffi::OsStr::new("/etc/elysium/service-release"))
        || std::env::var_os("ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY").as_deref()
            != Some(std::ffi::OsStr::new("1"))
    {
        eprintln!(
            "elysiumd package submission requires authentication, live OpenWrt and native recovery"
        );
        std::process::exit(2);
    }
    #[cfg(target_os = "linux")]
    {
        let selected = |name| {
            std::env::var_os(name)
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    eprintln!("elysiumd package submission requires {name}");
                    std::process::exit(2);
                })
        };
        let queue = Arc::new(elysiumd::package_task_queue::Queue::default());
        let submission = elysiumd::package_submission::native::NativeSubmission::open(
            selected("ELYSIUMD_PACKAGE_CONFIGURATION"),
            selected("ELYSIUMD_PACKAGE_ARTIFACT_CACHE"),
            selected("ELYSIUMD_PACKAGE_STAGING_PARENT"),
            Arc::clone(&queue),
            Arc::clone(&recovery),
        )
        .unwrap_or_else(|error| {
            eprintln!("elysiumd package submission configuration refused: {error}");
            std::process::exit(2);
        });
        (
            Arc::new(elysiumd::package_recovery::TaskStatusProvider::new(
                queue, recovery,
            )),
            Some(Arc::new(submission)),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("elysiumd package submission requires Linux");
        std::process::exit(2);
    }
}

fn configured_journal_recovery(
    source: RuntimeSource,
    authenticated: bool,
) -> Arc<dyn elysiumd::package_recovery::RecoveryProvider> {
    use elysiumd::package_recovery::{DisabledRecovery, RecoveryProvider};
    let workload_recovery = match std::env::var_os("ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY") {
        None => false,
        Some(value) if value == "1" => true,
        _ => {
            eprintln!("elysiumd workload recovery setting must be 1 or unset");
            std::process::exit(2);
        }
    };
    let Some(path) = std::env::var_os("ELYSIUMD_PACKAGE_JOURNAL_ROOT") else {
        if workload_recovery {
            eprintln!("elysiumd workload recovery requires a configured journal root");
            std::process::exit(2);
        }
        return Arc::new(DisabledRecovery);
    };
    if !authenticated
        || source != RuntimeSource::Openwrt
        || std::env::var_os("ELYSIUMD_OPENWRT_BASELINE").is_some()
        || path.is_empty()
    {
        eprintln!(
            "elysiumd package recovery requires authentication, live OpenWrt and a provisioned journal root"
        );
        std::process::exit(2);
    }
    #[cfg(target_os = "linux")]
    {
        let recovery = if workload_recovery {
            elysiumd::package_recovery::StartupRecovery::open_with_workloads(&PathBuf::from(&path))
        } else {
            elysiumd::package_recovery::StartupRecovery::open(&PathBuf::from(&path))
        }
        .unwrap_or_else(|error| {
            eprintln!("elysiumd package recovery startup refused: {error}");
            std::process::exit(2);
        });
        let report = recovery.status().unwrap_or_else(|error| {
            eprintln!("elysiumd package recovery unavailable: {error}");
            std::process::exit(2);
        });
        eprintln!(
            "elysiumd package recovery startup: {}",
            serde_json::to_string(&report).expect("serializable recovery report")
        );
        // Completed startup recovery must not retain the coordinator for the
        // service lifetime: system updates also need it with package writes off.
        // Queries reopen it briefly and never reconcile or grant write authority.
        Arc::new(
            elysiumd::package_recovery::ReopeningRecovery::from_startup(
                recovery,
                &PathBuf::from(path),
            )
            .unwrap_or_else(|error| {
                eprintln!("elysiumd package recovery observation refused: {error}");
                std::process::exit(2);
            }),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Keep Linux-only initialization out of preview platforms.
        let _: Option<&dyn RecoveryProvider> = None;
        eprintln!("elysiumd package recovery requires Linux");
        std::process::exit(2);
    }
}
