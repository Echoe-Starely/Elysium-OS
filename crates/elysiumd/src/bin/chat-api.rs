#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    elysiumd::server::run_application::<false>()
}
#[cfg(not(target_os = "linux"))]
fn main() {}
