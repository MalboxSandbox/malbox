//! The stock guest launch helper: creates, resumes, waits for and kills the
//! sample process on behalf of the daemon.

fn main() {
    std::process::exit(malbox_launch::cli::run(
        std::env::args().skip(1),
        malbox_launch::platform::create,
    ));
}
