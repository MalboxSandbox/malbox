//! The stock guest launch helper: creates, resumes, waits for and kills the
//! sample process on behalf of the daemon.

use malbox_guest::launch::{cli, platform};

fn main() {
    std::process::exit(cli::run(std::env::args().skip(1), platform::create));
}
