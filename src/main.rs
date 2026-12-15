//! `windig` binary entry point.

use windig::{app, cli};
use clap_version_flag::colorful_version;

fn main() {
    let os_args: Vec<String> = std::env::args().collect();
    if os_args.len() == 2 && (os_args[1] == "-V" || os_args[1] == "--version") {
        let version = colorful_version!();
        version.print_and_exit();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match cli::parse(&args) {
        Ok(cli::Action::Run(opts)) => app::execute(*opts),
        Ok(cli::Action::Help) => {
            app::emit(cli::HELP);
            0
        }
        Ok(cli::Action::Version) => {
            app::emit(&format!("windig {}\n", windig::VERSION));
            0
        }
        Err(e) => {
            eprintln!("windig: {e}\nTry 'windig --help' for usage.");
            app::EXIT_USAGE
        }
    };
    std::process::exit(code);
}
