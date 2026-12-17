// Standalone driver for the same core linked by Ultra. No parent workspace required.
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if matches!(args.get(1).and_then(|s| s.to_str()), Some("--help" | "-h")) {
        println!("Usage: zword-rewrite decompile <PE> <FUNCTION> [--text]");
        return ExitCode::SUCCESS;
    }
    if args.len() < 4 || args[1] != "decompile" {
        eprintln!("usage: zword-rewrite decompile <PE> <FUNCTION> [--text]");
        return ExitCode::FAILURE;
    }
    let (Some(path), Some(name)) = (args[2].to_str(), args[3].to_str()) else {
        eprintln!("zword-rewrite: expected UTF-8 arguments");
        return ExitCode::FAILURE;
    };
    match subnano_rust_core::decompile_text(path, name) {
        Ok(text) => {
            let mut writer = io::stdout().lock();
            if writer.write_all(text.as_bytes()).and_then(|_| writer.flush()).is_ok() {
                return ExitCode::SUCCESS;
            }
            eprintln!("zword-rewrite: could not write output");
        }
        Err(err) => eprintln!("zword-rewrite: {err}"),
    }
    ExitCode::FAILURE
}
