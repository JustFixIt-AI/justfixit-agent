// Minecraft CLI — suppress pedantic lints until stabilized
#![allow(clippy::bool_to_int_with_if)]
#![allow(clippy::branches_sharing_code)]
#![allow(clippy::case_sensitive_file_extension_comparisons)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::needless_pass_by_ref_mut)]
#![allow(clippy::or_fun_call)]
#![allow(clippy::print_stderr)]
#![allow(clippy::print_stdout)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::unused_async)]
#![allow(clippy::unused_self)]
#![allow(clippy::disallowed_types)]
#![allow(clippy::ignored_unit_patterns)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::match_wildcard_for_single_variants)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::single_match_else)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::uninlined_format_args)]
#![allow(unreachable_pub)]

mod cli;
mod commands;
mod output;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
  tracing_subscriber::fmt()
    .with_env_filter(EnvFilter::from_default_env())
    .init();

  let cli = cli::Cli::parse();
  let code = match cli.command {
    cli::Commands::List => commands::list::run(&cli),
    cli::Commands::Scan {
      ref path,
      ref severity,
    } => commands::scan::run(&cli, path.as_deref(), severity.as_deref()),
    cli::Commands::Fix {
      ref path,
      dry_run,
      skip_deps,
    } => commands::fix::run(&cli, path.as_deref(), dry_run, skip_deps).await,
    cli::Commands::Update { ref path, apply } => {
      commands::update::run(&cli, path.as_deref(), apply).await
    }
    cli::Commands::Watch {
      ref path,
      interval,
      auto_fix,
    } => commands::watch::run(&cli, path.as_deref(), interval, auto_fix).await,
    cli::Commands::Undo { ref path } => commands::undo::run(&cli, path.as_deref()),
  };
  std::process::exit(code);
}
