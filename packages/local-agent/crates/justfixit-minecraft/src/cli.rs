use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
  name = "justfixit-minecraft",
  version,
  about = "Diagnose and fix Minecraft Java Edition mod issues"
)]
pub struct Cli {
  /// Output in JSON format
  #[arg(long, global = true)]
  pub json: bool,

  /// Verbose output
  #[arg(short = 'v', long, global = true)]
  pub verbose: bool,

  #[command(subcommand)]
  pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
  /// List detected Minecraft installations
  List,

  /// Scan a Minecraft instance for issues
  Scan {
    /// Path to the Minecraft instance directory
    #[arg(long)]
    path: Option<String>,

    /// Minimum severity level to show (critical, warning, info)
    #[arg(long)]
    severity: Option<String>,
  },

  /// Attempt to fix detected issues
  Fix {
    /// Path to the Minecraft instance directory
    #[arg(long)]
    path: Option<String>,

    /// Show what would be done without making changes
    #[arg(long)]
    dry_run: bool,

    /// Skip automatic dependency resolution
    #[arg(long)]
    skip_deps: bool,
  },

  /// Check installed mods for available updates via Modrinth
  Update {
    /// Path to the Minecraft instance directory
    #[arg(long)]
    path: Option<String>,

    /// Download and install updates (default: report only)
    #[arg(long)]
    apply: bool,
  },

  /// Watch for new crashes and auto-diagnose
  Watch {
    /// Path to the Minecraft instance directory
    #[arg(long)]
    path: Option<String>,

    /// Seconds between checks (default: 5)
    #[arg(long, default_value = "5")]
    interval: u64,

    /// Automatically attempt fixes when crashes detected
    #[arg(long)]
    auto_fix: bool,
  },

  /// Undo the most recent repair on a Minecraft instance
  Undo {
    /// Path to the Minecraft instance directory
    #[arg(long)]
    path: Option<String>,
  },
}
