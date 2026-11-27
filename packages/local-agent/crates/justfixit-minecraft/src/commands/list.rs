use crate::cli::Cli;
use crate::output;
use justfixit_minecraft_native::instance_detector::{DetectionResult, InstanceDetector};

pub fn run(cli: &Cli) -> i32 {
  let detector = InstanceDetector::new();
  let results = detector.detect_all_extended();

  if cli.json {
    match serde_json::to_string_pretty(&results) {
      Ok(json) => println!("{json}"),
      Err(e) => {
        eprintln!("error: failed to serialize instances: {e}");
        return 2;
      }
    }
    return 0;
  }

  if results.is_empty() {
    println!("No Minecraft installations found.");
    return 0;
  }

  let java_instances: Vec<_> = results
    .iter()
    .filter_map(|r| match r {
      DetectionResult::JavaEdition(inst) => Some(inst),
      _ => None,
    })
    .collect();

  let bedrock_detections: Vec<_> = results
    .iter()
    .filter_map(|r| match r {
      DetectionResult::BedrockDetected(b) => Some(b),
      _ => None,
    })
    .collect();

  if !java_instances.is_empty() {
    output::print_header("Detected Minecraft Installations");
    for inst in &java_instances {
      output::print_instance_row(inst);
    }
  }

  for bedrock in &bedrock_detections {
    println!();
    println!("  {}", bedrock.message);
    println!("  Path: {}", bedrock.path.display());
  }

  0
}
