#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! FEATURE 8: Interpreter execution with mock executor.
//!
//! Creates mock implementations of the interpreter's dependency traits
//! and verifies step ordering, ON_FAIL policies, and safety checking.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use justfixit_jfx::interpreter::{
  ApprovalProvider, AutonomyMode, CommandExecutor, CommandResult, InterpreterConfig,
  InterpreterError, JfxExecutionPlan, JfxInterpreter, JfxStep, OperationParser,
  PlatformTranslator as InterpreterPlatformTranslator, SafetyChecker, SafetyVerdict,
  SnapshotProvider,
};
use justfixit_jfx::operations::JfxOperation;
use justfixit_jfx::parser::ParsedOperation;
use justfixit_jfx::platform::PlatformCommand;

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

struct MockParser;
impl OperationParser for MockParser {
  fn parse(&self, raw: &str) -> Result<ParsedOperation, InterpreterError> {
    justfixit_jfx::parse_operation(raw).map_err(|e| InterpreterError::Parse(e.to_string()))
  }
}

struct MockTranslator;
impl InterpreterPlatformTranslator for MockTranslator {
  fn translate(&self, op: &JfxOperation) -> Result<PlatformCommand, InterpreterError> {
    Ok(PlatformCommand {
      executable: format!("mock-{}", op.operation_name().to_lowercase()),
      args: vec![],
      requires_admin: false,
      description: format!("Mock command for {}", op.operation_name()),
    })
  }
  fn platform_name(&self) -> &'static str {
    "mock"
  }
}

struct MockExecutor {
  log: Arc<Mutex<Vec<String>>>,
  fail_step: Option<usize>,
}

impl MockExecutor {
  fn new(log: Arc<Mutex<Vec<String>>>) -> Self {
    Self {
      log,
      fail_step: None,
    }
  }

  fn with_fail_step(log: Arc<Mutex<Vec<String>>>, step: usize) -> Self {
    Self {
      log,
      fail_step: Some(step),
    }
  }
}

impl CommandExecutor for MockExecutor {
  fn execute(
    &self,
    cmd: &PlatformCommand,
    _timeout: Duration,
  ) -> Pin<Box<dyn Future<Output = Result<CommandResult, InterpreterError>> + Send + '_>> {
    let executable = cmd.executable.clone();
    let log = self.log.clone();
    let step_count = log.lock().unwrap().len();
    let should_fail = self.fail_step == Some(step_count);

    Box::pin(async move {
      log.lock().unwrap().push(executable.clone());
      if should_fail {
        Ok(CommandResult {
          exit_code: 1,
          stdout: String::new(),
          stderr: "mock failure".into(),
        })
      } else {
        Ok(CommandResult {
          exit_code: 0,
          stdout: "ok".into(),
          stderr: String::new(),
        })
      }
    })
  }
}

struct AllowSafety;
impl SafetyChecker for AllowSafety {
  fn check(&self, _cmd: &PlatformCommand) -> SafetyVerdict {
    SafetyVerdict::Allow
  }
}

struct BlockSafety;
impl SafetyChecker for BlockSafety {
  fn check(&self, _cmd: &PlatformCommand) -> SafetyVerdict {
    SafetyVerdict::Block {
      reason: "mock blocked".into(),
    }
  }
}

fn make_plan(steps: Vec<JfxStep>) -> JfxExecutionPlan {
  JfxExecutionPlan {
    package_id: "test-pkg".into(),
    pre_flight: vec![],
    steps,
    rollback_steps: vec![],
    verify_criteria: vec![],
  }
}

fn make_step(num: usize, op: &str, on_fail: &str) -> JfxStep {
  JfxStep {
    step: num,
    op: op.to_string(),
    on_fail: Some(on_fail.to_string()),
    timeout_seconds: Some(10),
    verify: None,
  }
}

fn build_interpreter(
  log: Arc<Mutex<Vec<String>>>,
  fail_step: Option<usize>,
  block: bool,
) -> JfxInterpreter {
  let executor: Box<dyn CommandExecutor> = match fail_step {
    Some(s) => Box::new(MockExecutor::with_fail_step(log, s)),
    None => Box::new(MockExecutor::new(log)),
  };
  let safety: Box<dyn SafetyChecker> = if block {
    Box::new(BlockSafety)
  } else {
    Box::new(AllowSafety)
  };

  JfxInterpreter::new(
    Box::new(MockParser),
    Box::new(MockTranslator),
    executor,
    safety,
    InterpreterConfig {
      autonomy_mode: AutonomyMode::FullAuto,
      step_timeout: Duration::from_secs(10),
      total_timeout: Duration::from_secs(60),
      dry_run: false,
    },
  )
}

// ---------------------------------------------------------------------------
// Steps execute in order
// ---------------------------------------------------------------------------

#[tokio::test]
async fn steps_execute_in_order() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), None, false);

  let plan = make_plan(vec![
    make_step(1, "FLUSH_DNS", "ABORT"),
    make_step(2, "RESTART_SERVICE nginx", "ABORT"),
    make_step(3, "LOG \"done\"", "CONTINUE"),
  ]);

  let result = interp.execute(&plan).await;
  assert!(result.success, "All steps should succeed");
  assert_eq!(result.steps_completed, 3);

  // LOG and WAIT are handled internally by the interpreter — they do NOT
  // call the executor. Only FLUSH_DNS and RESTART_SERVICE hit the mock.
  let executed = log.lock().unwrap().clone();
  assert_eq!(executed.len(), 2, "Only non-internal ops hit the executor");
  assert_eq!(executed[0], "mock-flush_dns");
  assert_eq!(executed[1], "mock-restart_service");
}

// ---------------------------------------------------------------------------
// ON_FAIL ABORT stops execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn on_fail_abort_stops_execution() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), Some(0), false);

  let plan = make_plan(vec![
    make_step(1, "FLUSH_DNS", "ABORT"),
    make_step(2, "RESTART_SERVICE nginx", "ABORT"),
  ]);

  let result = interp.execute(&plan).await;
  assert!(!result.success, "Should fail on first step");
  assert_eq!(
    log.lock().unwrap().len(),
    1,
    "Should stop after failed step with ABORT"
  );
}

// ---------------------------------------------------------------------------
// ON_FAIL SKIP continues execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn on_fail_skip_continues() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), Some(0), false);

  let plan = make_plan(vec![
    make_step(1, "FLUSH_DNS", "SKIP"),
    make_step(2, "CHECK_NETWORK", "ABORT"),
  ]);

  let result = interp.execute(&plan).await;
  let executed = log.lock().unwrap().clone();
  // Step 1 (FLUSH_DNS) fails and is skipped; step 2 (CHECK_NETWORK) should execute
  assert_eq!(
    executed.len(),
    2,
    "SKIP should allow continuing to next step, executed: {:?}",
    executed
  );
}

// ---------------------------------------------------------------------------
// ON_FAIL CONTINUE keeps going
// ---------------------------------------------------------------------------

#[tokio::test]
async fn on_fail_continue_keeps_going() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), Some(0), false);

  let plan = make_plan(vec![
    make_step(1, "FLUSH_DNS", "CONTINUE"),
    make_step(2, "CHECK_NETWORK", "ABORT"),
  ]);

  let result = interp.execute(&plan).await;
  let executed = log.lock().unwrap().clone();
  // Step 1 (FLUSH_DNS) fails but continues; step 2 (CHECK_NETWORK) should execute
  assert_eq!(
    executed.len(),
    2,
    "CONTINUE should allow next step, executed: {:?}",
    executed
  );
}

// ---------------------------------------------------------------------------
// Safety blocks step execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn safety_blocks_dangerous_step() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), None, true);

  let plan = make_plan(vec![make_step(1, "FLUSH_DNS", "ABORT")]);

  let result = interp.execute(&plan).await;
  assert!(!result.success, "Safety-blocked step should fail");
  assert_eq!(
    log.lock().unwrap().len(),
    0,
    "Blocked step should not execute"
  );
}

// ---------------------------------------------------------------------------
// Empty plan succeeds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_plan_succeeds() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), None, false);

  let plan = make_plan(vec![]);

  let result = interp.execute(&plan).await;
  assert!(result.success);
  assert_eq!(result.steps_completed, 0);
  assert_eq!(result.steps_total, 0);
}

// ---------------------------------------------------------------------------
// Execution result has correct metadata
// ---------------------------------------------------------------------------

#[tokio::test]
async fn execution_result_metadata() {
  let log = Arc::new(Mutex::new(Vec::new()));
  let interp = build_interpreter(log.clone(), None, false);

  let plan = make_plan(vec![
    make_step(1, "FLUSH_DNS", "ABORT"),
    make_step(2, "LOG \"done\"", "CONTINUE"),
  ]);

  let result = interp.execute(&plan).await;
  assert_eq!(result.steps_total, 2);
  assert_eq!(result.steps_completed, 2);
  assert!(!result.rollback_performed);
  assert!(result.total_duration.as_millis() < 5000);
}
