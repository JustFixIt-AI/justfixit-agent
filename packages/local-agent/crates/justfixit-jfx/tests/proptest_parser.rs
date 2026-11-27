#![allow(clippy::unwrap_used, clippy::panic, clippy::missing_const_for_fn)]
#![allow(clippy::uninlined_format_args, clippy::manual_string_new)]
#![allow(clippy::needless_collect, unused_variables, unused_imports)]
//! Property-based tests for the JFX parser using proptest.
//!
//! These tests verify parser invariants across randomized inputs,
//! catching edge cases that hand-written tests miss.

use justfixit_jfx::*;
use proptest::prelude::*;

/// Strategy that generates a random valid operation name.
fn operation_name_strategy() -> impl Strategy<Value = &'static str> {
  prop::sample::select(ALL_OPERATION_NAMES)
}

/// Strategy for random non-empty arg strings (no quotes or ON_FAIL keywords).
fn safe_arg_strategy() -> impl Strategy<Value = String> {
  "[a-zA-Z0-9_/.-]{1,30}".prop_filter("must not be ON_FAIL keyword", |s| {
    s != "ON_FAIL"
      && s != "RETRY"
      && s != "CONTINUE"
      && s != "ABORT"
      && s != "ROLLBACK"
      && s != "SKIP"
      && !is_known_operation(s)
  })
}

proptest! {
    /// Any valid operation name with random args should parse without panicking.
    /// The parser may return Ok or Err, but it must never panic.
    #[test]
    fn parse_never_panics_with_valid_op_name(
        op_name in operation_name_strategy(),
        arg1 in safe_arg_strategy(),
        arg2 in safe_arg_strategy(),
        arg3 in safe_arg_strategy(),
        num_args in 0usize..=3,
    ) {
        let args_str = match num_args {
            0 => String::new(),
            1 => format!(" {arg1}"),
            2 => format!(" {arg1} {arg2}"),
            _ => format!(" {arg1} {arg2} {arg3}"),
        };
        let input = format!("{op_name}{args_str}");
        // Must not panic — result (Ok or Err) is fine
        let _ = parse_operation(&input);
    }

    /// Round-trip: for operations that parse successfully, formatting the
    /// operation name and re-parsing should produce the same operation name.
    #[test]
    fn parsed_operation_name_is_known(
        op_name in operation_name_strategy(),
        arg in safe_arg_strategy(),
    ) {
        let input = format!("{op_name} {arg}");
        if let Ok(parsed) = parse_operation(&input) {
            let name = parsed.operation.operation_name();
            prop_assert!(is_known_operation(name), "operation name {name} not in registry");
        }
    }

    /// ON_FAIL policy always parses correctly regardless of whitespace.
    #[test]
    fn on_fail_policy_parses_with_whitespace(
        leading_spaces in "[ ]{0,5}",
        trailing_spaces in "[ ]{0,5}",
        policy in prop::sample::select(&["CONTINUE", "ABORT", "ROLLBACK", "SKIP"][..]),
    ) {
        let input = format!("{leading_spaces}RESTART_SERVICE cups ON_FAIL {policy}{trailing_spaces}");
        let result = parse_operation(&input);
        prop_assert!(result.is_ok(), "failed to parse: {input}");
        let parsed = result.unwrap();
        prop_assert!(parsed.on_fail.is_some(), "ON_FAIL not parsed in: {input}");
    }

    /// No input string should cause a panic (fuzzing-lite).
    #[test]
    fn no_input_causes_panic(input in "\\PC{0,200}") {
        // The parser must handle any input without panicking.
        // It may return Ok or Err, both are valid.
        let _ = parse_operation(&input);
    }

    /// ON_FAIL RETRY with random positive integers should parse.
    #[test]
    fn on_fail_retry_with_valid_count(count in 1u32..100) {
        let input = format!("FLUSH_DNS ON_FAIL RETRY {count}");
        let result = parse_operation(&input);
        prop_assert!(result.is_ok(), "failed to parse RETRY {count}");
        let parsed = result.unwrap();
        prop_assert_eq!(
            parsed.on_fail,
            Some(OnFailPolicy::Retry { max_attempts: count })
        );
    }
}
