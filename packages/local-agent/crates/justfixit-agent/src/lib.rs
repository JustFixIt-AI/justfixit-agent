#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![cfg_attr(test, allow(clippy::unwrap_used))]
#![allow(clippy::panic)]
#![allow(clippy::collapsible_if)]
// Suppress pedantic clippy lints — will be fixed incrementally in future passes
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::disallowed_types)]
#![allow(missing_debug_implementations)]
#![allow(clippy::redundant_closure)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(unused_qualifications)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_lossless)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::map_unwrap_or)]
#![allow(clippy::single_match_else)]
#![allow(clippy::manual_let_else)]
#![allow(clippy::items_after_statements)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::return_self_not_must_use)]
#![allow(clippy::unused_self)]
#![allow(clippy::trivially_copy_pass_by_ref)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::similar_names)]
#![allow(clippy::if_not_else)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::case_sensitive_file_extension_comparisons)]
#![allow(clippy::single_char_pattern)]
#![allow(clippy::manual_strip)]
#![allow(clippy::match_wildcard_for_single_variants)]
#![allow(clippy::redundant_else)]
#![allow(clippy::needless_continue)]
#![allow(clippy::needless_collect)]
#![allow(clippy::unnecessary_wraps)]
#![allow(clippy::derive_partial_eq_without_eq)]
#![allow(clippy::implicit_clone)]
#![allow(clippy::format_push_string)]
#![allow(clippy::redundant_clone)]
#![allow(clippy::default_trait_access)]
#![allow(clippy::double_ended_iterator_last)]
#![allow(clippy::or_fun_call)]
#![allow(clippy::incompatible_msrv)]
#![allow(clippy::needless_pass_by_ref_mut)]
#![allow(clippy::unused_async)]
// Same lint for trait impls, new in clippy 1.98; unknown to older toolchains.
#![allow(unknown_lints)]
#![allow(clippy::unused_async_trait_impl)]
#![allow(clippy::wildcard_imports)]
#![allow(unreachable_pub)]
#![allow(clippy::match_bool)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::manual_is_variant_and)]
#![allow(clippy::unnecessary_debug_formatting)]
#![allow(clippy::from_str_radix_10)]
#![allow(clippy::unnecessary_map_or)]
#![allow(clippy::unchecked_time_subtraction)]
#![allow(clippy::significant_drop_tightening)]
#![allow(clippy::float_cmp)]
#![allow(clippy::suboptimal_flops)]
#![allow(clippy::collapsible_str_replace)]
#![allow(clippy::filter_map_next)]
#![allow(clippy::never_loop)]
#![allow(clippy::unnecessary_result_map_or_else)]
#![allow(clippy::borrow_as_ptr)]
#![allow(clippy::ref_as_ptr)]
#![allow(clippy::print_stderr)]
#![allow(clippy::future_not_send)]
#![allow(clippy::new_without_default)]
#![allow(clippy::should_implement_trait)]
#![allow(clippy::format_collect)]
#![allow(clippy::map_entry)]
#![allow(clippy::branches_sharing_code)]
#![allow(clippy::equatable_if_let)]
#![allow(clippy::doc_link_with_quotes)]
#![allow(clippy::too_long_first_doc_paragraph)]
#![allow(clippy::ref_option)]
#![allow(clippy::ignored_unit_patterns)]
#![allow(clippy::missing_fields_in_debug)]
#![allow(clippy::unnecessary_literal_bound)]
#![allow(unused_imports)]
#![allow(rustdoc::unportable_markdown)]
#![allow(clippy::doc_lazy_continuation)]
#![allow(clippy::assertions_on_constants)]
#![allow(clippy::manual_string_new)]
#![allow(clippy::stable_sort_primitive)]
#![allow(clippy::needless_raw_string_hashes)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::unreadable_literal)]
#![allow(clippy::used_underscore_items)]
#![allow(clippy::ignore_without_reason)]
#![allow(clippy::map_clone)]
#![allow(clippy::expect_fun_call)]
#![allow(unused_comparisons)]
#![allow(unused_variables)]
#![allow(dead_code)]
//! justfixit-agent: Reference Local Agent for justfixit.AI
//!
//! This crate implements the local agent that runs on end-user machines.
//! It provides system health monitoring, diagnostics collection, JFX package
//! execution with snapshot/rollback, and secure communication with the
//! justfixit.AI cloud Repair API.

pub mod agent;
pub mod backup;
pub mod cache;
pub mod comms;
pub mod consensus;
pub mod copilot;
pub mod fix;
pub mod hardware;
pub mod jfx;
pub mod llm;
pub mod logging;
pub mod mcp;
#[allow(unsafe_code)] // libc FFI for setrlimit/sysconf — no safe wrapper exists
pub mod memory_protection;
pub mod minecraft;
pub mod models;
pub mod platform;
pub mod privacy;
pub mod routing;
pub mod safety;
pub mod scanner;
pub mod security;
pub mod signatures;
pub mod steam;
pub mod watcher;

pub use justfixit_types::*;
