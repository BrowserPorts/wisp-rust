//! Wisp security/report categorization and emission.
//!
//! The string report codes are stable wire identifiers so existing log
//! aggregators continue to work. Call [`emit_report`] from admit/reject/close
//! paths; it serializes a [`Report`] onto the `wisp_reports` tracing target
//! and hands the same report to the process-wide hook set with
//! [`set_report_hook`], so an embedder sees every report without a second
//! emission path.

#![forbid(unsafe_code)]

mod emit;
mod throttle;
mod types;

#[cfg(test)]
mod tests;

pub use emit::{emit_report, set_report_hook, ReportHook};
pub use types::{
    create_report, ConnectionContext, ProtocolCode, Report, ReportCategory, ReportDefinition,
    ReportErrorType, ReportInput, StreamType, Transport, HOSTNAMES_ENV, MAX_REPORT_ORIGIN_BYTES,
};
