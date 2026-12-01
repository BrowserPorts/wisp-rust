use crate::throttle::admit_report;
use crate::types::{
    create_report_with_hash, resolve_ip_hash, Report, ReportErrorType, ReportInput,
};
use std::sync::{Arc, PoisonError, RwLock};

/// Receives every report [`emit_report`] produces. Runs inline on the
/// connection path, so it must return quickly and never block.
pub type ReportHook = dyn Fn(&Report) + Send + Sync;

static REPORT_HOOK: RwLock<Option<Arc<ReportHook>>> = RwLock::new(None);

/// Install the report hook, replacing any earlier one; `None` removes it.
pub fn set_report_hook(hook: Option<Arc<ReportHook>>) {
    *REPORT_HOOK.write().unwrap_or_else(PoisonError::into_inner) = hook;
}

/// Build a report and emit it on the `wisp_reports` tracing target as JSON,
/// then pass it to the hook from [`set_report_hook`]. Skips all work when
/// neither the tracing target nor a hook is active, and skips JSON
/// serialization when tracing is disabled.
pub fn emit_report(error_type: ReportErrorType, mut input: ReportInput) {
    let trace_on = tracing::enabled!(target: "wisp_reports", tracing::Level::INFO);
    // Clone the Arc out so the hook runs without the lock held; a hook that
    // calls set_report_hook cannot deadlock against itself.
    let hook = REPORT_HOOK
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if !trace_on && hook.is_none() {
        return;
    }

    let ip_hash = resolve_ip_hash(&mut input);
    if !admit_report(ip_hash.as_deref(), error_type) {
        return;
    }

    let report = create_report_with_hash(error_type, input, ip_hash);
    if trace_on {
        match serde_json::to_string(&report) {
            Ok(json) => {
                tracing::info!(
                    target: "wisp_reports",
                    report_code = report.report_code,
                    category = ?report.category,
                    report = %json,
                    "wisp report"
                );
            }
            Err(error) => {
                tracing::warn!(
                    target: "wisp_reports",
                    report_code = report.report_code,
                    error = %error,
                    "failed to serialize wisp report"
                );
            }
        }
    }
    if let Some(hook) = hook {
        hook(&report);
    }
}
