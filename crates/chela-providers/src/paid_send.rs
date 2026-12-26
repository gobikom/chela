use std::sync::Arc;

use chela_context::paid_budget::{
    actual_micros, estimate_micros, format_usd, BudgetError, Reservation, SendGuard, Settlement,
};
use chela_context::{call_cost_usd, TokenUsage};

use crate::ApiError;

#[derive(Clone)]
pub struct PaidGuard(Arc<dyn SendGuard>);

impl std::fmt::Debug for PaidGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaidGuard")
    }
}

#[derive(Debug)]
pub(crate) struct Hold(PaidGuard, Reservation);

impl PaidGuard {
    pub fn new(ledger: Arc<dyn SendGuard>) -> Self {
        Self(ledger)
    }

    pub(crate) fn refusal(&self, error: BudgetError) -> ApiError {
        ApiError::PaidBudget(error, self.0.path().map(std::path::Path::to_path_buf), None)
    }

    pub(crate) fn reserve(&self, model: &str, bytes: usize, output: u32) -> Result<Hold, ApiError> {
        let estimate = u32::try_from(bytes.saturating_add(256))
            .map_err(|_| BudgetError::InvalidAmount)
            .and_then(|input| estimate_micros(model, self.0.pricing(), input, output))
            .map_err(|err| self.refusal(err))?;
        let reservation = self.0.reserve(estimate).map_err(|err| self.refusal(err))?;
        let notice = reservation.notice();
        for percent in &notice.crossed_percent {
            self.warn(
                "paid_budget_threshold",
                &format!(
                    "[chela] WARNING: paid budget {percent}% used ({} of {}, period {})",
                    format_usd(notice.used),
                    format_usd(notice.cap.into()),
                    notice.period,
                ),
            );
        }
        if notice.would_refuse {
            self.warn(
                "paid_budget_shadow",
                &format!(
                    "[chela] WARNING: paid budget would refuse this call (shadow mode: {} of {}, period {}, call estimate {})",
                    format_usd(notice.used),
                    format_usd(notice.cap.into()),
                    notice.period,
                    format_usd(estimate.into()),
                ),
            );
        }
        Ok(Hold(self.clone(), reservation))
    }

    fn warn(&self, code: &'static str, line: &str) {
        chela_transport::feprintln!("{line}");
        self.0.warning(code, line);
    }
}

impl Hold {
    pub(crate) fn transport_error(self, error: reqwest::Error) -> ApiError {
        // A connect-phase failure has not written the inference request. A
        // disconnect after connecting (including before status) is ambiguous.
        if error.is_connect() && !error.is_timeout() {
            self.settle(Settlement::KnownUnbilled);
        }
        ApiError::Http(error)
    }

    pub(crate) fn settle(self, settlement: Settlement) {
        match self.0 .0.settle(self.1, settlement) {
            Ok(true) => {}
            // chela#1275: settle matches by id and nonce; no live row means the reservation
            // expired (charged at its estimate) or the ledger was replaced.
            Ok(false) => self.0.warn(
                "paid_budget_settle",
                "[chela] paid ledger settlement was a no-op: no live reservation matched (expired, or the ledger was replaced); an expired reservation stays charged at its estimate",
            ),
            Err(err) => self.0.warn(
                "paid_budget_settle",
                &format!("[chela] paid ledger settlement failed: {err}; the reservation stays charged at its estimate until its TTL expires"),
            ),
        }
    }

    pub(crate) fn anthropic(self, requested: &str, served: &str, usage: &crate::types::Usage) {
        self.model_usage(
            requested,
            Some(served),
            TokenUsage {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                cache_creation_input_tokens: usage.cache_creation_input_tokens,
                cache_read_input_tokens: usage.cache_read_input_tokens,
            },
        );
    }

    pub(crate) fn model_usage(self, requested: &str, served: Option<&str>, usage: TokenUsage) {
        let table = self.0 .0.pricing();
        let cost = served
            .filter(|name| !name.trim().is_empty() && *name != "<synthetic>")
            .and_then(|name| {
                let (requested_cost, _) = call_cost_usd(usage, requested, table)?;
                match crate::serving_model(requested, name) {
                    // Exact names and dated snapshots use the requested alias's rates.
                    None => Some(requested_cost),
                    Some(_) => {
                        // Price the raw id, not the display-sanitized name. Compare the
                        // billed cost, including any usage-dependent pricing tiers.
                        let (served_cost, _) = call_cost_usd(usage, name, table)?;
                        (served_cost <= requested_cost).then_some(served_cost)
                    }
                }
            });
        let settlement = cost
            .and_then(|cost| actual_micros(cost).ok())
            .map_or(Settlement::Ambiguous, Settlement::ActualMicros);
        self.settle(settlement);
    }
}

pub(crate) fn http() -> &'static reqwest::Client {
    static HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    HTTP.get_or_init(|| {
        chela_rpc::tls::client_builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(crate::client::READ_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .expect("guarded HTTP client")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::paid_budget::{BudgetLedger, TaskGuard};
    use std::sync::Mutex;

    #[test]
    fn settlement_noop_and_error_emit_structured_warnings() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chela-settle-warning-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("budget.db");
        let codes = Arc::new(Mutex::new(Vec::new()));
        let recorded = codes.clone();
        let task = Arc::new(
            TaskGuard::new(BudgetLedger::new(path.clone(), 100), None, None).with_warning(
                move |code, line| {
                    recorded.lock().unwrap().push((code, line.to_owned()));
                },
            ),
        );
        let hold = Hold(PaidGuard::new(task.clone()), task.reserve(1).unwrap());
        // Recreate the ledger and settle the replacement row with the same id.
        std::fs::remove_file(path).unwrap();
        let replacement = task.reserve(1).unwrap();
        assert!(task.settle(replacement, Settlement::KnownUnbilled).unwrap());
        hold.settle(Settlement::KnownUnbilled);
        let invalid = Hold(PaidGuard::new(task.clone()), task.reserve(1).unwrap());
        invalid.settle(Settlement::ActualMicros(-1));
        std::fs::remove_dir_all(dir).unwrap();
        let seen = codes.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(
            seen[0],
            (
                "paid_budget_settle",
                "[chela] paid ledger settlement was a no-op: no live reservation matched (expired, or the ledger was replaced); an expired reservation stays charged at its estimate".to_owned()
            )
        );
        assert_eq!(
            seen[1],
            (
                "paid_budget_settle",
                "[chela] paid ledger settlement failed: invalid amount; the reservation stays charged at its estimate until its TTL expires".to_owned()
            )
        );
    }
}
