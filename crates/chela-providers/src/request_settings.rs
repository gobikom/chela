//! Reasoning effort and text verbosity of a Responses request (chela#24). Read once per
//! client from the environment, so they do not change in a session (a change breaks the
//! prompt cache).

use std::ffi::OsString;

use serde_json::{json, Value};

use crate::error::ApiError;

const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
const VERBOSITIES: [&str; 3] = ["low", "medium", "high"];
/// These models get `low` for both fields when the env is unset, as Codex CLI does.
const LOW_BY_DEFAULT: [&str; 2] = ["gpt-6.1-", "gpt-6.2-"];

#[derive(Debug, Clone, Copy)]
enum Setting {
    ModelDefault,
    Omit,
    Value(&'static str),
}

impl Setting {
    /// Unset or blank is the model default. The refused value is never repeated.
    fn parse(
        var: &'static str,
        raw: Option<OsString>,
        values: &[&'static str],
        allowed: &'static str,
    ) -> Result<Self, InvalidSetting> {
        let Some(raw) = raw else {
            return Ok(Self::ModelDefault);
        };
        match raw.to_str().map(str::trim) {
            Some("") => Ok(Self::ModelDefault),
            Some("default") => Ok(Self::Omit),
            text => values
                .iter()
                .find(|value| Some(**value) == text)
                .map(|value| Self::Value(value))
                .ok_or(InvalidSetting { var, allowed }),
        }
    }

    fn resolve(self, model: &str) -> Option<&'static str> {
        match self {
            Self::ModelDefault => LOW_BY_DEFAULT
                .iter()
                .any(|prefix| model.starts_with(prefix))
                .then_some("low"),
            Self::Omit => None,
            Self::Value(value) => Some(value),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InvalidSetting {
    var: &'static str,
    allowed: &'static str,
}

impl From<InvalidSetting> for ApiError {
    fn from(InvalidSetting { var, allowed }: InvalidSetting) -> Self {
        Self::InvalidRequestSetting { var, allowed }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestSettings {
    effort: Setting,
    verbosity: Setting,
}

impl RequestSettings {
    pub(crate) fn from_env() -> Result<Self, InvalidSetting> {
        Ok(Self {
            effort: Setting::parse(
                "CHELA_REASONING_EFFORT",
                std::env::var_os("CHELA_REASONING_EFFORT"),
                &EFFORTS,
                "low, medium, high, xhigh, max or default",
            )?,
            verbosity: Setting::parse(
                "CHELA_VERBOSITY",
                std::env::var_os("CHELA_VERBOSITY"),
                &VERBOSITIES,
                "low, medium, high or default",
            )?,
        })
    }

    /// Add the fields to `body`, whose `model` is already the wire id.
    pub(crate) fn apply(self, body: &mut Value) {
        let model = body["model"].as_str().unwrap_or_default().to_owned();
        if let Some(effort) = self.effort.resolve(&model) {
            body["reasoning"] = json!({ "effort": effort });
        }
        if let Some(verbosity) = self.verbosity.resolve(&model) {
            body["text"] = json!({ "verbosity": verbosity });
        }
    }
}
