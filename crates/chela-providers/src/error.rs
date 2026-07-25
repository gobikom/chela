use std::env::VarError;
use std::fmt::{Display, Formatter};
use std::time::Duration;

/// Why an auth env var could not be read.
///
/// Deliberately carries **no value**. `std::env::VarError::NotUnicode` holds the raw
/// `OsString`, and both its `Display` and its `Debug` include it — so storing the
/// `VarError` leaked the API key or auth token verbatim whenever that variable held
/// non-UTF-8 bytes (PR #20 review R2-L1). F8 redacted the token-bearing types; this closes
/// the same leak on the error path. Not storing the value is stronger than formatting
/// around it: there is nothing left to print by accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvVarProblem {
    NotPresent,
    NotUnicode,
}

impl Display for EnvVarProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPresent => write!(f, "not set"),
            // The value is never echoed — see the type doc.
            Self::NotUnicode => write!(f, "set but not valid unicode (value withheld)"),
        }
    }
}

#[derive(Debug)]
pub enum ApiError {
    MissingApiKey,
    ExpiredOAuthToken,
    Auth(String),
    InvalidApiKeyEnv(EnvVarProblem),
    Http(reqwest::Error),
    Io(std::io::Error),
    Json(serde_json::Error),
    Api {
        status: reqwest::StatusCode,
        error_type: Option<String>,
        message: Option<String>,
        body: String,
        retryable: bool,
    },
    RetriesExhausted {
        attempts: u32,
        last_error: Box<ApiError>,
    },
    InvalidSseFrame(&'static str),
    BackoffOverflow {
        attempt: u32,
        base_delay: Duration,
    },
}

impl ApiError {
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => error.is_connect() || error.is_timeout() || error.is_request(),
            Self::Api { retryable, .. } => *retryable,
            Self::RetriesExhausted { last_error, .. } => last_error.is_retryable(),
            Self::MissingApiKey
            | Self::ExpiredOAuthToken
            | Self::Auth(_)
            | Self::InvalidApiKeyEnv(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::InvalidSseFrame(_)
            | Self::BackoffOverflow { .. } => false,
        }
    }
}

impl Display for ApiError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingApiKey => {
                write!(
                    f,
                    "ANTHROPIC_AUTH_TOKEN or ANTHROPIC_API_KEY is not set; export one before calling the Anthropic API"
                )
            }
            Self::ExpiredOAuthToken => {
                write!(
                    f,
                    "saved OAuth token is expired and no refresh token is available"
                )
            }
            Self::Auth(message) => write!(f, "auth error: {message}"),
            Self::InvalidApiKeyEnv(error) => {
                write!(
                    f,
                    "failed to read ANTHROPIC_AUTH_TOKEN / ANTHROPIC_API_KEY: {error}"
                )
            }
            Self::Http(error) => write!(f, "http error: {error}"),
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::Json(error) => write!(f, "json error: {error}"),
            Self::Api {
                status,
                error_type,
                message,
                body,
                ..
            } => match (error_type, message) {
                (Some(error_type), Some(message)) => {
                    write!(
                        f,
                        "anthropic api returned {status} ({error_type}): {message}"
                    )
                }
                _ => write!(f, "anthropic api returned {status}: {body}"),
            },
            Self::RetriesExhausted {
                attempts,
                last_error,
            } => write!(
                f,
                "anthropic api failed after {attempts} attempts: {last_error}"
            ),
            Self::InvalidSseFrame(message) => write!(f, "invalid sse frame: {message}"),
            Self::BackoffOverflow {
                attempt,
                base_delay,
            } => write!(
                f,
                "retry backoff overflowed on attempt {attempt} with base delay {base_delay:?}"
            ),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<reqwest::Error> for ApiError {
    fn from(value: reqwest::Error) -> Self {
        Self::Http(value)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<VarError> for ApiError {
    fn from(value: VarError) -> Self {
        // Discard the payload here, at the boundary, so no caller can reach it.
        Self::InvalidApiKeyEnv(match value {
            VarError::NotPresent => EnvVarProblem::NotPresent,
            VarError::NotUnicode(_) => EnvVarProblem::NotUnicode,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiError, EnvVarProblem};
    use std::env::VarError;
    use std::ffi::OsString;

    #[test]
    fn non_unicode_env_value_is_never_echoed() {
        // Regression for PR #20 review R2-L1: VarError::NotUnicode carries the raw value
        // and both its Display and Debug print it, so a token with non-UTF-8 bytes leaked
        // through the error path.
        const SECRET: &str = "sk-ant-SUPERSECRET-do-not-print";
        let error = ApiError::from(VarError::NotUnicode(OsString::from(SECRET)));

        let displayed = error.to_string();
        let debugged = format!("{error:?}");

        assert!(!displayed.contains(SECRET), "leaked via Display: {displayed}");
        assert!(!debugged.contains(SECRET), "leaked via Debug: {debugged}");
        assert!(displayed.contains("value withheld"), "{displayed}");
        assert!(matches!(
            error,
            ApiError::InvalidApiKeyEnv(EnvVarProblem::NotUnicode)
        ));
    }

    #[test]
    fn missing_env_var_still_reports_usefully() {
        let error = ApiError::from(VarError::NotPresent);
        assert!(error.to_string().contains("not set"), "{error}");
    }
}
