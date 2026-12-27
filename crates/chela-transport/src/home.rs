//! chela#157: the one reader of `CHELA_HOME`. Every path under the chela home (credentials,
//! sessions.db, the content store, prompt overrides) takes the variable from here, so a
//! relative value is refused in one place instead of resolving against the cwd somewhere.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// The variable naming the chela home.
pub const CHELA_HOME_ENV: &str = "CHELA_HOME";

/// `CHELA_HOME` is set but not absolute. The message never echoes the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelativeChelaHome;

impl fmt::Display for RelativeChelaHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "CHELA_HOME is not an absolute path; refusing to use it as the credential \
             directory (a relative path would sit inside the model-visible workspace)",
        )
    }
}

impl std::error::Error for RelativeChelaHome {}

/// The operator's explicit chela home: `Ok(None)` when `CHELA_HOME` is unset or empty (the
/// caller applies its own default), `Err` when it is set but relative.
///
/// # Errors
/// [`RelativeChelaHome`] for a set, non-empty, non-absolute value.
pub fn explicit_chela_home() -> Result<Option<PathBuf>, RelativeChelaHome> {
    explicit_home_from(std::env::var_os(CHELA_HOME_ENV))
}

/// [`explicit_chela_home`] over a given value (the env read kept out, for tests).
fn explicit_home_from(value: Option<OsString>) -> Result<Option<PathBuf>, RelativeChelaHome> {
    match value.filter(|value| !value.is_empty()).map(PathBuf::from) {
        Some(path) if path.is_absolute() => Ok(Some(path)),
        Some(_) => Err(RelativeChelaHome),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_is_kept_empty_is_unset_relative_is_refused() {
        let from = |v: Option<&str>| explicit_home_from(v.map(OsString::from));
        assert_eq!(from(Some("/h")), Ok(Some(PathBuf::from("/h"))));
        assert_eq!(from(None), Ok(None));
        assert_eq!(from(Some("")), Ok(None));
        for relative in [".", "rel", "./x", "../x", " /x"] {
            assert_eq!(from(Some(relative)), Err(RelativeChelaHome), "{relative}");
        }
        let text = RelativeChelaHome.to_string();
        assert!(
            text.starts_with("CHELA_HOME is not an absolute path"),
            "{text}"
        );
    }

    /// Security-tier robustness: no input panics, on a 256 KiB stack, over deep, short and
    /// random UTF-8 values. Absolute exactly when it starts with `/` (unix).
    #[cfg(unix)]
    #[test]
    fn no_value_panics_on_a_small_stack() {
        let run = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let mut inputs: Vec<String> = ["", "/", "a", "é", "\u{0}", "/\u{0}"]
                    .map(String::from)
                    .to_vec();
                inputs.push("../".repeat(50_000));
                inputs.push("/a".repeat(50_000));
                let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
                for _ in 0..2_000 {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let len = usize::try_from(seed % 40).unwrap_or(0);
                    let value: String = (0..len)
                        .map(|_| {
                            seed ^= seed << 13;
                            seed ^= seed >> 7;
                            seed ^= seed << 17;
                            let code = u32::try_from(seed % 0x11_0000).unwrap_or(0);
                            char::from_u32(code).unwrap_or('/')
                        })
                        .collect();
                    inputs.push(value);
                }
                for value in inputs {
                    let got = explicit_home_from(Some(OsString::from(&value)));
                    let want = match value.as_str() {
                        "" => Ok(None),
                        v if v.starts_with('/') => Ok(Some(PathBuf::from(v))),
                        _ => Err(RelativeChelaHome),
                    };
                    assert_eq!(got, want, "{value:?}");
                }
            });
        run.unwrap().join().expect("no panic");
    }
}
