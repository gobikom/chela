//! `Credential` — a secret the formatting machinery cannot print (chela#42).
//!
//! PR #41 added `expect_auth_error`, which discards a credential payload instead of rendering
//! it. That works, and it is opt-in: nothing requires a test to route through it and no gate
//! detects a bypass. The four ways to reintroduce the leak all compile with no bound added
//! anywhere. This type is what makes them harmless instead of forbidden.
//!
//! # WHAT THIS DOES NOT COVER — read before treating redaction as done here
//!
//! chela#42's issue body asserts that "every other credential-bearing type in
//! `chela-providers` already does this" and that `read_api_key` "is the one place that opts out
//! of the crate's own discipline". **PR #77's own security review falsified that**, and the
//! claim is corrected here rather than repeated, because a PR that ships a completeness claim
//! its review disproved is the defect this crate keeps finding.
//!
//! `OAuthTokenSet`, `PkceCodePair`, `OAuthTokenExchangeRequest` and `OAuthRefreshRequest` do
//! have hand-written redacted `Debug` impls (PR #20 review F8) — and `pub` bare `String`
//! fields. So they protect the CONTAINER and not the contents: `assert_eq!(t.access_token, x)`
//! renders the secret with no bound added anywhere, which is leak pattern 3 verbatim, on the
//! type that actually carries the credential between the store and `AuthSource`. `read_api_key`
//! was never the one place that opted out; it was the one place anyone had looked.
//!
//! Worse, `oauth::OAuthTokenSet` derives `Serialize`, and `chela_context::render_tool_output`
//! is generic over `T: Serialize` and terminates on stdout. **That is a rendering path with no
//! `Debug` in it at all**, so neither this type nor the scanner below can see it — both treat
//! `Debug` as the rendering path.
//!
//! Tracked as **chela#79**, ruled out of #42's scope by devlead-claude because it needs its own
//! design (a hand-written `Serialize` for `StoredOAuthCredentials` is a decision about the
//! on-disk format) and its own falsifiers on the serialization path.
//!
//! **chela#79 has landed.** The paragraphs above are kept as written — they are the record of
//! what PR #77's review found and why it was ruled out of that PR's scope, not a live status
//! report — but the gap they describe is closed: `oauth::OAuthTokenSet`, `PkceCodePair`,
//! `OAuthTokenExchangeRequest` and `OAuthRefreshRequest` no longer have bare `String` credential
//! fields, and `OAuthTokenSet` no longer derives `Serialize`/`Deserialize` at all — removing the
//! derive turns "reaches `render_tool_output`" from a lint's blind spot into a compile error,
//! which is the guarantee tier this module's own "What is a guarantee here" section below
//! distinguishes from a lint. `StoredOAuthCredentials` (private, `oauth.rs`) is the sole
//! remaining `Serialize`/`Deserialize` type in that pair, by design: it is the on-disk shape,
//! its bare `String` fields are the recorded exception, and it cannot reach
//! `render_tool_output` from outside `chela-providers` because it is private. See
//! `oauth::tests::oauth_credential_types_cannot_satisfy_render_tool_outputs_serialize_bound`
//! for the enforcement (a trait-absence probe against `Serialize`, the same mechanism this
//! file uses below for `Display`/`AsRef<str>`/`Deref<str>`/`Into<String>` — chosen over a
//! `compile_fail` doctest for the reason the "round 1" entry in PATCHES.md gives) and
//! `oauth::tests::stored_oauth_credentials_shape_is_unchanged_by_the_credential_newtype` for
//! the on-disk format decision (unchanged).
//!
//! **What #79 does NOT cover, found by its own review (round 1) rather than left silent.**
//! `client::OAuthTokenSet` — a SECOND, unrelated type with the identical name, defined in
//! `client.rs`, deserialized from the token-exchange/refresh HTTP response — has the same
//! bare-`String` `access_token`/`refresh_token` shape #79 closed on its `oauth.rs` namesake,
//! and `resolve_saved_oauth_token` (which returns it) is `pub`-exported at the crate root. It
//! only derives `Deserialize`, never `Serialize`, so it is not literally #79's `render_
//! tool_output` mechanism — but `render_tool_output(&token.access_token)` (a bare `String`)
//! compiles today. Ruled to its own issue, **chela#91**, for the same reason #79 was ruled out
//! of #42: it needs a wire-format decision (a private DTO, or `Credential` growing a
//! `Deserialize` impl), not a scope-expansion of a PR whose review was measuring something
//! else. `oauth::OAuthCallbackParams::code` (the raw authorization code) is the same shape and
//! folded into #91 rather than opened a third time.
//!
//! ## A wrapper around a `Credential` is not covered by the type
//!
//! ```ignore
//! struct LoggableAuth(Credential);
//! impl std::fmt::Display for LoggableAuth {
//!     fn fmt(&self, f: &mut Formatter<'_>) -> Result { write!(f, "{}", self.0.expose_secret()) }
//! }
//! ```
//!
//! That compiles and renders the real secret. Round 3 wrote it and watched every mechanism
//! here stay green: the trait probes only instantiate `Credential` and its references, and the
//! source scanner only sees named fields under a derived `Debug`. Named here in the same voice
//! as #79, because an unstated limit reads as coverage.
//!
//! What CAN catch it is `known_expose_secret_call_sites_are_pinned`: such a wrapper must call
//! `expose_secret` to reach the bytes, the field being private with no second accessor, so it
//! changes a pinned count and has to be justified in the diff. A visibility mechanism, not a
//! prohibition — and one a macro defeats outright.
//!
//! ## What is a guarantee here, and what is a lint
//!
//! Stated up front because this module contains both and they are not the same strength:
//!
//! - **Guarantee (compiler-checked).** The private field, the hand-written `Debug`, the single
//!   audited accessor, and the trait-absence probes. rustc is the oracle, so there is no
//!   grammar left for anyone to re-derive. This is what closes the four leak patterns chela#42
//!   was filed for.
//! - **Lint (best-effort, known-incomplete).** The source scan and the call-site pin in this
//!   module's tests. Five review rounds produced five more bypasses; round 5 alone found four
//!   with no contrivance. Their green means *the careless case is absent*, not *no credential
//!   field is renderable*. The full gap list is at the head of the lint itself.
//!
//! The sound version of what the lint gropes at is a POSITIVE, enumerable claim — *every
//! credential-bearing field in this crate is typed `Credential`* — which a reviewer can check
//! against a short list. chela#79 is the work that shortens it.

use crate::login::constant_time_eq;

/// A credential value — an API key or a bearer token — that no formatting path renders.
///
/// The doctests below document the shapes. They do **not** enforce them — a `compile_fail`
/// block passes for ANY compilation failure, and rustdoc has no expected-diagnostic matching on
/// stable, so a typo satisfies one just as well as an absent trait does (verified: a block
/// marked `compile_fail,E0277` is accepted when the snippet fails with E0599 instead). The
/// enforcement is `credential_implements_none_of_the_traits_that_would_re_open_rendering` in
/// this module's tests, which answers the question at compile time and asserts on a runtime
/// bool that can be, and has been, made red.
///
/// `Debug` is the only formatting path this type has, and it is hand-written:
/// ```
/// use chela_providers::Credential;
/// let key = Credential::new("sk-ant-secret");
/// assert_eq!(format!("{key:?}"), "Credential([REDACTED])");
/// ```
///
/// Rendering through `Display` does not compile. That is the safe outcome rather than an
/// inconvenience: the helper that would print the bytes cannot be written at all, so there is
/// nothing for a future author to be reminded not to call.
/// ```compile_fail
/// use chela_providers::Credential;
/// fn render<T: std::fmt::Display>(value: T) -> String { value.to_string() }
/// let _ = render(Credential::new("sk-ant-secret"));
/// ```
/// The same helper over a `String` compiles and prints. That shows the harness works; it does
/// NOT show the block above failed for the stated reason, which is a different claim and was
/// the one originally made here:
/// ```
/// fn render<T: std::fmt::Display>(value: T) -> String { value.to_string() }
/// assert_eq!(render(String::from("plain")), "plain");
/// ```
///
/// `Deref<Target = str>` is absent for the same reason — it would hand `Display` back through
/// coercion:
/// ```compile_fail
/// use chela_providers::Credential;
/// let key = Credential::new("sk-ant-secret");
/// let borrowed: &str = &key;
/// ```
/// `AsRef<str>` gets its OWN block rather than riding on that one: deref coercion does not
/// exercise `AsRef`, so a future `impl AsRef<str> for Credential` would have left every
/// doctest here passing while opening every `S: AsRef<str>` sink to a credential.
/// ```compile_fail
/// use chela_providers::Credential;
/// fn take_str<S: AsRef<str>>(value: S) -> String { value.as_ref().to_string() }
/// let _ = take_str(Credential::new("sk-ant-secret"));
/// ```
/// and so is `From<Credential> for String`, which would launder the value into a printable one:
/// ```compile_fail
/// use chela_providers::Credential;
/// let _: String = String::from(Credential::new("sk-ant-secret"));
/// ```
///
/// `PartialEq`/`Eq` ARE implemented, deliberately. `assert_eq!(got, expected)` renders both
/// sides through `Debug` on failure, which is leak pattern 3 — but the fix for it is to keep
/// the comparison COMPILING and make the rendering redacted. A type that makes the assertion
/// impossible gets deleted by the next author who needs their assertion back, and the property
/// goes with it. Comparison is constant-time (`login::constant_time_eq`), which is not the
/// point of chela#42 but is free here.
#[derive(Clone)]
pub struct Credential(String);

impl Credential {
    /// Wrap a value that is a credential. Construction is unrestricted on purpose: the hazard
    /// this type addresses is a credential coming back OUT as something printable.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// THE audited exposure boundary — the only way to read the bytes back.
    ///
    /// One grep-able name is the mechanism. `grep -rn expose_secret crates/` enumerates every
    /// place a credential leaves the type, and that list is meant to stay short: today it is
    /// header construction in `AuthSource::apply` plus the tests that assert redaction. Adding
    /// a call here is a visible line in a diff; scattered `.0` access would not be, which is
    /// why the field stays private and no second accessor exists.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// chela#882: a non-reversible fingerprint of this credential, used ONLY
    /// to key the in-process per-provider-key concurrency cap and (chela#927)
    /// to compare a credential before and after a reload — never
    /// printed, logged, or sent anywhere. `sha256(value)`, truncated to the
    /// first 8 bytes (16 hex characters, the plan's `sha256(key)[..16]`):
    /// enough to distinguish keys in practice, cheap as a map key. Lives
    /// here, inside the credential's own module — the one place already
    /// trusted to see the raw bytes — so no new call site is added to
    /// `expose_secret`'s short, grep-able list.
    #[must_use]
    pub fn concurrency_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(self.0.as_bytes());
        digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
    }
}

/// Hand-written, never derived. Matches the existing style of `AuthSource` / `OAuthTokenSet`:
/// name the shape, withhold the value.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credential([REDACTED])")
    }
}

impl PartialEq for Credential {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for Credential {}

#[cfg(test)]
mod tests {
    use super::Credential;

    const SECRET: &str = "sk-ant-oat01-SECRET-MUST-NOT-BE-PRINTED-4a91c3";

    #[test]
    fn debug_renders_redacted_and_never_the_value() {
        let credential = Credential::new(SECRET);
        let rendered = format!("{credential:?}");
        assert!(!rendered.contains(SECRET), "credential leaked: {rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[test]
    fn debug_stays_redacted_inside_containers() {
        // Derived `Debug` on a wrapper delegates to this impl, so nesting is where a derive
        // would silently be fine. Asserted rather than assumed.
        let credential = Credential::new(SECRET);
        for rendered in [
            format!("{:?}", Some(&credential)),
            format!("{:?}", vec![credential.clone()]),
            format!("{:?}", Ok::<_, ()>(&credential)),
            format!("{:?}", (&credential, 7)),
        ] {
            assert!(!rendered.contains(SECRET), "credential leaked: {rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
    }

    #[test]
    fn equality_compares_the_value() {
        assert_eq!(Credential::new(SECRET), Credential::new(SECRET));
        assert_ne!(Credential::new(SECRET), Credential::new("other"));
        // Length difference must not be an early `true` — the constant-time helper returns
        // false for unequal lengths, and a wrapper that dropped that check would compare only
        // the shared prefix.
        assert_ne!(Credential::new("aaaa"), Credential::new("aaaaa"));
        assert_ne!(Credential::new(""), Credential::new("a"));
    }

    #[test]
    fn a_failing_equality_assertion_prints_redacted_not_the_credential() {
        // LEAK PATTERN 3, at the level of the type itself: `assert_eq!` renders BOTH sides
        // through `Debug` on mismatch. The point is that this still compiles.
        //
        // The lock is `capture_panic_message`'s documented precondition — it mutates the
        // process-global panic hook, and this call site was the one that did not hold it.
        let _guard = crate::test_env_lock();
        let message = crate::capture_panic_message(|| {
            assert_eq!(Credential::new(SECRET), Credential::new("expected-other"));
        });
        assert!(!message.contains(SECRET), "left side leaked: {message}");
        assert!(
            !message.contains("expected-other"),
            "right side leaked: {message}"
        );
        assert!(message.contains("[REDACTED]"), "{message}");
    }

    // ---------------------------------------------------------------------------------------
    // TRAIT-ABSENCE PROBES — the load-bearing check for the traits that must NOT exist.
    //
    // The `compile_fail` doctests above document the shapes, but they cannot ENFORCE them.
    // rustdoc has no expected-diagnostic matching on stable: I verified that a block marked
    // `compile_fail,E0277` is satisfied by a snippet failing with E0599 instead, and round 1
    // proved the practical version by putting a typo in the `Display` block and watching it
    // pass. A `compile_fail` test passes for ANY compilation failure, so a typo tests nothing
    // — and the positive control over `String` only shows the harness works, which is a
    // different claim from "this failed for the reason stated".
    //
    // These probes answer the actual question at compile time and return a runtime bool, so it
    // can be asserted, controlled and falsified. Mechanism: the inherent method exists only
    // when its impl's bound holds; when it does not, the impl simply does not apply, method
    // resolution autorefs, and the trait's default is found instead.
    // ---------------------------------------------------------------------------------------

    struct Probe<T>(std::marker::PhantomData<T>);

    impl<T> Probe<T> {
        fn new() -> Self {
            Self(std::marker::PhantomData)
        }
    }

    impl<T: std::fmt::Display> Probe<T> {
        fn is_display(&self) -> bool {
            true
        }
    }
    trait NotDisplay {
        fn is_display(&self) -> bool {
            false
        }
    }
    impl<T> NotDisplay for &Probe<T> {}

    impl<T: AsRef<str>> Probe<T> {
        fn is_as_ref_str(&self) -> bool {
            true
        }
    }
    trait NotAsRefStr {
        fn is_as_ref_str(&self) -> bool {
            false
        }
    }
    impl<T> NotAsRefStr for &Probe<T> {}

    impl<T: std::ops::Deref<Target = str>> Probe<T> {
        fn is_deref_str(&self) -> bool {
            true
        }
    }
    trait NotDerefStr {
        fn is_deref_str(&self) -> bool {
            false
        }
    }
    impl<T> NotDerefStr for &Probe<T> {}

    impl<T: Into<String>> Probe<T> {
        fn is_into_string(&self) -> bool {
            true
        }
    }
    trait NotIntoString {
        fn is_into_string(&self) -> bool {
            false
        }
    }
    impl<T> NotIntoString for &Probe<T> {}

    // Must expand at the call site with a CONCRETE type. A generic `fn probe<T>()` is
    // type-checked once at its definition, where nothing is known about `T`, so it answers
    // "false" for everything — including `String`. Caught by the control below, which is why
    // the control is there.
    macro_rules! probe {
        ($method:ident, $t:ty) => {{
            (&Probe::<$t>::new()).$method()
        }};
    }

    #[test]
    fn credential_implements_none_of_the_traits_that_would_re_open_rendering() {
        // CONTROL FIRST. `String` has all four, so a probe that answered "false" for
        // everything — the failure mode that makes the assertions below vacuous — fails here.
        assert!(probe!(is_display, String), "control: String is Display");
        assert!(
            probe!(is_as_ref_str, String),
            "control: String is AsRef<str>"
        );
        assert!(
            probe!(is_deref_str, String),
            "control: String is Deref<Target = str>"
        );
        assert!(
            probe!(is_into_string, String),
            "control: String is Into<String>"
        );

        // Reference controls, pinned as an exact matrix rather than "all true": `&String` is
        // NOT `Deref<Target = str>` (it derefs to `String`), and `&&String` is not
        // `Into<String>` either. Asserting the true and the false cases means a probe that
        // collapsed to a constant fails here whichever constant it collapsed to.
        assert!(probe!(is_display, &String), "control: &String is Display");
        assert!(
            probe!(is_as_ref_str, &String),
            "control: &String is AsRef<str>"
        );
        assert!(
            !probe!(is_deref_str, &String),
            "control: &String derefs to String, not str"
        );
        assert!(probe!(is_display, &&String), "control: &&String is Display");
        assert!(
            probe!(is_as_ref_str, &&String),
            "control: &&String is AsRef<str>"
        );
        assert!(
            !probe!(is_into_string, &&String),
            "control: &&String is not Into<String>"
        );
        assert!(probe!(is_deref_str, &str), "control: &str derefs to str");

        // The property. Each of these would hand rendering back through a coercion or a
        // conversion, bypassing `expose_secret` and the one-grep-able-name discipline.
        assert!(
            !probe!(is_display, Credential),
            "Credential must not implement Display — `{{credential}}` would print the secret"
        );
        assert!(
            !probe!(is_as_ref_str, Credential),
            "Credential must not implement AsRef<str> — any `S: AsRef<str>` sink would take it"
        );
        assert!(
            !probe!(is_deref_str, Credential),
            "Credential must not implement Deref<Target = str> — `&credential` would coerce"
        );
        assert!(
            !probe!(is_into_string, Credential),
            "Credential must not implement Into<String> — it would launder into a printable"
        );

        // THE REFERENCE TYPES, because round 2 showed the value-level probes are not enough.
        //
        // `impl Display for &Credential` and `impl AsRef<str> for &Credential` both COMPILE:
        // std's blanket `impl<T: Display> Display for &T` only fires when `T` itself is
        // `Display`, and `Credential` is not, so there is no coherence conflict. Round 2 wrote
        // both, proved `format!("{}", &credential)` and a generic `S: AsRef<str>` sink each
        // returned the secret, and watched this test stay green — it only ever instantiated
        // `Probe<Credential>`. Reference-type impls are an ordinary pattern for a
        // cheap-to-borrow type, so this is a plausible future edit, not a contrived one.
        for (label, display, as_ref, deref, into) in [
            (
                "&Credential",
                probe!(is_display, &Credential),
                probe!(is_as_ref_str, &Credential),
                probe!(is_deref_str, &Credential),
                probe!(is_into_string, &Credential),
            ),
            (
                "&&Credential",
                probe!(is_display, &&Credential),
                probe!(is_as_ref_str, &&Credential),
                probe!(is_deref_str, &&Credential),
                probe!(is_into_string, &&Credential),
            ),
        ] {
            assert!(!display, "{label} must not implement Display");
            assert!(!as_ref, "{label} must not implement AsRef<str>");
            assert!(!deref, "{label} must not implement Deref<Target = str>");
            assert!(!into, "{label} must not implement Into<String>");
        }
    }

    #[test]
    fn expose_secret_returns_the_value() {
        // The exposure boundary must actually work, or every caller of it is broken in a way
        // no redaction test would notice.
        assert_eq!(Credential::new(SECRET).expose_secret(), SECRET);
    }

    // ---------------------------------------------------------------------------------------
    // A BEST-EFFORT LINT. NOT A COVERAGE GUARANTEE. (chela#42, reframed after round 5.)
    //
    // READ THIS FIRST: the source scan below CANNOT be complete, and the reason is structural
    // rather than a bug waiting to be fixed. It is a hand-rolled lexer and state machine, and
    // it is being asked to support a NEGATIVE claim — "no bare credential field exists
    // anywhere" — over Rust's grammar. Rust has more shapes than any finite number of review
    // rounds will enumerate. Five rounds bought five more spellings; round 5 alone produced
    // four complete bypasses, none of which needed contrivance.
    //
    // What its green result means: THE CARELESS CASE IS ABSENT. That is true and worth having.
    // It does not mean no credential field is renderable.
    //
    // KNOWN BLIND SHAPES, enumerated because silence reads as coverage:
    //
    //   1. macro dispatch — `macro_rules! call_it { ($o:expr, $m:ident) => { $o.$m() } }` then
    //      `call_it!(cred, expose_secret)`. Invisible from the FIRST invocation; a textual pass
    //      cannot see through macro expansion. OPEN, and unfixable by this approach.
    //   2. `Serialize` as a rendering path. Only `Debug` is treated as one, so a type deriving
    //      `Serialize` over a bare credential-shaped field is reported clean by THIS scanner
    //      regardless of what it reaches. CLOSED for the specific instance chela#79 was filed
    //      for — `oauth::OAuthTokenSet`, `PkceCodePair`, `OAuthTokenExchangeRequest`,
    //      `OAuthRefreshRequest` — but not by teaching this lexer about `Serialize`. Those four
    //      types no longer have bare `String` credential fields, and `OAuthTokenSet` no longer
    //      derives `Serialize` at all, which is a sibling GUARANTEE
    //      (`oauth::tests::oauth_credential_types_cannot_satisfy_render_tool_outputs_serialize_bound`,
    //      a trait-absence probe, same tier as the ones below) rather than an extension of this
    //      LINT. The general shape stays OPEN: nothing here would catch a NEW type elsewhere in
    //      this crate that derives `Serialize` over a bare credential-shaped field tomorrow.
    //   3. tuple fields. `ApiKey(String)` has no field NAME to match. OPEN by construction;
    //      the four `AuthSource` variants of that shape hold `Credential` and are covered by
    //      value-level tests instead.
    //   4. type aliases. `type Bytes = String;` then `api_key: Bytes` matches textually on the
    //      declared type and passes. OPEN.
    //   5. downstream consumers. The walk covers this workspace; a crate that depends on the
    //      published `chela-providers` is outside it. OPEN by construction.
    //   6. `where` clauses on their own line, wrapped generic lists, enums with `where`
    //      clauses, and const-generic block defaults — including a default whose block contains
    //      a statement. CLOSED — listed because each was a complete miss until round 5, and
    //      because `where`-on-its-own-line is what rustfmt emits for any bounded generic
    //      struct, so it was the likeliest to matter. The statement-carrying variant was found
    //      by the targeted re-review AFTER this entry first claimed the shape closed; a gap
    //      list that over-claims is the same defect as one that stays silent, in the other
    //      direction.
    //
    // WHERE THE SOUND PROPERTY LIVES, so the next person does not harden the lexer again:
    //
    //   - Compiler-checked: `Credential` has a private field, a hand-written `Debug`, and one
    //     audited accessor, and `credential_implements_none_of_the_traits_that_would_re_open_
    //     rendering` proves the absence of `Display`/`AsRef<str>`/`Deref<str>`/`Into<String>`.
    //     The oracle there is rustc, so there is no grammar left for us to re-derive. That part
    //     converged immediately and has not been touched since.
    //   - Human-checkable: the honest version of this scan is the POSITIVE, ENUMERABLE claim
    //     "every credential-bearing field in this crate is typed `Credential`" — a short list a
    //     reviewer can read in full. chela#79 is the work that shortens that list. Reach for
    //     that, not for a bigger lexer.
    //
    // The lint remains because it does catch the careless case, and because a `#[derive(Debug)]`
    // added to a credential type by someone who has never read this file is exactly the careless
    // case. It is kept under a name that says so.
    // ---------------------------------------------------------------------------------------

    /// Field names that carry a secret. Matched EXACTLY, not as substrings: `input_tokens` on
    /// `types::Usage` contains "token" and is not a credential.
    ///
    /// SCOPE: a fixed list is a fixed list. A field named `jwt`, `passphrase` or `private_key`
    /// is not on it and would not be caught. Named rather than quietly accepted, because the
    /// gap between what a check tests and what a reader assumes it tests is this repo's
    /// recurring finding.
    const CREDENTIAL_FIELDS: &[&str] = &[
        "api_key",
        "auth_token",
        "bearer_token",
        "access_token",
        "refresh_token",
        "token",
        "client_secret",
        "secret",
        "code_verifier",
        "verifier",
        "password",
        "credential",
    ];

    /// A known offender, appended to every real file to prove the scan can still SEE one at
    /// the point it finishes reading that file.
    const CANARY: &str =
        "\n#[derive(Debug)]\nstruct ScannerCanary {\n    access_token: String,\n}\n";
    const CANARY_FINDING: &str = "access_token:String";

    struct Scan {
        findings: Vec<String>,
        debug_items: usize,
    }

    /// Every `.rs` file that compiles into this crate, walked RECURSIVELY.
    ///
    /// `read_dir` does not recurse, and both file-scanning tests used it directly. No crate in
    /// this workspace has a subdirectory under `src/` today, so nothing was being missed — but
    /// the day someone writes `src/oauth/mod.rs`, a credential type in it would be invisible to
    /// both gates while `scripts/loc-gate.sh`, which uses `find -L`, would still count it. A
    /// gate whose reach silently differs from the budget gate's is the "unstated limit reads as
    /// coverage" shape this module keeps finding, so it is closed rather than written down.
    fn crate_source_files() -> Vec<std::path::PathBuf> {
        source_files_under(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))
    }

    /// Every `.rs` file under the WORKSPACE ROOT, not just under `crates/`.
    ///
    /// The credential type is `pub`, so a call site in `chela-tools` is as real as one here
    /// (round 4), and so is one in a workspace member that does not live under `crates/` at
    /// all — an `xtask/`, a `fuzz/`, a new service crate. Round 5 added exactly that and the
    /// `crates/`-scoped walk was permanently blind to it.
    ///
    /// This is the one round-5 finding worth FIXING rather than documenting: it removes a
    /// category (where code can live) rather than one more spelling of a declaration.
    fn workspace_source_files() -> Vec<std::path::PathBuf> {
        source_files_under(workspace_root())
    }

    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root is two levels above a crate under crates/")
            .to_path_buf()
    }

    fn source_files_under(root: std::path::PathBuf) -> Vec<std::path::PathBuf> {
        let mut pending = vec![root];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("the source tree must be readable") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    // `target/` is build output and `vendor/` is the governed upstream
                    // snapshot, which cannot call our types; `.git/` is not source. Everything
                    // else under the workspace root is walked, including members outside
                    // `crates/`.
                    let name = path.file_name().and_then(std::ffi::OsStr::to_str);
                    if !matches!(name, Some("target" | "vendor" | ".git")) {
                        pending.push(path);
                    }
                } else if path.extension().and_then(std::ffi::OsStr::to_str) == Some("rs") {
                    files.push(path);
                }
            }
        }
        files.sort();
        files
    }

    /// What a line INHERITS from the lines before it.
    #[derive(Default)]
    struct Lex {
        /// DEPTH, not a bool. Rust block comments NEST: `/* /* */ */` is one comment, and
        /// `rustc` agrees — round 3 confirmed it compiles a file whose only closing brace sits
        /// between an inner `*/` and the real outer one. A bool exits at the FIRST `*/`, one
        /// level early, and everything after it is counted as code. That put a stray `}` back
        /// into the brace count and hid the field after it, while the end-of-file canary still
        /// passed: round 2's defect reopened by a new route.
        ///
        /// `scripts/loc-gate.sh`'s header names "nesting block comments" first in its list of
        /// what defeats brace matching. It was quoted in this file while this lexer did not
        /// implement it.
        block_comment_depth: u32,
        in_string: bool,
        /// `Some(n)` inside a raw string opened with `n` hashes.
        in_raw_string: Option<usize>,
    }

    /// The line with comment text and string/char literal CONTENTS blanked, so that both brace
    /// counting and field matching see code only.
    ///
    /// ROUND 2 FOUND THIS MISSING, and the repo had already written the lesson down:
    /// `scripts/loc-gate.sh`'s own header says "nesting block comments, raw-string delimiters,
    /// and `'{'` versus `&'a str` all defeat brace matching done with grep", which is why
    /// `loc-count.py` is a real lexer. This scanner counted raw `{`/`}` over the whole line,
    /// comments included — so a single stray `}` in a TRAILING comment closed the enclosing
    /// item one line early and the credential field declared after it was never visited. The
    /// end-of-file canary was unaffected, because depth had self-corrected by then, so the
    /// guard still reported the file as scanned. Reproduced against real crate source.
    fn code_only(line: &str, state: &mut Lex) -> String {
        let chars: Vec<char> = line.chars().collect();
        let mut out = String::with_capacity(line.len());
        let mut i = 0;

        while i < chars.len() {
            let c = chars[i];

            if state.block_comment_depth > 0 {
                if c == '/' && chars.get(i + 1) == Some(&'*') {
                    state.block_comment_depth += 1;
                    out.push_str("  ");
                    i += 2;
                    continue;
                }
                if c == '*' && chars.get(i + 1) == Some(&'/') {
                    state.block_comment_depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    continue;
                }
                out.push(' ');
                i += 1;
                continue;
            }

            if let Some(hashes) = state.in_raw_string {
                if c == '"'
                    && chars[i + 1..]
                        .iter()
                        .take(hashes)
                        .filter(|&&h| h == '#')
                        .count()
                        == hashes
                {
                    state.in_raw_string = None;
                    out.extend(std::iter::repeat_n(' ', hashes + 1));
                    i += hashes + 1;
                    continue;
                }
                out.push(' ');
                i += 1;
                continue;
            }

            if state.in_string {
                if c == '\\' {
                    out.push_str("  ");
                    i += 2;
                    continue;
                }
                if c == '"' {
                    state.in_string = false;
                    out.push(' ');
                    i += 1;
                    continue;
                }
                out.push(' ');
                i += 1;
                continue;
            }

            // A line comment takes the rest of the line with it — including its braces.
            if c == '/' && chars.get(i + 1) == Some(&'/') {
                break;
            }
            if c == '/' && chars.get(i + 1) == Some(&'*') {
                state.block_comment_depth = 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            // `r"…"`, `r#"…"#`, `br#"…"#`.
            if c == 'r' || (c == 'b' && chars.get(i + 1) == Some(&'r')) {
                let mut j = if c == 'b' { i + 2 } else { i + 1 };
                let mut hashes = 0;
                while chars.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if chars.get(j) == Some(&'"') {
                    state.in_raw_string = Some(hashes);
                    out.extend(std::iter::repeat_n(' ', j + 1 - i));
                    i = j + 1;
                    continue;
                }
            }
            if c == '"' {
                state.in_string = true;
                out.push(' ');
                i += 1;
                continue;
            }
            // `'{'` is a char literal; `&'a str` is a lifetime. Only the first has a brace in
            // it, and it is the exact case loc-gate's header names.
            if c == '\'' {
                let escaped = chars.get(i + 1) == Some(&'\\');
                let close = if escaped { i + 3 } else { i + 2 };
                if chars.get(close) == Some(&'\'') {
                    out.extend(std::iter::repeat_n(' ', close + 1 - i));
                    i = close + 1;
                    continue;
                }
            }

            out.push(c);
            i += 1;
        }

        out
    }

    /// Re-flows code so that every brace and every top-level comma starts a new line.
    ///
    /// ROUND 4: the state machine is line-oriented, and two ordinary shapes hid a real leak
    /// from it. `struct Session { api_key: String }` all on one line set `item_depth` on the
    /// same line whose braces had not been counted yet, so `depth > open_at` was never true and
    /// the field was never inspected. And `id: u32, api_key: String,` packed onto one line was
    /// read as a single field named `id`, because `credential_field` splits on the FIRST colon.
    /// Both were compiled and confirmed to print a live secret under `{:?}`.
    ///
    /// Normalising here rather than complicating the state machine: after this, both shapes are
    /// the multi-line form the machine already handled. Attribute lines pass through untouched —
    /// splitting on commas would tear `#[derive(Debug, Clone)]` in half.
    fn reflow(code_lines: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut attribute_depth = 0_i32;

        for line in code_lines {
            let trimmed = line.trim();
            if attribute_depth > 0 || trimmed.starts_with("#[") {
                attribute_depth +=
                    (trimmed.matches('[').count() as i32) - (trimmed.matches(']').count() as i32);
                attribute_depth = attribute_depth.max(0);
                out.push(trimmed.to_string());
                continue;
            }

            let mut segment = String::new();
            let mut generic_depth = 0_i32;
            for c in trimmed.chars() {
                match c {
                    '{' | '}' if generic_depth <= 0 => {
                        push_segment(&mut out, &mut segment);
                        out.push(c.to_string());
                    }
                    '<' | '(' | '[' => {
                        generic_depth += 1;
                        segment.push(c);
                    }
                    '>' | ')' | ']' => {
                        generic_depth -= 1;
                        segment.push(c);
                    }
                    ',' if generic_depth <= 0 => {
                        segment.push(c);
                        push_segment(&mut out, &mut segment);
                    }
                    _ => segment.push(c),
                }
            }
            push_segment(&mut out, &mut segment);
        }

        out
    }

    fn push_segment(out: &mut Vec<String>, segment: &mut String) {
        if !segment.trim().is_empty() {
            out.push(segment.trim().to_string());
        }
        segment.clear();
    }

    /// Returns one finding per credential-shaped field declared inside a `Debug`-deriving item.
    ///
    /// SCOPE, stated rather than implied — an unstated limit reads as coverage, which is the
    /// whole lesson of the vacuity guard round 1 replaced:
    ///
    /// - Matches NAMED fields only. A tuple field (`ApiKey(String)`) has no name and is not
    ///   seen; the four `AuthSource` variants of that shape hold `Credential` and are covered
    ///   by value-level tests instead.
    /// - Matches the declared type textually, so an alias for `String` would pass.
    /// - **Treats `Debug` as THE rendering path, and therefore does not see `Serialize`.** A
    ///   type deriving `Serialize` over a bare credential-shaped field is reported clean by
    ///   this scan regardless of what it reaches. Closed for the four types chela#79 named
    ///   (`oauth::OAuthTokenSet` and siblings) by a sibling GUARANTEE instead of by extending
    ///   this LINT — see `oauth::tests::
    ///   oauth_credential_types_cannot_satisfy_render_tool_outputs_serialize_bound` and the
    ///   `KNOWN BLIND SHAPES` entry above. Stays open in general: a NEW type deriving
    ///   `Serialize` over a bare credential field elsewhere in this crate is invisible to this
    ///   scan today.
    /// - Reads this crate's `src/` (recursively), though `Credential` and `AuthSource` are
    ///   pub-exported. The call-site pin below covers the whole workspace.
    ///
    /// The full gap list, including the shapes that are open by construction, is at the head
    /// of this section — this is a lint, and its scope is part of its output.
    fn scan_source(source: &str) -> Scan {
        let mut findings = Vec::new();
        let mut debug_items = 0;
        let mut pending_derive = false;
        let mut attribute: Option<String> = None;
        let mut depth: i32 = 0;
        // The depth an open `Debug`-deriving item started at. `None` when not inside one.
        // Recorded rather than assumed to be 0, so an item inside `mod inner { … }` is seen —
        // round 1's version gated on `depth == 0` and was blind to every nested item.
        let mut item_depth: Option<i32> = None;
        let mut awaiting_open = false;
        let mut lex = Lex::default();

        let code_lines: Vec<String> = source
            .lines()
            .map(|line| code_only(line, &mut lex))
            .collect();

        for code in reflow(&code_lines) {
            let trimmed = code.trim();

            // Attributes may wrap across lines. Accumulate until the brackets balance, then
            // decide once on the whole text — `#[derive(\n Debug,\n)]` reads as one attribute
            // rather than as a line that happens not to contain "Debug".
            if attribute.is_some() || trimmed.starts_with("#[") {
                let joined = match attribute.take() {
                    Some(mut prefix) => {
                        prefix.push(' ');
                        prefix.push_str(trimmed);
                        prefix
                    }
                    None => trimmed.to_string(),
                };
                if brackets_balanced(&joined) {
                    if derive_list_has_debug(&joined) {
                        pending_derive = true;
                    }
                } else {
                    attribute = Some(joined);
                }
                continue;
            }

            if item_depth.is_none() && !trimmed.is_empty() {
                if awaiting_open {
                    // The item opens at its BRACE, not at its header: `reflow` puts the brace
                    // on its own line, so recording the depth at the header would close the
                    // item in the same iteration it opened.
                    //
                    // The brace need not be the NEXT segment. `where` on its own line is what
                    // rustfmt emits for any bounded generic struct, and a generic list past
                    // the line width wraps the same way — both were complete misses until the
                    // wait was allowed to span them (round 5).
                    if trimmed == "{" {
                        item_depth = Some(depth);
                        awaiting_open = false;
                    } else if ends_declaration(trimmed) {
                        // A declaration that ends without a body — a tuple or unit struct. The
                        // pending open lapses rather than latching onto some later brace.
                        awaiting_open = false;
                    }
                } else if is_item_header(trimmed) {
                    if pending_derive {
                        debug_items += 1;
                        // A tuple struct carries its `;` on the header itself.
                        awaiting_open = !ends_declaration(trimmed);
                    }
                    pending_derive = false;
                } else {
                    pending_derive = false;
                }
            }

            if let Some(open_at) = item_depth {
                if depth > open_at {
                    if let Some(field) = credential_field(trimmed) {
                        findings.push(field);
                    }
                }
            }

            depth += (code.matches('{').count() as i32) - (code.matches('}').count() as i32);
            if let Some(open_at) = item_depth {
                if depth <= open_at {
                    item_depth = None;
                }
            }
            if depth < 0 {
                depth = 0;
            }
        }

        Scan {
            findings,
            debug_items,
        }
    }

    fn brackets_balanced(text: &str) -> bool {
        text.matches('[').count() == text.matches(']').count()
            && text.matches('(').count() == text.matches(')').count()
    }

    /// True when `Debug` appears in a `derive(...)` list — wrapped or not, bare or under
    /// `cfg_attr`.
    ///
    /// Only `#[derive(` and `#[cfg_attr(` attributes are considered. Searching the whole
    /// attribute text made `#[doc = "see derive(Debug) elsewhere"]` read as a real derive
    /// (round 2). String contents are blanked by `code_only` before this sees them, so that
    /// particular shape is closed twice over — deliberately, because the two mechanisms fail
    /// in different directions and neither is obviously complete.
    fn derive_list_has_debug(attribute: &str) -> bool {
        if !attribute.starts_with("#[derive(") && !attribute.starts_with("#[cfg_attr(") {
            return false;
        }
        let mut rest = attribute;
        while let Some(at) = rest.find("derive(") {
            let after = &rest[at + "derive(".len()..];
            let end = after.find(')').unwrap_or(after.len());
            if after[..end]
                .split(',')
                .any(|item| item.trim() == "Debug" || item.trim().ends_with("::Debug"))
            {
                return true;
            }
            rest = &after[end.min(after.len())..];
        }
        false
    }

    /// Whether a segment terminates a declaration — a `;` at the OUTER level.
    ///
    /// Not `contains(';')`: a const-generic default may carry a block expression with
    /// statements in it (`struct S<const N: usize = { let x = 1; x }>`), and `reflow` keeps
    /// that block inside the header segment. Reading its inner `;` as a terminator cancelled
    /// the pending open and the struct's fields were never scanned — the fix for the
    /// const-generic shape was narrower than the gap list claimed (targeted re-review of the
    /// round-5 reframe). Bracket depth here counts braces too, which the reflow guard
    /// deliberately does not.
    fn ends_declaration(trimmed: &str) -> bool {
        let mut depth = 0_i32;
        for c in trimmed.chars() {
            match c {
                '{' | '<' | '(' | '[' => depth += 1,
                '}' | '>' | ')' | ']' => depth -= 1,
                ';' if depth <= 0 => return true,
                _ => {}
            }
        }
        false
    }

    fn is_item_header(trimmed: &str) -> bool {
        let without_vis = strip_visibility(trimmed);
        without_vis.starts_with("struct ") || without_vis.starts_with("enum ")
    }

    /// Strips `pub`, `pub(crate)`, `pub(super)`, `pub(in path)`. Round 1's version stripped
    /// only `"pub "`, so `pub(crate) api_key: String` read as a field named `pub(crate)
    /// api_key` and fell off the exact-match list.
    fn strip_visibility(trimmed: &str) -> &str {
        let Some(rest) = trimmed.strip_prefix("pub") else {
            return trimmed;
        };
        let rest = match rest.strip_prefix('(') {
            Some(after) => match after.find(')') {
                Some(close) => &after[close + 1..],
                None => after,
            },
            None => rest,
        };
        rest.trim_start()
    }

    /// `name: Type` where `name` is credential-shaped and `Type` is not a `Credential`.
    fn credential_field(trimmed: &str) -> Option<String> {
        let (name, declared) = trimmed.split_once(':')?;
        let name = strip_visibility(name.trim()).trim();
        if !CREDENTIAL_FIELDS.contains(&name) {
            return None;
        }
        if declared.contains("Credential") {
            return None;
        }
        Some(format!("{name}:{}", declared.trim_end_matches(',').trim()))
    }

    #[test]
    fn the_scanner_flags_a_derived_debug_over_a_bare_credential_field() {
        // POSITIVE CONTROL at the unit level. It survived round 1 — it was the whole-crate
        // assertion built on top of it that did not.
        let leaky = "#[derive(Debug, Clone)]\npub struct Session {\n    pub api_key: String,\n    pub id: u32,\n}\n";
        assert_eq!(
            scan_source(leaky).findings,
            vec!["api_key:String".to_string()]
        );
    }

    #[test]
    fn the_scanner_flags_the_shapes_that_defeated_its_first_version() {
        // Each of these is a REAL leak — round 1 built them as compiling structs and confirmed
        // `{:?}` prints the secret — and each returned zero findings before this rewrite.
        let cases: &[(&str, &str)] = &[
            (
                "rustfmt-wrapped derive list",
                "#[derive(\n    Debug,\n    Clone,\n)]\nstruct Session {\n    api_key: String,\n}\n",
            ),
            (
                "cfg_attr derive",
                "#[cfg_attr(all(), derive(Debug))]\nstruct Session {\n    api_key: String,\n}\n",
            ),
            (
                "item inside an inline module",
                "mod inner {\n    #[derive(Debug)]\n    struct Session {\n        api_key: String,\n    }\n}\n",
            ),
            (
                "pub(crate) field",
                "#[derive(Debug)]\nstruct Session {\n    pub(crate) api_key: String,\n}\n",
            ),
            (
                "doc comment between the derive and the item",
                "#[derive(Debug)]\n/// A session.\nstruct Session {\n    api_key: String,\n}\n",
            ),
            (
                "attribute between the derive and the item",
                "#[derive(Debug)]\n#[non_exhaustive]\nstruct Session {\n    api_key: String,\n}\n",
            ),
            // ROUND 2. Each of these closed the item early by counting a brace that is not
            // code, so the credential field after it was never visited — while the
            // end-of-file canary still reported the file as scanned.
            (
                "stray brace in a TRAILING line comment",
                "#[derive(Debug)]\nstruct Session {\n    id: u32, // legacy shape used `}` for empty structs\n    api_key: String,\n}\n",
            ),
            (
                "stray brace in a doc comment",
                "#[derive(Debug)]\nstruct Session {\n    /// Delimiter example: `}`\n    api_key: String,\n}\n",
            ),
            (
                "stray brace in a block comment",
                "#[derive(Debug)]\nstruct Session {\n    /* closes like this: } */\n    api_key: String,\n}\n",
            ),
            (
                "brace inside a string literal",
                "#[derive(Debug)]\nstruct Session {\n    label: &'static str,\n    api_key: String,\n}\nconst L: &str = \"}\";\n",
            ),
            (
                "brace inside a char literal",
                "#[derive(Debug)]\nstruct Session {\n    close: char,\n    api_key: String,\n}\nconst C: char = '}';\n",
            ),
            (
                "brace inside a raw string",
                "#[derive(Debug)]\nstruct Session {\n    pattern: &'static str,\n    api_key: String,\n}\nconst P: &str = r#\"}}}\"#;\n",
            ),
            (
                "NESTED block comment hiding a stray brace",
                "#[derive(Debug)]\nstruct Session {\n    id: u32,\n    /* outer /* inner */ still outer, sneaks a } in here */\n    api_key: String,\n}\n",
            ),
            (
                "nested block comment spanning lines",
                "#[derive(Debug)]\nstruct Session {\n    /* outer\n       /* inner */\n       still outer }\n     */\n    api_key: String,\n}\n",
            ),
            // ROUND 4. Both compiled and confirmed to print a live secret under `{:?}`.
            (
                "whole struct on one line",
                "#[derive(Debug)]\nstruct Session { api_key: String }\n",
            ),
            (
                "several fields packed on one line",
                "#[derive(Debug)]\nstruct Session {\n    id: u32, api_key: String,\n}\n",
            ),
            (
                "one-line struct with several packed fields",
                "#[derive(Debug)]\nstruct Session { id: u32, api_key: String }\n",
            ),
            // ROUND 5. `where` on its own line is what rustfmt emits for ANY bounded generic
            // struct, so this is the shape most likely to occur by accident.
            (
                "where clause on its own line",
                "#[derive(Debug)]\nstruct Session<T>\nwhere\n    T: Clone,\n{\n    id: T,\n    api_key: String,\n}\n",
            ),
            (
                "wrapped generic list",
                "#[derive(Debug)]\nstruct Session<\n    T,\n> {\n    api_key: String,\n}\n",
            ),
            (
                "enum with a where clause",
                "#[derive(Debug)]\nenum Auth<T>\nwhere\n    T: Clone,\n{\n    Bearer { api_key: String },\n}\n",
            ),
            (
                "const-generic block default",
                "#[derive(Debug)]\nstruct Session<const N: usize = { 1 + 2 }> {\n    api_key: String,\n}\n",
            ),
            (
                "const-generic block default containing a statement",
                "#[derive(Debug)]\nstruct Session<const N: usize = { let x = 1; x }> {\n    api_key: String,\n}\n",
            ),
            (
                "lifetime is not a char literal",
                "#[derive(Debug)]\nstruct Session<'a> {\n    name: &'a str,\n    api_key: String,\n}\n",
            ),
        ];
        for (label, source) in cases {
            let scan = scan_source(source);
            assert_eq!(
                scan.findings,
                vec!["api_key:String".to_string()],
                "[{label}] this shape leaks and the scanner did not see it"
            );
            assert!(scan.debug_items >= 1, "[{label}] item not recognised");
        }
    }

    #[test]
    fn the_scanner_accepts_the_shapes_that_are_actually_safe() {
        let safe: &[(&str, &str)] = &[
            // Held as a `Credential` — the derived Debug delegates and redacts.
            (
                "credential-typed field",
                "#[derive(Debug)]\nstruct Session {\n    api_key: Credential,\n}\n",
            ),
            // A hand-written Debug, which is what this crate's credential types use.
            (
                "hand-written Debug",
                "struct Session {\n    access_token: String,\n}\nimpl std::fmt::Debug for Session {}\n",
            ),
            // A derive that does NOT include Debug cannot print anything.
            (
                "derive without Debug",
                "#[derive(Clone, PartialEq)]\nstruct Session {\n    access_token: String,\n}\n",
            ),
            // `input_tokens` is not `token`. Exact matching, not substring.
            (
                "usage counters",
                "#[derive(Debug)]\nstruct Usage {\n    input_tokens: u32,\n}\n",
            ),
            // A generic parameter list must not be torn at its comma into a fake field.
            (
                "type with a comma in its generics",
                "#[derive(Debug)]\nstruct Session {\n    lookup: HashMap<String, u32>,\n}\n",
            ),
            // A tuple struct has no braced body; the pending open must lapse, not latch onto
            // the next brace it happens to see.
            (
                "tuple struct followed by a braced item",
                "#[derive(Debug)]\nstruct Wrapper(String);\nstruct Other {\n    api_key: String,\n}\n",
            ),
            // A derive separated from the item by an unrelated ITEM must not attach to it.
            (
                "derive detached by another item",
                "#[derive(Debug)]\nstruct A {\n    id: u32,\n}\nstruct B {\n    api_key: String,\n}\n",
            ),
            // `#[doc = "Debug"]` is not a derive.
            (
                "Debug in a doc attribute",
                "#[doc = \"Debug\"]\nstruct Session {\n    api_key: String,\n}\n",
            ),
            // ROUND 2: the elaborate version, which the shorter fixture above never reached.
            // A false POSITIVE fails safe, but a gate that cries wolf over prose gets
            // weakened by the next person it inconveniences.
            (
                "an attribute whose prose contains derive(Debug)",
                "#[doc = \"see derive(Debug) elsewhere\"]\nstruct Session {\n    api_key: String,\n}\n",
            ),
        ];
        for (label, source) in safe {
            assert!(
                scan_source(source).findings.is_empty(),
                "[{label}] false positive: {:?}",
                scan_source(source).findings
            );
        }
    }

    /// THE AUDIT LIST, pinned rather than asserted in prose.
    ///
    /// `expose_secret` is documented as the one grep-able exit point, and round 3 showed what
    /// that claim was worth on its own: a newtype wrapping a `Credential` with a hand-written
    /// `Display` that calls `expose_secret()` compiles, renders the real secret, and is
    /// invisible to BOTH other mechanisms here — the trait probes only instantiate
    /// `Credential` and its references, and the source scanner only looks at named fields
    /// under a derived `Debug`. Nothing failed.
    ///
    /// A wrapper like that MUST call `expose_secret` to leak, because the field is private and
    /// there is no other accessor. So pinning the call sites catches it: a new one changes a
    /// number here and has to be justified in the diff, which is the same protection
    /// `[test_loc_baseline]` uses and for the same reason.
    ///
    /// ROUND 4 BROKE THE FIRST VERSION THREE WAYS, all compiled: it matched the literal
    /// `.expose_secret()`, so `Credential::expose_secret(c)` (UFCS, no leading dot), a function
    /// pointer `let f = Credential::expose_secret;` (no call parens at all), and an ordinary
    /// `c.expose_secret()` in `chela-tools` were each invisible. The first two never contain
    /// the substring; the third was outside the directory it walked. It now matches the
    /// IDENTIFIER and walks every crate in the workspace.
    ///
    /// SCOPE: counts per file, not positions. It cannot tell a justified new call site from an
    /// unjustified one — it makes the addition VISIBLE, which is the mechanism. It reads this
    /// workspace only, so a downstream consumer of the published crate is outside it.
    /// Occurrences of `name` reached through `.` or `::`, and not merely a prefix of a longer
    /// identifier.
    fn count_uses(code: &str, name: &str) -> usize {
        let bytes = code.as_bytes();
        let mut count = 0;
        let mut from = 0;
        while let Some(at) = code[from..].find(name) {
            let start = from + at;
            let end = start + name.len();
            let reached_by_path = start > 0 && matches!(bytes[start - 1], b'.' | b':');
            let is_whole_word = bytes
                .get(end)
                .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'_');
            if reached_by_path && is_whole_word {
                count += 1;
            }
            from = end;
        }
        count
    }

    #[test]
    fn the_use_counter_sees_every_call_shape_and_no_definition() {
        // POSITIVE CONTROL for the counter itself. Round 4 defeated its predecessor with the
        // first three of these; the last two must NOT count, or a rename would move the pin.
        let needle = "expose_secret".to_string();
        for (label, code, expected) in [
            ("method call", "c.expose_secret()", 1),
            ("UFCS", "Credential::expose_secret(c)", 1),
            ("function pointer", "let f = Credential::expose_secret;", 1),
            ("definition", "pub fn expose_secret(&self) -> &str {", 0),
            (
                "longer identifier",
                "fn expose_secret_returns_the_value() {",
                0,
            ),
            ("two on one line", "a.expose_secret(); b.expose_secret()", 2),
        ] {
            assert_eq!(count_uses(code, &needle), expected, "[{label}] {code}");
        }
    }

    #[test]
    fn known_expose_secret_call_sites_are_pinned() {
        // file -> mentions of the identifier in CODE.
        //
        // client.rs: the two header constructions in `AuthSource::apply`, plus two added by
        // chela#79's `load_saved_oauth_token` — the point where `crate::oauth::OAuthTokenSet`
        // (`Credential` fields, the credential-store type) crosses into this module's own
        // `OAuthTokenSet` (`String` fields, the in-memory/wire type predating #79 and out of
        // its scope). One audited crossing point rather than one at every caller.
        //
        // oauth.rs: chela#79 gave `OAuthTokenSet`, `PkceCodePair`, `OAuthTokenExchangeRequest`
        // and `OAuthRefreshRequest` `Credential` fields, which need exactly two kinds of
        // legitimate exit: onto the wire (HTTP form bodies) and onto disk (the on-disk
        // `StoredOAuthCredentials` shape, unchanged by design — see its doc comment). Six
        // production sites: `From<OAuthTokenSet> for StoredOAuthCredentials` (access_token,
        // refresh_token — the disk boundary), `OAuthTokenExchangeRequest::form_params` (code,
        // code_verifier) and `OAuthRefreshRequest::form_params` (refresh_token) — the wire
        // boundary — plus one test assertion (`generates_pkce_pair_and_state`) that inspects a
        // generated verifier's length. Three more are test-only, in
        // `stored_oauth_credentials_shape_is_unchanged_by_the_credential_newtype` (chela#79
        // AC3): the round-trip test has to read a `Credential`'s value to compare it against
        // the plaintext fixture it round-tripped from, which is exactly what a test asserting
        // redaction is for (secret.rs's own doc comment above names "the tests that assert
        // redaction" as an expected category of call site).
        //
        // secret.rs: the definition itself, plus the assertion in
        // `expose_secret_returns_the_value` that the boundary actually returns the value —
        // without which every caller could be broken and no redaction test would notice.
        const KNOWN_CALL_SITES: &[(&str, usize)] = &[
            // client.rs: 2 header constructions in `AuthSource::apply` + 2 oauth-crossing
            // sites in `load_saved_oauth_token` (chela#79) + `AuthSource::is_subscription_oauth`
            // (chela#247), which reads the credential only to test its `sk-ant-oat` prefix —
            // nothing leaves the function; the byte string is never formatted or stored.
            ("crates/chela-providers/src/client.rs", 5),
            ("crates/chela-providers/src/oauth.rs", 9),
            // openai.rs:59 — sends API key as Bearer token in Authorization header
            ("crates/chela-providers/src/openai.rs", 1),
            // responses_api.rs — sends the Codex OAuth access_token as the
            // Bearer credential in the Authorization header (chela#222); the
            // same single audited exposure openai.rs has, on the subscription
            // client.
            ("crates/chela-providers/src/responses_api.rs", 1),
            ("crates/chela-providers/src/secret.rs", 1),
        ];

        // A USE of the name — reached through `.` or `::` — rather than the bare identifier.
        // `.expose_secret()`, `Credential::expose_secret(c)` and a bare
        // `Credential::expose_secret` function pointer all qualify; the `pub fn` definition and
        // test names like `expose_secret_returns_the_value` do not, which keeps the pin a
        // measure of call sites rather than of how things happen to be named.
        //
        // Assembled at runtime so THIS FILE does not contain the string it searches for — an
        // earlier version counted its own matcher, a small instance of the same self-reference
        // trap the rest of this module is about.
        let needle = format!("{}{}", "expose_", "secret");

        let mut found: Vec<(String, usize)> = Vec::new();
        for path in workspace_source_files() {
            let source = std::fs::read_to_string(&path).expect("source must be readable");
            // Through the same lexer the scanner uses, so a mention in a doc comment or a
            // string literal is not counted as a call site. The first version counted the
            // `LoggableAuth` example in this module's own header — which is documentation
            // ABOUT the hazard, not an instance of it.
            let mut lex = Lex::default();
            let calls = source
                .lines()
                .map(|line| count_uses(&code_only(line, &mut lex), &needle))
                .sum::<usize>();
            if calls > 0 {
                // Keyed by the path under the workspace root, not the bare file name: every
                // crate has a `lib.rs`, and two of them would land as indistinguishable rows.
                let name = path
                    .strip_prefix(workspace_root())
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                found.push((name, calls));
            }
        }
        found.sort();

        let expected: Vec<(String, usize)> = KNOWN_CALL_SITES
            .iter()
            .map(|(name, calls)| ((*name).to_string(), *calls))
            .collect();
        assert_eq!(
            found, expected,
            "the `expose_secret` audit list changed. Every call site is a place a credential \
             leaves the type — including a wrapper that renders it. Justify the new one and \
             update KNOWN_CALL_SITES in the same commit (chela#42)."
        );
    }

    #[test]
    fn careless_bare_credential_fields_are_absent() {
        let mut findings = Vec::new();
        let mut files = 0;

        for path in crate_source_files() {
            let source = std::fs::read_to_string(&path).expect("source file must be readable");
            files += 1;

            // THE VACUITY GUARD, tied to the mechanism rather than to a count beside it.
            //
            // The same file, with a known offender appended, must yield exactly that offender.
            // This fails if `credential_field` stops matching, if the parser gives up part way
            // through this particular file and never recovers, or if the offender is masked by
            // whatever state the real content left behind. Counting `Debug`-deriving items —
            // what the first version did — could not fail for any of those reasons.
            let canaried = scan_source(&format!("{source}{CANARY}"));
            assert!(
                canaried.findings.contains(&CANARY_FINDING.to_string()),
                "the scanner could not find a KNOWN offender appended to {} — its silence \
                 about the real content of that file means nothing. Found: {:?}",
                path.display(),
                canaried.findings
            );

            for finding in scan_source(&source).findings {
                findings.push(format!("{}: {finding}", path.display()));
            }
        }

        assert!(files >= 8, "expected the crate's modules, scanned {files}");
        assert!(
            findings.is_empty(),
            "a derived Debug can print a credential — wrap the field in `Credential` (chela#42): \
             {findings:#?}"
        );
    }
}
