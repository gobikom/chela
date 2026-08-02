//! Per-run cache of tool results (chela#103 M6).
//!
//! # What this saves, and what it does not
//!
//! Not the disk read. A tool result is appended to the session and re-sent on
//! every subsequent request for the rest of the run, so handing back identical
//! bytes on a repeat call makes the session carry that content TWICE and pay for
//! both on every future turn. Skipping the local `open()` saves microseconds and
//! no tokens.
//!
//! The saving is that a repeat call returns a short STUB pointing at the result
//! already in the history. That is why [`ToolResultCache::lookup`] returns the
//! stub text rather than the original output — there is no mode of this type
//! that replays content.
//!
//! # Why an epoch and not per-key eviction
//!
//! The PRIMARY invalidation is a single monotonic counter. Every entry records
//! the epoch it was born in; a lookup hits only if the epoch still matches. Any
//! mutation — any `edit_file`, any `bash`, any compaction — bumps it, retiring
//! every entry at once.
//!
//! Two things sit outside the counter, because the counter cannot express them:
//! [`ToolResultCache::disable_for_run`] stops the cache entirely once effects
//! exist that it cannot bound in time, and [`ToolResultCache::note_shell_ran`]
//! weakens what a stub may CLAIM without stopping it serving.
//!
//! The alternative, evicting the entries a mutation "affected", makes
//! unsoundness the default failure mode: a path that normalised differently, a
//! grep whose glob nobody thought to match, a shell command whose side effects
//! were not modelled — each is a rule that can fail to fire, and every rule that
//! fails to fire is a false HIT that hands the model stale content under an
//! explicit assurance that nothing changed. With an epoch the default failure
//! mode is a MISS, and there is no path-matching logic to get wrong.
//!
//! It costs hit rate: an edit to file A retires a cached read of unrelated file
//! B. That trade is deliberate. A cache that is right 95% of the time is worse
//! than no cache, because the 5% arrives as a confident assertion about a file
//! that changed.

use std::collections::HashMap;

use serde_json::Value;

/// How the cache may treat one tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachePolicy {
    /// Read-only: may be served from cache, and may populate it.
    Cacheable,
    /// Mutates the world: never served from cache, and retires every entry.
    Mutates,
    /// Neither served nor cached, and does not retire anything.
    Inert,
}

/// Cache policy for one tool name.
///
/// An unrecognised tool is [`CachePolicy::Inert`] — never cached. This is the
/// fail-SAFE default and the direction matters: M5's budget table defaults an
/// unknown tool to a real ceiling because the unsafe direction there was
/// "unbounded", whereas here the unsafe direction is "served from cache", so an
/// unknown tool must fall through to *not caching*. A tool nobody classified is
/// a tool whose side effects nobody has thought about.
///
/// `bash` is `Mutates` unconditionally. It runs an arbitrary shell command —
/// `git checkout`, `rm`, `make`, `sed -i`, a test run that regenerates fixtures.
/// Parsing the command string to decide whether it "only reads" is a guessing
/// game that is wrong the first time someone writes `./build.sh`.
///
/// `edit_file` is `Mutates` for a second reason beyond writing to disk: a
/// repeated identical `edit_file` is NOT a no-op. Its `old_string` will no
/// longer match, so it SHOULD fail, and the model needs to see that failure
/// because it usually means its picture of the file is wrong. Serving the first
/// call's success from cache would manufacture a success out of a real error.
#[must_use]
pub fn cache_policy_for(tool: &str) -> CachePolicy {
    match tool {
        "read_file" | "grep_search" => CachePolicy::Cacheable,
        "edit_file" | "bash" => CachePolicy::Mutates,
        _ => CachePolicy::Inert,
    }
}

/// What a cached entry remembers. Deliberately not the content: see the module
/// doc — replaying content is the thing this cache exists not to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheEntry {
    epoch: u64,
    /// Characters in the result that is sitting in the session history.
    result_chars: usize,
}

/// Hit / miss / epoch-bump tallies for one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub epoch_bumps: u64,
}

impl CacheStats {
    /// Hits as a percentage of lookups; 0.0 when nothing was looked up.
    #[must_use]
    pub fn hit_rate_pct(&self) -> f64 {
        let lookups = self.hits + self.misses;
        if lookups == 0 {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        {
            self.hits as f64 / lookups as f64 * 100.0
        }
    }
}

/// Per-run, in-memory cache of tool results.
///
/// Ephemeral by ruling: nothing here touches the filesystem. A persistent
/// session store is a v2 feature and is NOT this type, whatever `DESIGN.md`'s
/// session-store sections describe.
#[derive(Debug, Clone, Default)]
pub struct ToolResultCache {
    /// Keyed by tool name plus the canonical re-serialisation of the input.
    entries: HashMap<(String, String), CacheEntry>,
    current_epoch: u64,
    stats: CacheStats,
    /// Set once the run does something whose effects cannot be bounded in time.
    /// From then on nothing hits. See [`ToolResultCache::disable_for_run`].
    disabled_for_run: bool,
    /// Set once any shell command has run. Weakens what a stub may claim.
    /// See [`ToolResultCache::note_shell_ran`].
    shell_ran: bool,
}

impl ToolResultCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Retire every entry.
    ///
    /// Called for any mutation and for any compaction. Cheap by construction —
    /// nothing is scanned or removed, the epoch simply moves past every entry.
    ///
    /// `wrapping_add` rather than `saturating_add`, and the direction matters:
    /// saturating would FREEZE the counter at `u64::MAX`, after which no mutation
    /// could retire anything and every entry would stay live forever — unsound.
    /// Wrapping keeps retiring. Its own failure needs `2^64` bumps inside one run,
    /// each gated behind a model round-trip, so the two are not comparable risks.
    pub fn bump_epoch(&mut self) {
        self.current_epoch = self.current_epoch.wrapping_add(1);
        self.stats.epoch_bumps += 1;
    }

    /// Stop serving anything for the rest of the run.
    ///
    /// The epoch answers "has anything changed since?" only for effects that have
    /// ALREADY happened when the tool returns. A backgrounded `bash`
    /// (`run_in_background: true`) breaks that: it returns at spawn, so the bump
    /// lands before the detached child does its work, and a read cached afterwards
    /// looks valid while the child rewrites the file underneath it. There is no
    /// reap or poll in the v0 tool surface, so nothing can ever bump again when
    /// the job actually lands.
    ///
    /// That is not the blind spot the stub disclaims. "chela cannot see changes
    /// made outside this run" covers an editor or another agent; a job chela
    /// itself spawned is inside the run and inside a tool call the model made.
    /// Once one exists, chela has permanently lost the standing to say nothing
    /// changed — so it stops saying it.
    pub fn disable_for_run(&mut self) {
        self.disabled_for_run = true;
        self.entries.clear();
    }

    /// Record that a shell command has run at some point in this run.
    ///
    /// The epoch covers everything a tool did BEFORE it returned. A shell command
    /// can leave work running after it returns without ever setting
    /// `run_in_background`: `nohup cmd >log 2>&1 &` or `(cmd) >/dev/null 2>&1 &`
    /// detaches a grandchild AND redirects its stdio away from the pipes chela
    /// reads, so `capture_streams` reaches EOF and the call returns in
    /// milliseconds while the job keeps writing. Measured: 6-11 ms to return,
    /// against a job that mutates the file a second later.
    ///
    /// (Backgrounding WITHOUT redirecting those fds does not escape — the
    /// grandchild still holds the captured pipe, so chela blocks until it exits.
    /// The escape needs both halves, which is exactly the standard daemonise
    /// idiom. Do not "optimise" the foreground path to `Stdio::null()`: that
    /// inherited pipe is load-bearing.)
    ///
    /// chela cannot detect this. Reading the command string to guess is the
    /// guessing game [`cache_policy_for`] already refuses, and the one
    /// ground-truth signal available — scanning for surviving processes in the
    /// child's process group — is platform-specific and still loses to `setsid`.
    ///
    /// So the cache does not stop working; the STUB stops overclaiming. After a
    /// shell command, a stub no longer says nothing has modified the result — it
    /// says what chela actually knows and names the gap. The lie was the defect,
    /// not the caching. See chela#137 for the stronger options.
    pub fn note_shell_ran(&mut self) {
        self.shell_ran = true;
    }

    /// The stub to return instead of re-running `tool`, if this exact call was
    /// already made and nothing has been invalidated since.
    ///
    /// Counts the lookup either way. Returns `None` for a tool that is not
    /// [`CachePolicy::Cacheable`] WITHOUT counting it — a `bash` call is not a
    /// cache miss, it is not a cache question at all, and counting it would bury
    /// the hit rate the milestone exists to measure.
    #[must_use]
    pub fn lookup(&mut self, tool: &str, input: &Value) -> Option<String> {
        if cache_policy_for(tool) != CachePolicy::Cacheable {
            return None;
        }
        if self.disabled_for_run {
            // Counted: this WAS a cacheable question, and burying it would flatter
            // the hit rate by hiding every lookup the run could no longer answer.
            self.stats.misses += 1;
            return None;
        }
        let key = (tool.to_string(), canonical_input(input));
        match self.entries.get(&key) {
            Some(entry) if entry.epoch == self.current_epoch => {
                self.stats.hits += 1;
                Some(stub_for(tool, input, entry.result_chars, self.shell_ran))
            }
            _ => {
                self.stats.misses += 1;
                None
            }
        }
    }

    /// Record that `tool` with `input` produced a result of `result_chars`.
    ///
    /// The caller decides eligibility, because the caller is what knows whether
    /// the result errored or was truncated. This only enforces the tool policy.
    pub fn remember(&mut self, tool: &str, input: &Value, result_chars: usize) {
        if cache_policy_for(tool) != CachePolicy::Cacheable || self.disabled_for_run {
            return;
        }
        self.entries.insert(
            (tool.to_string(), canonical_input(input)),
            CacheEntry {
                epoch: self.current_epoch,
                result_chars,
            },
        );
    }
}

/// Canonical form of a tool input, for keying.
///
/// Re-serialising the PARSED value rather than hashing the raw string is what
/// makes `{"path":"a"}` and `{ "path" : "a" }` the same call. Key order comes
/// out sorted for free: the workspace declares `serde_json` without
/// `preserve_order` and `indexmap` is absent from `Cargo.lock`, so `Map` is a
/// `BTreeMap`.
///
/// That last property is a consequence of a DEPENDENCY FEATURE FLAG, not of
/// anything in this repo, and features unify across the graph — so a crate added
/// elsewhere could switch `Map` to insertion order and make equivalent calls
/// stop colliding. The failure would look like "the cache is useless" rather
/// than "a feature flag changed", which is why
/// `equivalent_key_orders_are_one_entry` pins it. Do not hand-write a
/// canonicaliser to defend against this; fix the flag.
fn canonical_input(input: &Value) -> String {
    input.to_string()
}

/// The text handed to the model in place of a repeated result.
///
/// # The claims this makes, and the stronger ones it deliberately avoids
///
/// Before any shell command has run it says no tool call in this run has changed
/// anything. That is weaker than what the epoch enforces, and deliberately so —
/// the epoch also retires on every compaction attempt, including a `Declined`
/// one that changed nothing, so a hit certifies strictly more than the stub
/// asserts. Claiming less than is enforced is the safe direction.
///
/// Once a shell command HAS run, even that is more than chela knows, so the
/// sentence is replaced by one naming the gap — see [`ToolResultCache::note_shell_ran`].
///
/// It does NOT say the file is unchanged, because chela cannot know that: an
/// editor, a background build, or another agent can touch the workspace without
/// going through a tool call.
///
/// And it does NOT promise the earlier result is still visible. Compaction can
/// summarise it away or cut it down AFTER this stub was written into the
/// history, and no epoch can reach back and edit a message the model already
/// holds. So the stub names that possibility and tells the model what to do
/// about it — re-read — rather than asserting a presence it cannot guarantee.
///
/// # Why the parameters and not an id
///
/// The prior call is named by tool plus its identifying parameters, never by
/// `tool_use_id` — the executor never sees one; it lives in the kernel's loop.
/// Parameters are also the stronger choice, because they force the stub to be
/// specific about the SLICE: a `read_file` of lines 200-260 must not produce a
/// stub implying the whole file was seen.
///
/// The description is rendered from the same canonical input that formed the
/// key, so it cannot describe more than the call it replaces — the guarantee is
/// structural rather than a list of parameters someone has to remember to
/// extend when a tool gains one.
fn stub_for(tool: &str, input: &Value, result_chars: usize, shell_ran: bool) -> String {
    // Graded, because the two situations are genuinely different. With no shell
    // command in the run, chela HAS observed every mutation and may say so. Once
    // one has run, it may not — so it says less, rather than saying the same thing
    // less truthfully.
    let currency = if shell_ran {
        "No tool call since has modified it, but this run has executed shell commands, and a \
         shell command can leave work running after it returns — re-read if you need this to be \
         current."
    } else {
        "No tool call since has modified anything."
    };
    format!(
        "[chela: identical to an earlier `{tool}` call in this run ({}). \
         Its result — {result_chars} chars — was returned earlier and is not repeated here. \
         {currency} If that earlier result is no longer visible above, compaction removed it — \
         re-read rather than assuming its contents. \
         chela cannot see changes made outside this run.]",
        describe_params(input)
    )
}

/// Render an input object as `key=value` pairs, or the bare JSON if it is not an
/// object. Derived from the whole input, so nothing is silently omitted.
fn describe_params(input: &Value) -> String {
    let Some(object) = input.as_object() else {
        return input.to_string();
    };
    if object.is_empty() {
        return "no parameters".to_string();
    }
    object
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::{cache_policy_for, CachePolicy, ToolResultCache};
    use serde_json::json;

    fn read(path: &str) -> serde_json::Value {
        json!({ "path": path })
    }

    #[test]
    fn read_only_tools_are_cacheable_and_mutating_ones_are_not() {
        assert_eq!(cache_policy_for("read_file"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("grep_search"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("edit_file"), CachePolicy::Mutates);
        assert_eq!(cache_policy_for("bash"), CachePolicy::Mutates);
        assert_eq!(cache_policy_for("done"), CachePolicy::Inert);
    }

    #[test]
    fn an_unclassified_tool_is_never_cached() {
        // The fail-SAFE direction, and the opposite of M5's unknown-tool rule: there
        // the unsafe answer was "unbounded", so an unknown tool got a real ceiling;
        // here the unsafe answer is "served from cache", so an unknown tool must fall
        // through to not caching. A tool nobody classified is a tool whose side
        // effects nobody has considered.
        assert_eq!(cache_policy_for("not_a_tool"), CachePolicy::Inert);
        assert_eq!(cache_policy_for(""), CachePolicy::Inert);

        let mut cache = ToolResultCache::new();
        cache.remember("not_a_tool", &read("a.rs"), 5_000);
        assert!(cache.lookup("not_a_tool", &read("a.rs")).is_none());
    }

    #[test]
    fn a_repeated_call_hits_and_a_first_call_misses() {
        let mut cache = ToolResultCache::new();

        assert!(cache.lookup("read_file", &read("a.rs")).is_none());
        cache.remember("read_file", &read("a.rs"), 5_000);
        assert!(cache.lookup("read_file", &read("a.rs")).is_some());

        let stats = cache.stats();
        assert_eq!((stats.hits, stats.misses), (1, 1));
    }

    #[test]
    fn equivalent_key_orders_are_one_entry() {
        // Pins a property that currently comes FREE from `serde_json` without
        // `preserve_order` (Map is a BTreeMap, so re-serialising sorts keys). It is a
        // consequence of a dependency feature flag, and features unify across the
        // graph — so a crate added elsewhere could switch Map to insertion order and
        // make equivalent calls stop colliding. Without this test that failure looks
        // like "the cache is useless" rather than "a feature flag changed".
        let mut cache = ToolResultCache::new();
        let one: serde_json::Value =
            serde_json::from_str(r#"{"path":"a.rs","limit":10}"#).expect("parses");
        let other: serde_json::Value =
            serde_json::from_str(r#"{ "limit" : 10 , "path" : "a.rs" }"#).expect("parses");

        cache.remember("read_file", &one, 5_000);
        assert!(
            cache.lookup("read_file", &other).is_some(),
            "the same call spelled differently must be one entry"
        );
    }

    #[test]
    fn different_slices_of_one_file_are_different_entries() {
        let mut cache = ToolResultCache::new();
        let first = json!({ "path": "a.rs", "offset": 0, "limit": 20 });
        let second = json!({ "path": "a.rs", "offset": 200, "limit": 20 });

        cache.remember("read_file", &first, 5_000);
        assert!(
            cache.lookup("read_file", &second).is_none(),
            "a different range must not be served from another range's entry"
        );
    }

    #[test]
    fn a_bumped_epoch_retires_every_entry_including_unrelated_ones() {
        // The deliberate over-eviction of the epoch design. Asserted so that a later
        // "optimisation" to per-path eviction has to delete a test that says why this
        // exists: per-key rules make a false HIT the default failure mode, an epoch
        // makes a MISS the default failure mode.
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("a.rs"), 5_000);
        cache.remember("read_file", &read("b.rs"), 5_000);

        cache.bump_epoch();

        assert!(cache.lookup("read_file", &read("a.rs")).is_none());
        assert!(
            cache.lookup("read_file", &read("b.rs")).is_none(),
            "an unrelated file's entry must be retired too — that is the trade"
        );
        assert_eq!(cache.stats().epoch_bumps, 1);
    }

    #[test]
    fn a_stub_names_the_exact_slice_and_never_more() {
        let mut cache = ToolResultCache::new();
        let sliced = json!({ "path": "src/big.rs", "offset": 200, "limit": 60 });
        cache.remember("read_file", &sliced, 51_204);

        let stub = cache.lookup("read_file", &sliced).expect("hit");

        assert!(stub.contains("read_file"));
        assert!(stub.contains("src/big.rs"));
        // The range is the point. A stub naming only the path would imply the model
        // has seen the whole file when it has seen 60 lines of it.
        assert!(stub.contains("200"), "offset missing: {stub}");
        assert!(stub.contains("60"), "limit missing: {stub}");
        assert!(stub.contains("51204"), "size missing: {stub}");
    }

    #[test]
    fn a_grep_stub_names_its_path_and_glob_not_just_the_pattern() {
        let mut cache = ToolResultCache::new();
        let search = json!({
            "pattern": "TODO",
            "path": "crates/",
            "glob": "*.rs",
            "output_mode": "content"
        });
        cache.remember("grep_search", &search, 900);

        let stub = cache.lookup("grep_search", &search).expect("hit");

        for expected in ["TODO", "crates/", "*.rs", "content"] {
            assert!(
                stub.contains(expected),
                "stub omits {expected}, implying a broader search than was run: {stub}"
            );
        }
    }

    #[test]
    fn the_stub_claims_only_what_the_epoch_can_enforce() {
        // The epoch proves that no TOOL CALL changed anything. It cannot prove the
        // file is unchanged — an editor, a background build or another agent can
        // touch the workspace without going through chela. A stub asserting
        // "nothing has modified this file" would be a claim about the world that
        // this cache has no instrument for.
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("a.rs"), 100);
        let stub = cache.lookup("read_file", &read("a.rs")).expect("hit");

        assert!(stub.contains("No tool call since has modified anything"));
        assert!(
            stub.contains("cannot see changes made outside this run"),
            "the stub must not overclaim: {stub}"
        );
        // And it must not promise the earlier result is still THERE. Compaction can
        // remove it after this stub was already written into the history, and no
        // epoch reaches back to edit a message the model already holds.
        assert!(
            stub.contains("compaction removed it") && stub.contains("re-read"),
            "the stub must not assert a presence it cannot guarantee: {stub}"
        );
    }

    #[test]
    fn a_disabled_cache_never_hits_again_and_still_counts_the_lookup() {
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("a.rs"), 5_000);
        assert!(cache.lookup("read_file", &read("a.rs")).is_some());

        cache.disable_for_run();

        assert!(
            cache.lookup("read_file", &read("a.rs")).is_none(),
            "a disabled cache must not serve"
        );
        cache.remember("read_file", &read("b.rs"), 5_000);
        assert!(
            cache.lookup("read_file", &read("b.rs")).is_none(),
            "a disabled cache must not repopulate"
        );
        // Counted, not hidden: burying these would flatter the reported hit rate by
        // dropping every lookup the run could no longer answer.
        assert_eq!(cache.stats().misses, 2);
    }

    #[test]
    fn a_stub_is_far_shorter_than_the_result_it_replaces() {
        // The entire economic case for M6. If the stub were not dramatically
        // shorter, a hit would cost the session as much as a re-read and the
        // milestone would move no number at all.
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("src/big.rs"), 51_204);
        let stub = cache.lookup("read_file", &read("src/big.rs")).expect("hit");

        assert!(
            stub.chars().count() < 51_204 / 50,
            "stub is {} chars against a 51204-char result",
            stub.chars().count()
        );
    }

    #[test]
    fn a_non_cacheable_tool_is_not_counted_as_a_miss() {
        // `bash` is not a cache miss; it is not a cache question. Counting it would
        // bury the hit rate this milestone exists to measure under traffic that was
        // never eligible.
        let mut cache = ToolResultCache::new();
        assert!(cache.lookup("bash", &json!({ "command": "ls" })).is_none());
        assert!(cache.lookup("done", &json!({ "summary": "x" })).is_none());

        let stats = cache.stats();
        assert_eq!((stats.hits, stats.misses), (0, 0));
    }

    #[test]
    fn the_hit_rate_is_zero_when_nothing_was_looked_up() {
        assert!((ToolResultCache::new().stats().hit_rate_pct() - 0.0).abs() < f64::EPSILON);
    }
}
