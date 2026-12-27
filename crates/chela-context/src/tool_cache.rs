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
        "read_file" | "read_files" | "grep_search" | "glob_search" | "http_fetch" => {
            CachePolicy::Cacheable
        }
        "edit_file" | "bash" | "write_file" | "monitor_start" | "monitor_stop" => {
            CachePolicy::Mutates
        }
        _ => CachePolicy::Inert,
    }
}

/// A file's state as the filesystem reported it, at the moment it was read.
///
/// Deliberately NOT a content hash: hashing reads the whole file to answer a
/// question about whether the whole file needs reading.
///
/// # What escapes it, measured rather than estimated
///
/// * A rewrite that PRESERVES the timestamp — `cp -p`, `rsync -a`, `touch -r`,
///   editors that restore metadata on save — collides **deterministically**. Same
///   inode, same length, same mtime, different bytes.
/// * Two same-length writes landing in one timestamp tick: measured at **0.6% to
///   1.8%** of consecutive same-length rewrites on ext4 here, depending on write
///   pattern and load — and near 0% when each write is `fsync`ed. The rate is not
///   a constant, but none of those figures is the vanishing race that "same mtime
///   granularity" suggests.
/// * A delete-and-recreate that reuses the inode inside that same window.
///
/// So this narrows the window the epoch alone leaves open; it does not close it.
/// The stub's wording is built on that: it reports what the filesystem reports
/// and names this gap, rather than asserting the bytes are unchanged. Widening
/// the claim without widening the instrument is the one change to refuse here.
/// Tracked for a stronger mechanism in chela#143.
///
/// Constructed by `chela-tools` from an already-open handle; production code here
/// only ever compares two of them (this crate's own tests build them directly, as
/// fixtures). See [`ContentWitness`].
#[derive(Debug, Clone, Copy, Eq)]
pub struct FileFingerprint {
    modified_nanos: u128,
    len: u64,
    /// The platform's file identity (inode on Unix), or 0 where there is none.
    /// Catches the path being swapped for a different file of identical size and
    /// mtime — rare, but free to detect and not free to miss.
    identity: u64,
    /// Wall-clock time when the read happened (nanoseconds since UNIX epoch).
    /// Used to detect tick collisions: when the read happened too close to the
    /// mtime, a same-length rewrite could have landed in the same timestamp
    /// tick. Zero means unknown (pre-existing entries).
    read_nanos: u128,
}

/// Two writes landing in one timestamp tick produce identical fingerprints.
/// When the read happened within this margin of the mtime, downgrade to
/// `Graded` instead of `Verified`. 1 second covers ext4's measured 0.6%
/// tick-collision rate with comfortable margin.
const TICK_MARGIN_NANOS: u128 = 1_000_000_000;

impl PartialEq for FileFingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.modified_nanos == other.modified_nanos
            && self.len == other.len
            && self.identity == other.identity
    }
}

impl FileFingerprint {
    #[must_use]
    pub const fn new(modified_nanos: u128, len: u64, identity: u64) -> Self {
        Self {
            modified_nanos,
            len,
            identity,
            read_nanos: 0,
        }
    }

    #[must_use]
    pub const fn with_read_time(mut self, read_nanos: u128) -> Self {
        self.read_nanos = read_nanos;
        self
    }

    fn tick_collision_risk(&self, lookup_nanos: u128) -> bool {
        if lookup_nanos == 0 {
            return false;
        }
        lookup_nanos.saturating_sub(self.modified_nanos) < TICK_MARGIN_NANOS
    }
}

/// What, if anything, a cached result's freshness can be checked against.
///
/// Three states, not two, because "this tool has no single file" and "this call
/// has a file but we could not stat it" are opposite situations that a
/// `Option<Fingerprint>` would collapse into one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentWitness {
    /// No single file's state can stand for this result — `grep_search` walks a
    /// glob, and there is no one `stat` that speaks for the set. Such entries are
    /// still cached and still guarded by the epoch; they simply cannot earn the
    /// strong claim.
    NotFileScoped,
    /// The file's state when it was read.
    Fingerprint(FileFingerprint),
    /// A fingerprint applies to this call but could not be taken — deleted,
    /// replaced, unreadable, I/O error. Never stored, never served.
    Unavailable,
}

/// Whether an entry may be served, and how strong a claim it has earned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitKind {
    /// Do not serve. Re-run the tool.
    Miss,
    /// Serve, but the claim is only as strong as the epoch — see
    /// [`ToolResultCache::note_shell_ran`].
    Graded,
    /// Serve, and the filesystem says this specific file is unchanged.
    Verified,
}

impl ContentWitness {
    /// Match an entry's witness (`self`) against the one presented now.
    ///
    /// Hit decisions are made HERE, by this match, and never by the derived `==`
    /// on this type. The derive exists (it is useful in tests and for `Copy`
    /// ergonomics) and that is exactly the hazard: derived equality makes
    /// `Unavailable == Unavailable` TRUE, so a lookup written as
    /// `entry.witness == now` would read two FAILED stats as "unchanged" and serve
    /// a strong-looking hit precisely when the filesystem refused to answer. The
    /// first arm below intercepts both `Unavailable` orderings before any equality
    /// is consulted. That is the single most likely way to get this feature
    /// backwards, so both failure directions are spelled out and tested by name.
    #[must_use]
    pub fn hit_kind(self, now: Self) -> HitKind {
        match (self, now) {
            (Self::Unavailable, _) | (_, Self::Unavailable) => HitKind::Miss,
            (Self::NotFileScoped, Self::NotFileScoped) => HitKind::Graded,
            (Self::Fingerprint(then), Self::Fingerprint(ref now_fp)) if then == *now_fp => {
                if then.tick_collision_risk(now_fp.read_nanos) {
                    HitKind::Graded
                } else {
                    HitKind::Verified
                }
            }
            _ => HitKind::Miss,
        }
    }
}

/// What a cached entry remembers. Deliberately not the content: see the module
/// doc — replaying content is the thing this cache exists not to do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheEntry {
    epoch: u64,
    /// Characters in the result that is sitting in the session history.
    result_chars: usize,
    /// The file state this entry stands for, if any. See [`ContentWitness`].
    witness: ContentWitness,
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
    /// `now` is the file state the CALLER just observed, taken alongside the read
    /// it is about to make — never stat'd here. See the module doc and chela#137.
    #[must_use]
    pub fn lookup(&mut self, tool: &str, input: &Value, now: ContentWitness) -> Option<String> {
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
        let hit = match self.entries.get(&key) {
            Some(entry) if entry.epoch == self.current_epoch => match entry.witness.hit_kind(now) {
                HitKind::Miss => None,
                kind => Some((entry.result_chars, kind)),
            },
            _ => None,
        };
        match hit {
            Some((result_chars, kind)) => {
                self.stats.hits += 1;
                // A verified fingerprint earns the strong claim REGARDLESS of
                // `shell_ran`: the hedge exists because a detached job may have
                // written something chela cannot see, and an unchanged stat is
                // direct evidence that this particular file was not one of them.
                let verified = kind == HitKind::Verified;
                Some(stub_for(
                    tool,
                    input,
                    result_chars,
                    self.shell_ran,
                    verified,
                ))
            }
            None => {
                self.stats.misses += 1;
                None
            }
        }
    }

    /// Record that `tool` with `input` produced a result of `result_chars`.
    ///
    /// The caller decides eligibility, because the caller is what knows whether
    /// the result errored or was truncated. This only enforces the tool policy.
    pub fn remember(
        &mut self,
        tool: &str,
        input: &Value,
        result_chars: usize,
        witness: ContentWitness,
    ) {
        if cache_policy_for(tool) != CachePolicy::Cacheable || self.disabled_for_run {
            return;
        }
        // An entry whose freshness can never be checked is an entry that can never
        // be served, so storing it would only cost memory and invite a future
        // reader to "fix" the lookup into serving it.
        if witness == ContentWitness::Unavailable {
            return;
        }
        self.entries.insert(
            (tool.to_string(), canonical_input(input)),
            CacheEntry {
                epoch: self.current_epoch,
                result_chars,
                witness,
            },
        );
    }

    /// chela#38: the epoch now, taken when a parallel read batch starts.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.current_epoch
    }

    /// chela#38: [`Self::remember`] for a read that ran inside a batch started at
    /// `started`. Invalidation is per batch: if anything retired the cache while the
    /// batch ran, its results are dropped, never stored under an epoch they did not
    /// read in.
    pub fn remember_from(
        &mut self,
        started: u64,
        tool: &str,
        input: &Value,
        result_chars: usize,
        witness: ContentWitness,
    ) {
        if started == self.current_epoch {
            self.remember(tool, input, result_chars, witness);
        }
    }
}

/// chela#38: whether two calls are the same cache entry (same tool, same canonical
/// input), so a parallel batch can defer a repeat until the first one is stored.
#[must_use]
pub fn same_call(tool_a: &str, input_a: &Value, tool_b: &str, input_b: &Value) -> bool {
    tool_a == tool_b && canonical_input(input_a) == canonical_input(input_b)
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
fn stub_for(
    tool: &str,
    input: &Value,
    result_chars: usize,
    shell_ran: bool,
    verified: bool,
) -> String {
    // Three tiers, because there are three genuinely different states of knowledge.
    //
    // `verified` outranks `shell_ran`: the hedge exists because a detached job may
    // have written something chela never saw, and an unchanged fingerprint is
    // direct evidence that THIS file was not one of them. It is deliberately
    // phrased as what the filesystem REPORTS rather than as fact — a stat is not a
    // content hash, and two writes inside one mtime granularity that also preserve
    // the length would slip past it. Narrower than the gap it closes, but not zero,
    // and the wording must not outrun it (chela#137).
    // The instrument is named only where it exists. `identity` is a real inode on
    // Unix and a hardcoded 0 everywhere else, so off-Unix the clause "and inode"
    // would be trivially true for ANY two files — telling the model an
    // identity-level check happened when none did. That is the same overclaim
    // class this tier's wording was rewritten to remove; naming one fewer
    // instrument is the honest side to err on.
    #[cfg(unix)]
    let instruments = "same size, mtime and inode";
    #[cfg(not(unix))]
    let instruments = "same size and mtime";

    let currency = if verified {
        format!(
            "The filesystem reports it unchanged since that read — {instruments}. That is what \
             `stat` sees, not proof the bytes are identical: a timestamp-preserving rewrite \
             (`cp -p`, `rsync -a`) is invisible to it."
        )
    } else if shell_ran {
        "No tool call since has modified it, but this run has executed shell commands, and a \
         shell command can leave work running after it returns — re-read if you need this to be \
         current."
            .to_string()
    } else {
        "No tool call since has modified anything.".to_string()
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
    // chela#610: monitor cache policies + render budgets.
    #[test]
    fn ac13_monitor_cache_policies() {
        use super::cache_policy_for;
        assert_eq!(
            cache_policy_for("monitor_start"),
            super::CachePolicy::Mutates
        );
        assert_eq!(
            cache_policy_for("monitor_stop"),
            super::CachePolicy::Mutates
        );
        assert_eq!(cache_policy_for("monitor_check"), super::CachePolicy::Inert);
    }

    #[test]
    fn ac25_monitor_render_budgets() {
        let b = crate::render::ToolOutputBudgets::default();
        assert_eq!(b.configured_budget("monitor_check"), Some(40_000));
        assert_eq!(b.configured_budget("monitor_start"), Some(20_000));
        assert_eq!(b.configured_budget("monitor_stop"), Some(20_000));
    }

    use super::{cache_policy_for, CachePolicy, ContentWitness, FileFingerprint, ToolResultCache};

    /// A stable stat-guard witness for the tests that are not about the guard
    /// itself. Named so a reader can see at a glance which calls are
    /// fingerprint-scoped; the guard's own behaviour is tested separately below.
    const FP: ContentWitness = ContentWitness::Fingerprint(FileFingerprint::new(7, 7, 7));
    use serde_json::json;

    fn read(path: &str) -> serde_json::Value {
        json!({ "path": path })
    }

    #[test]
    fn read_only_tools_are_cacheable_and_mutating_ones_are_not() {
        assert_eq!(cache_policy_for("read_file"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("read_files"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("grep_search"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("glob_search"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("http_fetch"), CachePolicy::Cacheable);
        assert_eq!(cache_policy_for("edit_file"), CachePolicy::Mutates);
        assert_eq!(cache_policy_for("bash"), CachePolicy::Mutates);
        assert_eq!(cache_policy_for("write_file"), CachePolicy::Mutates);
        assert_eq!(cache_policy_for("done"), CachePolicy::Inert);
        assert_eq!(cache_policy_for("web_search"), CachePolicy::Inert);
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
        cache.remember("not_a_tool", &read("a.rs"), 5_000, FP);
        assert!(cache.lookup("not_a_tool", &read("a.rs"), FP).is_none());
    }

    #[test]
    fn a_repeated_call_hits_and_a_first_call_misses() {
        let mut cache = ToolResultCache::new();

        assert!(cache.lookup("read_file", &read("a.rs"), FP).is_none());
        cache.remember("read_file", &read("a.rs"), 5_000, FP);
        assert!(cache.lookup("read_file", &read("a.rs"), FP).is_some());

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

        cache.remember("read_file", &one, 5_000, FP);
        assert!(
            cache.lookup("read_file", &other, FP).is_some(),
            "the same call spelled differently must be one entry"
        );
    }

    #[test]
    fn different_slices_of_one_file_are_different_entries() {
        let mut cache = ToolResultCache::new();
        let first = json!({ "path": "a.rs", "offset": 0, "limit": 20 });
        let second = json!({ "path": "a.rs", "offset": 200, "limit": 20 });

        cache.remember("read_file", &first, 5_000, FP);
        assert!(
            cache.lookup("read_file", &second, FP).is_none(),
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
        cache.remember("read_file", &read("a.rs"), 5_000, FP);
        cache.remember("read_file", &read("b.rs"), 5_000, FP);

        cache.bump_epoch();

        assert!(cache.lookup("read_file", &read("a.rs"), FP).is_none());
        assert!(
            cache.lookup("read_file", &read("b.rs"), FP).is_none(),
            "an unrelated file's entry must be retired too — that is the trade"
        );
        assert_eq!(cache.stats().epoch_bumps, 1);
    }

    #[test]
    fn a_stub_names_the_exact_slice_and_never_more() {
        let mut cache = ToolResultCache::new();
        let sliced = json!({ "path": "src/big.rs", "offset": 200, "limit": 60 });
        cache.remember("read_file", &sliced, 51_204, FP);

        let stub = cache.lookup("read_file", &sliced, FP).expect("hit");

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
        cache.remember("grep_search", &search, 900, ContentWitness::NotFileScoped);

        let stub = cache
            .lookup("grep_search", &search, ContentWitness::NotFileScoped)
            .expect("hit");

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
        //
        // Exercised through `grep_search`, because since chela#137 that is the only
        // tool this tier can reach: a `read_file` hit REQUIRES matching
        // fingerprints, and matching fingerprints earn the stronger claim. The
        // epoch-only wording survives for the tool no single `stat` speaks for.
        let mut cache = ToolResultCache::new();
        let call = json!({ "pattern": "TODO" });
        cache.remember("grep_search", &call, 100, ContentWitness::NotFileScoped);
        let stub = cache
            .lookup("grep_search", &call, ContentWitness::NotFileScoped)
            .expect("hit");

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
        cache.remember("read_file", &read("a.rs"), 5_000, FP);
        assert!(cache.lookup("read_file", &read("a.rs"), FP).is_some());

        cache.disable_for_run();

        assert!(
            cache.lookup("read_file", &read("a.rs"), FP).is_none(),
            "a disabled cache must not serve"
        );
        cache.remember("read_file", &read("b.rs"), 5_000, FP);
        assert!(
            cache.lookup("read_file", &read("b.rs"), FP).is_none(),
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
        cache.remember("read_file", &read("src/big.rs"), 51_204, FP);
        let stub = cache
            .lookup("read_file", &read("src/big.rs"), FP)
            .expect("hit");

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
        assert!(cache
            .lookup("bash", &json!({ "command": "ls" }), FP)
            .is_none());
        assert!(cache
            .lookup("done", &json!({ "summary": "x" }), FP)
            .is_none());

        let stats = cache.stats();
        assert_eq!((stats.hits, stats.misses), (0, 0));
    }

    #[test]
    fn two_unavailable_fingerprints_never_compare_equal() {
        // HC-1, and the single most likely way to get this feature backwards. The
        // idiomatic `Option`-and-`==` makes `None == None` TRUE, so two FAILED
        // stats would read as "unchanged" and serve a confident hit at exactly the
        // moment the filesystem refused to answer. Both directions asserted.
        use super::{ContentWitness::*, HitKind};

        assert_eq!(Unavailable.hit_kind(Unavailable), HitKind::Miss);
        assert_eq!(Unavailable.hit_kind(FP), HitKind::Miss);
        assert_eq!(FP.hit_kind(Unavailable), HitKind::Miss);

        // And it must not be servable through the cache either, not merely through
        // the comparison.
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("a.rs"), 5_000, Unavailable);
        assert!(
            cache
                .lookup("read_file", &read("a.rs"), Unavailable)
                .is_none(),
            "an unavailable fingerprint must never serve a hit"
        );
    }

    #[test]
    fn a_changed_fingerprint_is_a_miss() {
        let mut cache = ToolResultCache::new();
        let later = ContentWitness::Fingerprint(FileFingerprint::new(8, 8, 7));
        cache.remember("read_file", &read("a.rs"), 5_000, FP);

        assert!(
            cache.lookup("read_file", &read("a.rs"), later).is_none(),
            "a file whose stat moved must be re-read, not stubbed"
        );
    }

    #[test]
    fn a_matching_fingerprint_earns_the_strong_claim_even_after_a_shell_command() {
        // The whole point of chela#137. The hedge exists because a detached job may
        // have written something chela never saw; an unchanged fingerprint is direct
        // evidence that THIS file was not one of them.
        let mut cache = ToolResultCache::new();
        cache.note_shell_ran();
        cache.remember("read_file", &read("a.rs"), 5_000, FP);

        let stub = cache.lookup("read_file", &read("a.rs"), FP).expect("hit");

        assert!(
            stub.contains("filesystem reports it unchanged"),
            "a verified hit must earn the strong claim: {stub}"
        );
        assert!(
            !stub.contains("shell command can leave work running"),
            "the hedge must not survive a verified fingerprint: {stub}"
        );
    }

    #[test]
    fn the_strong_claim_says_what_the_filesystem_reports_not_what_is_true() {
        // AC7. A stat is not a content hash — two writes inside one mtime
        // granularity that also preserve length slip past it. The wording must not
        // outrun the instrument.
        let mut cache = ToolResultCache::new();
        cache.remember("read_file", &read("a.rs"), 5_000, FP);
        let stub = cache.lookup("read_file", &read("a.rs"), FP).expect("hit");

        assert!(stub.contains("The filesystem reports"));
        assert!(
            stub.contains("same size, mtime and inode"),
            "the claim must name the instrument it rests on: {stub}"
        );
        // The part AC7 actually turns on. An earlier wording ended "so its contents
        // still stand", which asserts byte identity — and a timestamp-preserving
        // rewrite (`cp -p`, `rsync -a`, `touch -r`) falsifies that deterministically,
        // while ordinary same-length rewrites collided 12/2000 on ext4 here. The
        // claim must stop at what `stat` saw and name the gap.
        assert!(
            !stub.contains("contents still stand"),
            "the claim must not assert byte identity, only what stat reports: {stub}"
        );
        assert!(
            stub.contains("not proof the bytes are identical"),
            "the claim must name its own limit: {stub}"
        );
    }

    #[test]
    fn a_grep_search_hit_is_never_upgraded_by_the_stat_guard() {
        // AC4. No single stat speaks for a glob, so grep_search keeps the graded
        // stub. Asserted so a later "the guard works, generalise it" change has to
        // delete a test that says why it must not.
        let mut cache = ToolResultCache::new();
        cache.note_shell_ran();
        let call = json!({ "pattern": "TODO", "path": "crates/" });
        cache.remember("grep_search", &call, 900, ContentWitness::NotFileScoped);

        let stub = cache
            .lookup("grep_search", &call, ContentWitness::NotFileScoped)
            .expect("hit");

        assert!(
            stub.contains("shell command can leave work running"),
            "grep_search must keep the hedge: {stub}"
        );
        assert!(
            !stub.contains("filesystem reports it unchanged"),
            "no single stat speaks for a glob: {stub}"
        );
    }

    #[test]
    fn a_call_that_changes_shape_between_read_and_lookup_is_a_miss() {
        use super::{ContentWitness::*, HitKind};
        assert_eq!(NotFileScoped.hit_kind(FP), HitKind::Miss);
        assert_eq!(FP.hit_kind(NotFileScoped), HitKind::Miss);
    }

    #[test]
    fn the_hit_rate_is_zero_when_nothing_was_looked_up() {
        assert!((ToolResultCache::new().stats().hit_rate_pct() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn tick_collision_downgrades_to_graded() {
        use super::{ContentWitness, FileFingerprint, HitKind};
        let mtime = 1_000_000_000_000u128;
        let fp = FileFingerprint::new(mtime, 100, 1);
        let stored = ContentWitness::Fingerprint(fp);
        let close_lookup = ContentWitness::Fingerprint(fp.with_read_time(mtime + 500_000_000));
        assert_eq!(stored.hit_kind(close_lookup), HitKind::Graded);
        let distant_lookup = ContentWitness::Fingerprint(fp.with_read_time(mtime + 2_000_000_000));
        assert_eq!(stored.hit_kind(distant_lookup), HitKind::Verified);
    }

    /// chela#38: a batch result is stored only under the epoch its batch started in.
    #[test]
    fn a_batch_result_is_dropped_when_the_epoch_moved_while_it_ran() {
        let mut cache = ToolResultCache::new();
        let started = cache.epoch();
        cache.remember_from(started, "read_file", &read("a.rs"), 10, FP);
        assert!(cache.lookup("read_file", &read("a.rs"), FP).is_some());
        let started = cache.epoch();
        cache.bump_epoch();
        cache.remember_from(started, "read_file", &read("b.rs"), 10, FP);
        assert!(
            cache.lookup("read_file", &read("b.rs"), FP).is_none(),
            "a read that overlapped an invalidation must not be stored"
        );
    }

    #[test]
    fn same_call_compares_the_canonical_input_and_the_tool() {
        let one = json!({ "path": "a.rs", "limit": 1 });
        let other: serde_json::Value =
            serde_json::from_str(r#"{ "limit": 1, "path": "a.rs" }"#).expect("parses");
        assert!(super::same_call("read_file", &one, "read_file", &other));
        assert!(!super::same_call("read_file", &one, "grep_search", &one));
        assert!(!super::same_call(
            "read_file",
            &one,
            "read_file",
            &read("a.rs")
        ));
    }
}
