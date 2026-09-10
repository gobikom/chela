use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn generate_ref_id() -> String {
    let cnt = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);

    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(cnt);
    hasher.write_u64(pid);
    hasher.write_u64(now);
    let hash = hasher.finish();
    let top40 = hash >> 24;
    format!("{top40:010x}")
}

pub fn format_ref(id: &str) -> String {
    format!("chela://{id}")
}

pub fn parse_ref(input: &str) -> &str {
    input.strip_prefix("chela://").unwrap_or(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn generated_ids_are_unique_and_10_hex() {
        let mut ids = HashSet::new();
        for _ in 0..1000 {
            let id = generate_ref_id();
            assert_eq!(id.len(), 10, "id should be 10 chars: {id}");
            assert!(
                id.chars().all(|c| c.is_ascii_hexdigit()),
                "id should be hex: {id}"
            );
            assert!(ids.insert(id.clone()), "duplicate id: {id}");
        }
    }

    #[test]
    fn parse_ref_strips_prefix() {
        assert_eq!(parse_ref("chela://abc123"), "abc123");
        assert_eq!(parse_ref("abc123"), "abc123");
    }

    #[test]
    fn format_ref_adds_prefix() {
        assert_eq!(format_ref("abc123"), "chela://abc123");
    }
}
