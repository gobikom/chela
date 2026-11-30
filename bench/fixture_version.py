"""The fixture digest algorithm version, defined once: run.py writes it into every record
(fixture_digest_version) and report.py compares against it, so the two cannot drift (#1061)."""

# The algorithm of run.fixture_digest; bump it with any change to what the digest covers. 2:
# executable bits and empty directories (PR #1031); a digest without a version predates that.
FIXTURE_DIGEST_VERSION = 2
