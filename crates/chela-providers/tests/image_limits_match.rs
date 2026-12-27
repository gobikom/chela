//! chela#10: the context estimate and session bound use the wire's own image budget.

#[test]
fn context_image_limits_equal_the_request_budget() {
    use chela_context::compaction::{MAX_ESTIMATED_IMAGES, MAX_SESSION_IMAGE_BYTES};
    use chela_providers::types::{MAX_REQUEST_IMAGES, MAX_REQUEST_IMAGE_BYTES};
    assert_eq!(MAX_ESTIMATED_IMAGES, MAX_REQUEST_IMAGES);
    assert_eq!(MAX_SESSION_IMAGE_BYTES, MAX_REQUEST_IMAGE_BYTES);
}
