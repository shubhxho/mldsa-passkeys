//! Constant-time helpers.

/// Compare two byte strings without an early exit. Lengths are not secret.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // Keep the optimizer from turning the loop back into an early-exit compare.
    core::hint::black_box(diff) == 0
}
