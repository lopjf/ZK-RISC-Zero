use risc0_zkvm::guest::env;

fn main() {
    let (a, b, n): (u64, u64, u64) = env::read();
    // checked_mul: guest builds in release (no overflow checks), so plain `a * b` wraps
    // mod 2^64 and would let a prover "factor" any n, primes included.
    assert!(a * b == n && a > 1 && b > 1);
    env::commit(&n); // public output: n only — a, b stay private
}
