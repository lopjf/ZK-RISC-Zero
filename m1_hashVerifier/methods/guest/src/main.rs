use risc0_zkvm::guest::env;
use sha2::{Digest, Sha256};

fn main() {
    // k = 1: plain sha256(preimage). k > 1: hash chain sha256^k(preimage) (challenge extension).
    let (preimage, k): (Vec<u8>, u32) = env::read();
    let mut digest: [u8; 32] = Sha256::digest(&preimage).into();
    for _ in 1..k {
        digest = Sha256::digest(digest).into();
    }
    env::commit(&(k, digest)); // public output: k + digest. k must be public, else prover picks it.
}
