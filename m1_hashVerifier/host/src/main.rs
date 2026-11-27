use methods::{FACTORS_ELF, FACTORS_ID};
use risc0_zkvm::{default_prover, ExecutorEnv};
use sha2::{Digest, Sha256};
use std::time::Instant;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // `cargo run --release -- [preimage] [k]`; defaults to "hello zk" 1.
    let mut args = std::env::args().skip(1);
    let preimage = args.next().unwrap_or("hello zk".into()).into_bytes();
    let k: u32 = args.next().map_or(1, |s| s.parse().expect("k must be u32"));

    // Published target digest, computed natively outside the zkVM.
    let mut target: [u8; 32] = Sha256::digest(&preimage).into();
    for _ in 1..k {
        target = Sha256::digest(target).into();
    }

    let env = ExecutorEnv::builder()
        .write(&(preimage, k))
        .unwrap()
        .build()
        .unwrap();

    let t = Instant::now();
    let prove_info = default_prover().prove(env, FACTORS_ELF).unwrap();
    let prove_time = t.elapsed();
    let receipt = prove_info.receipt;

    let t = Instant::now();
    receipt.verify(FACTORS_ID).unwrap();
    let verify_time = t.elapsed();

    // Verifier side: the journal must match the published target.
    let (public_k, digest): (u32, [u8; 32]) = receipt.journal.decode().unwrap();
    assert_eq!((public_k, digest), (k, target), "journal does not match published target");

    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    println!("k            : {public_k}");
    println!("digest       : {hex}");
    println!("user cycles  : {}", prove_info.stats.user_cycles);
    println!("total cycles : {}", prove_info.stats.total_cycles);
    println!("segments     : {}", prove_info.stats.segments);
    println!("prove time   : {prove_time:?}");
    println!("verify time  : {verify_time:?}");
    println!("proof size   : {} B", bincode::serialize(&receipt).unwrap().len());
}
