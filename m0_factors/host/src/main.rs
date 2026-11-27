use methods::{FACTORS_ELF, FACTORS_ID};
use risc0_zkvm::{default_prover, ExecutorEnv};
use std::time::Instant;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // `cargo run --release -- <a> <b> <n>`; defaults to 17 23 391.
    // Negative test: `cargo run --release -- 1 391 391` must panic while proving.
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|s| s.parse().expect("args must be u64"))
        .collect();
    let (a, b, n) = match args[..] {
        [a, b, n] => (a, b, n),
        [] => (17, 23, 391),
        _ => panic!("usage: host [<a> <b> <n>]"),
    };

    let env = ExecutorEnv::builder()
        .write(&(a, b, n))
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

    let public_n: u64 = receipt.journal.decode().unwrap();
    assert_eq!(public_n, n);

    println!("public n     : {public_n}");
    println!("user cycles  : {}", prove_info.stats.user_cycles);
    println!("total cycles : {}", prove_info.stats.total_cycles);
    println!("segments     : {}", prove_info.stats.segments);
    println!("prove time   : {prove_time:?}");
    println!("verify time  : {verify_time:?}");
    println!("proof size   : {} B", bincode::serialize(&receipt).unwrap().len());
}
