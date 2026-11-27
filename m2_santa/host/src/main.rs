use methods::{K1_ELF, K1_ID, R1_ELF, R1_ID};
use risc0_zkvm::{default_prover, ExecutorEnv};
use std::time::Instant;

// Santa's published keys (uncompressed SEC1: 04 || x || y, from the facilitator's x/y values).
const SANTA_K1: &str = "040737cd3e222e9282a1a9bcd2c77a632da5529022c16d1b21730fd98fec0a8d9623d8b6beac4372014d08a840a169ddc54f87a6f58377fd834d6c3f736fc23771";
const SANTA_R1: &str = "048dfcb407f8562edf0929f1c49337ee1690f9991a8133b821433209f761d43cb6cd0e503cdf5f19cab9ceb0109edcc42e6caafc51bdb4e60fac479f34cc81086f";

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // `cargo run --release -- <k1|r1> <ciphertext_hex> <signature_hex> <signer_pubkey_hex> <key>`
    // key: decimal or 0x-hex byte. Negative test: flip one ciphertext hex char — proving must panic.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [curve, ct, sig, vk, key] = &args[..] else {
        panic!("usage: host <k1|r1> <ciphertext_hex> <signature_hex> <signer_pubkey_hex> <key>");
    };
    let (elf, image_id, santa_key) = match curve.as_str() {
        "k1" => (K1_ELF, K1_ID, SANTA_K1),
        "r1" => (R1_ELF, R1_ID, SANTA_R1),
        _ => panic!("curve must be k1 (secp256k1, Option A) or r1 (secp256r1, Option B)"),
    };
    let ciphertext = hex::decode(ct).expect("ciphertext must be hex");
    let sig = hex::decode(sig).expect("signature must be hex");
    let vk = hex::decode(vk).expect("pubkey must be hex");
    let key: u8 = match key.strip_prefix("0x") {
        Some(h) => u8::from_str_radix(h, 16),
        None => key.parse(),
    }
    .expect("key must be a byte");

    let env = ExecutorEnv::builder()
        .write(&(ciphertext, sig, vk, key))
        .unwrap()
        .build()
        .unwrap();

    let t = Instant::now();
    let prove_info = default_prover().prove(env, elf).unwrap();
    let prove_time = t.elapsed();
    let receipt = prove_info.receipt;

    let t = Instant::now();
    receipt.verify(image_id).unwrap();
    let verify_time = t.elapsed();

    // Verifier side: a valid receipt only proves "the key in the journal signed this ciphertext".
    // It is Santa's gift only if that key is Santa's published key — anyone can sign with their own.
    let (gift, public_vk): (Vec<u8>, Vec<u8>) = receipt.journal.decode().unwrap();
    let public_vk = hex::encode(public_vk);
    let from_santa = public_vk == santa_key;

    println!("signer key   : {public_vk}");
    println!("from Santa   : {}", if from_santa { "YES" } else { "NO, reject: not Santa's key" });
    println!("gift         : {}", String::from_utf8_lossy(&gift).trim_end_matches(['\0', ' ']));
    println!("user cycles  : {}", prove_info.stats.user_cycles);
    println!("total cycles : {}", prove_info.stats.total_cycles);
    println!("segments     : {}", prove_info.stats.segments);
    println!("prove time   : {prove_time:?}");
    println!("verify time  : {verify_time:?}");
    println!("proof size   : {} B", bincode::serialize(&receipt).unwrap().len());
}
