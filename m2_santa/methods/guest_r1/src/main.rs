use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey}; // ECDSA secp256r1 / P-256 (Option B)
use risc0_zkvm::guest::env;

fn main() {
    let (ciphertext, sig_bytes, vk_bytes, key): (Vec<u8>, Vec<u8>, Vec<u8>, u8) = env::read();
    let vk = VerifyingKey::from_sec1_bytes(&vk_bytes).unwrap();
    let sig = Signature::from_slice(&sig_bytes).unwrap();
    vk.verify(&ciphertext, &sig).unwrap(); // signature stays private
    let gift: Vec<u8> = ciphertext.iter().map(|c| c ^ key).collect();
    // public: gift + issuer key, normalized to uncompressed SEC1 (04||x||y) so the verifier can
    // compare it byte-for-byte with Santa's published x/y whatever encoding the prover passed.
    env::commit(&(gift, vk.to_encoded_point(false).as_bytes().to_vec()));
}
