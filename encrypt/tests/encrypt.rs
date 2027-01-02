// encrypt = crate; elliptic::keys = module path

// Our implimentation for generating keys for encryption
use encrypt::elliptic::keys::{Generate, KeyPair};

// Deterministic RNG, the same seed will always give the same output
use rand::rngs::ChaCha20Rng;

// This is an OS random source I used
use rand::rngs::SysRng;


// Test that the same seed will generate the same key
#[test]
fn same_seed_same_key() {
    // The seed is an unsigned 8 bit int 32 bytes long
    // We have to use this for the seed because ChaCha20's RNG seed type is defined that way
    // The Ed25519 works with 256 bit numbers in its math
    let seed = [0u8; 32];


    // Generate 2 key pairs using the same seed with our generate_from_seed method
    let first_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::generate_from_seed::<
            ChaCha20Rng,
        >(seed);

    let second_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::generate_from_seed::<
            ChaCha20Rng,
        >(seed);

    // Check that the public keys from each key pair are equal
    assert_eq!(first_key_pair.pub_key, second_key_pair.pub_key);
}

// Test that 2 public keys don't match if they have different seeds
#[test]
fn different_seed_different_keys() {

    // Get 2 different seed ints
    let seed1 = [0u8; 32];
    let seed2 = [2u8; 32];


    // Generate 2 key pairs using the same seed with our generate_from_seed method
    let first_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::generate_from_seed::<
            ChaCha20Rng,
        >(seed1);
    let second_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::generate_from_seed::<
            ChaCha20Rng,
        >(seed2);

    // These should never equal each other
    assert_ne!(first_key_pair.pub_key, second_key_pair.pub_key);
}


// Use random seeds generated from our system to make sure that 2 random seeds never have the same public key
#[test]
fn different_key_generated() {
    // Random system generator
    let mut seed_source = SysRng;

    // Generate 2 key pairs using the try_generate method instead to use the random system seeds
    let first_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::try_generate::<
            ChaCha20Rng,
            SysRng,
        >(&mut seed_source)
        .unwrap();
    let second_key_pair =
        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>::try_generate::<
            ChaCha20Rng,
            SysRng,
        >(&mut seed_source)
        .unwrap();

    // The 2 key pairs should not have the same public key
    assert_ne!(first_key_pair.pub_key, second_key_pair.pub_key);
}
