

pub struct KeyPair<P, S> {
    pub pub_key: P,
    priv_key: S
}


pub trait Generate<R, P, S>
        where R: rand::SeedableRng + rand::CryptoRng + ?Sized {

    fn try_generate<T: rand::TryRng + ?Sized>(
        base_rng: &mut T
    ) -> Result<KeyPair<P, S>, <R as rand::TryRng>::Error>;

    fn generate_from_seed(
        seed: <R as rand::SeedableRng>::Seed,
    ) -> KeyPair<P, S>;
}

impl<R> Generate<R, ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey> 
    for KeyPair<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>
    where R: rand::SeedableRng + rand::CryptoRng + ?Sized {

    fn try_generate<T: rand::TryRng + ?Sized>(
        base_rng: &mut T
    ) -> Result<KeyPair<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey>, <R as rand::TryRng>::Error> {
        let mut rng = <R as rand::SeedableRng>::try_from_rng(base_rng).unwrap();

        let priv_key = ed25519_dalek::SigningKey::generate(&mut rng);
        let pub_key = priv_key.verifying_key();

        Ok(KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey> {
            pub_key: pub_key,
            priv_key: priv_key
        })
    }

    fn generate_from_seed(
        seed: <R as rand::SeedableRng>::Seed,
    ) -> KeyPair<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey> {
        let mut rng = <R as rand::SeedableRng>::from_seed(seed);

        let priv_key = ed25519_dalek::SigningKey::generate(&mut rng);
        let pub_key = priv_key.verifying_key();

        KeyPair::<ed25519_dalek::VerifyingKey, ed25519_dalek::SigningKey> {
            pub_key: pub_key,
            priv_key: priv_key
        }
    }
}

impl<R> Generate<R, x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret> 
    for KeyPair<x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret>
        where R: rand::SeedableRng + rand::CryptoRng + ?Sized {

    fn try_generate<T: rand::TryRng + ?Sized>(
        base_rng: &mut T
    ) -> Result<KeyPair<x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret>, <R as rand::TryRng>::Error> {
        let mut rng = <R as rand::SeedableRng>::try_from_rng(base_rng).unwrap();

        let priv_key = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let pub_key = x25519_dalek::PublicKey::from(&priv_key);

        Ok(KeyPair::<x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret> {
            pub_key: pub_key,
            priv_key: priv_key
        })
    }

    fn generate_from_seed(
        seed: <R as rand::SeedableRng>::Seed,
    ) -> KeyPair<x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret> {
        let mut rng = <R as rand::SeedableRng>::from_seed(seed);

        let priv_key = x25519_dalek::EphemeralSecret::random_from_rng(&mut rng);
        let pub_key = x25519_dalek::PublicKey::from(&priv_key);

        KeyPair::<x25519_dalek::PublicKey, x25519_dalek::EphemeralSecret> {
            pub_key: pub_key,
            priv_key: priv_key
        }
    }
}

