type EcKey<const N: usize> = [i8; N];

pub struct EllipticCurveKeypair<const N: usize> {
    pub pubkey: EcKey<N>,
    privkey: EcKey<N>
}

pub enum EcKeySize {
    // size literals here are written in terms of key primitive bit size
    X25519 = (256 / 8)
}
