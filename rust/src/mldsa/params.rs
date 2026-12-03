//! Parameter sets from FIPS 204 Table 1.

pub const N: usize = 256;
pub const Q: i32 = 8_380_417;
pub const D: u32 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub name: &'static str,
    pub k: usize,
    pub l: usize,
    pub eta: i32,
    pub tau: usize,
    pub beta: i32,
    pub gamma1: i32,
    pub gamma2: i32,
    pub omega: usize,
    /// Collision strength λ in bits; c̃ is λ/4 bytes.
    pub lambda: usize,
}

pub const ML_DSA_44: Params = Params {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1: 1 << 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    lambda: 128,
};

pub const ML_DSA_65: Params = Params {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    lambda: 192,
};

pub const ML_DSA_87: Params = Params {
    name: "ML-DSA-87",
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1: 1 << 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    lambda: 256,
};

impl Params {
    pub const fn c_tilde_bytes(&self) -> usize {
        self.lambda / 4
    }

    /// Bits per coefficient of z: bitlen(2·γ1 − 1).
    pub const fn z_bits(&self) -> u32 {
        if self.gamma1 == 1 << 17 { 18 } else { 20 }
    }

    /// Bits per coefficient of w1: bitlen((q−1)/(2·γ2) − 1).
    pub const fn w1_bits(&self) -> u32 {
        if self.gamma2 == (Q - 1) / 88 { 6 } else { 4 }
    }

    /// Bits per coefficient of s1/s2: bitlen(2·η).
    pub const fn eta_bits(&self) -> u32 {
        if self.eta == 2 { 3 } else { 4 }
    }

    pub const fn public_key_bytes(&self) -> usize {
        32 + 32 * self.k * 10
    }

    pub const fn signature_bytes(&self) -> usize {
        self.c_tilde_bytes() + self.l * 32 * self.z_bits() as usize + self.omega + self.k
    }

    /// Expanded private key size (skEncode), for reference; this crate stores the seed.
    pub const fn secret_key_bytes(&self) -> usize {
        128 + 32 * ((self.k + self.l) * self.eta_bits() as usize + self.k * D as usize)
    }
}
