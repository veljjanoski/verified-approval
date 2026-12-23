//! Demo participants and the commands they sign.
//! Keys are derived from names so that every run is the same. Never do this for real.

use crate::host::Sig;
use ml_dsa::signature::{Keypair, Signer};
use ml_dsa::MlDsa65;
use sha2::{Digest, Sha256};

pub const CLASSICAL: u8 = 1;
pub const PQ: u8 = 2;
pub const HYBRID: u8 = 3;

pub struct Person {
    pub id: u16,
    ed: ed25519_dalek::SigningKey,
    ml: ml_dsa::SigningKey<MlDsa65>,
}

pub fn sha256(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

impl Person {
    pub fn new(id: u16, name: &str) -> Person {
        Person {
            id,
            ed: ed25519_dalek::SigningKey::from_bytes(&sha256(&format!("demo ed25519 {name}"))),
            ml: ml_dsa::SigningKey::from_seed(&sha256(&format!("demo ml-dsa {name}")).into()),
        }
    }

    fn classical_key(&self) -> Vec<u8> {
        self.ed.verifying_key().to_bytes().to_vec()
    }

    fn pq_key(&self) -> Vec<u8> {
        self.ml.verifying_key().encode().to_vec()
    }

    pub fn sign_classical(&self, m: &[u8]) -> Sig {
        Sig { key: self.classical_key(), bytes: self.ed.sign(m).to_bytes().to_vec() }
    }

    pub fn sign_pq(&self, m: &[u8]) -> Sig {
        Sig { key: self.pq_key(), bytes: self.ml.sign(m).encode().to_vec() }
    }
}

/// Everyone listed signs with both of their keys.
pub fn sign(who: &[&Person], m: &[u8]) -> Vec<Sig> {
    who.iter().flat_map(|p| [p.sign_classical(m), p.sign_pq(m)]).collect()
}

/// What an attacker who has broken Ed25519 can add to any message.
pub fn forge_classical(victims: &[&Person], m: &[u8]) -> Vec<Sig> {
    victims.iter().map(|p| p.sign_classical(m)).collect()
}

/// What an attacker who has broken ML-DSA can add to any message.
pub fn forge_pq(victims: &[&Person], m: &[u8]) -> Vec<Sig> {
    victims.iter().map(|p| p.sign_pq(m)).collect()
}

// ---------------------------------------------------------------- Bytes, as in docs/spec.md section 5

pub fn authority(mode: u8, threshold: u8, people: &[&Person]) -> Vec<u8> {
    let mut b = vec![mode, threshold, people.len() as u8];
    for p in people {
        b.extend(p.id.to_be_bytes());
        if mode & CLASSICAL != 0 {
            b.push(1);
            b.extend(p.classical_key());
        }
        if mode & PQ != 0 {
            b.push(2);
            b.extend(p.pq_key());
        }
    }
    b
}

pub fn genesis(domain: &[u8; 32], authority: &[u8]) -> Vec<u8> {
    [b"VAv0GENE", &domain[..], authority].concat()
}

pub fn release(domain: &[u8; 32], version: u64, number: u64, file: &str) -> Vec<u8> {
    [b"VAv0AUTH", &domain[..], &version.to_be_bytes(), &number.to_be_bytes(), &sha256(file)].concat()
}

pub fn rotate(domain: &[u8; 32], version: u64, new: &[u8]) -> Vec<u8> {
    [b"VAv0ROTA", &domain[..], &version.to_be_bytes(), new].concat()
}
