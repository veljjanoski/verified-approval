//! An example host: it stores the state and checks the signatures.
//! None of this is verified. The library trusts its verdicts (assumption A1).

use ml_dsa::signature::Verifier as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use sha2::{Digest, Sha256};
use verified_approval::{Approved, Reject, State, Verdict};

/// A signature and the public key it claims to be from.
#[derive(Clone)]
pub struct Sig {
    pub key: Vec<u8>,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The library rejected the command.
    Rejected(Reject),
    /// The command is genuine, but it does not approve this file.
    WrongFile,
    /// Nobody needs this many signatures. Checking them all would waste time.
    TooManySignatures,
}

impl From<Reject> for Refused {
    fn from(r: Reject) -> Refused {
        Refused::Rejected(r)
    }
}

pub struct Host {
    pub state: State,
}

impl Host {
    pub fn new(genesis: &[u8]) -> Result<Host, Reject> {
        Ok(Host { state: State::init(genesis)? })
    }

    /// Checks the signatures, lets the verified library decide, and makes sure the
    /// approval is for `file`. Use `None` for a change of the group.
    ///
    /// The state only changes if the file is right. Otherwise someone could pair a
    /// genuine approval with a bad file and use up its number.
    pub fn submit(&mut self, command: &[u8], sigs: &[Sig], file: Option<&[u8]>) -> Result<(), Refused> {
        let checks = self.state.checks(command)?;
        if sigs.len() > 2 * checks.len() {
            return Err(Refused::TooManySignatures);
        }
        let verdicts: Vec<Verdict> = checks
            .iter()
            .map(|c| Verdict {
                classical: any_valid(ed25519_valid, &c.classical, command, sigs),
                pq: any_valid(ml_dsa_valid, &c.pq, command, sigs),
            })
            .collect();
        let (next, approved) = self.state.step(command, &verdicts)?;
        match (approved, file) {
            (Approved::Payload { digest, .. }, Some(file)) if digest[..] == Sha256::digest(file)[..] => {}
            (Approved::NewAuthority, None) => {}
            _ => return Err(Refused::WrongFile),
        }
        // A real host now saves the new state and the approved digest safely, and
        // then installs the file. If it crashes in between, the saved digest tells
        // it what to finish, because the same command is not accepted twice.
        self.state = next;
        Ok(())
    }
}

type Check = fn(&[u8], &[u8], &[u8]) -> Option<bool>;

fn any_valid(check: Check, key: &[u8], message: &[u8], sigs: &[Sig]) -> bool {
    // An empty key means the mode does not require this class.
    !key.is_empty()
        && sigs.iter().any(|s| s.key == key && check(key, message, &s.bytes).unwrap_or(false))
}

pub fn ed25519_valid(key: &[u8], message: &[u8], sig: &[u8]) -> Option<bool> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().ok()?).ok()?;
    // One key must not be usable under two different encodings.
    if vk.to_edwards().compress().to_bytes() != key {
        return Some(false);
    }
    let sig = ed25519_dalek::Signature::from_slice(sig).ok()?;
    Some(vk.verify_strict(message, &sig).is_ok())
}

pub fn ml_dsa_valid(key: &[u8], message: &[u8], sig: &[u8]) -> Option<bool> {
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(key).ok()?);
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig).ok()?;
    Some(vk.verify(message, &sig).is_ok())
}
