//! Compares the library with the independent Python reference, step by step.

use std::{env, fs};
use verified_approval::{Approved, State, Verdict};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    assert!(s.len() % 2 == 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn verdicts(s: &str) -> Vec<Verdict> {
    s.chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_digit(4).unwrap())
        .map(|d| Verdict { classical: d & 1 != 0, pq: d & 2 != 0 })
        .collect()
}

/// Returns how many commands were accepted and how many were rejected.
fn replay(text: &str) -> (usize, usize) {
    let (mut name, mut state, mut yes, mut no) = ("", None::<State>, 0, 0);
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "case" => name = line,
            "genesis" => {
                state = State::init(&hex(f.get(1).unwrap())).ok();
                assert_eq!(state.is_some(), *f.last().unwrap() == "accept", "{name}: genesis");
            }
            "command" => {
                let s = state.as_ref().unwrap();
                let (bytes, v) = (hex(f[1]), verdicts(f[2]));
                let result = s.step(&bytes, &v);
                assert_eq!(result.is_ok(), f[3] == "accept", "{name}: got {:?}", result.as_ref().err());
                match result {
                    Ok((next, approved)) => {
                        match approved {
                            Approved::Payload { number, digest } => {
                                assert_eq!(&bytes[..8], b"VAv0AUTH", "{name}: kind");
                                assert_eq!((number, &digest[..]), (next.last_number(), &bytes[56..]), "{name}: payload");
                            }
                            Approved::NewAuthority => assert_eq!(&bytes[..8], b"VAv0ROTA", "{name}: kind"),
                        }
                        assert_eq!(s.checks(&bytes).ok().unwrap().len(), v.len(), "{name}: checks");
                        let a = next.authority();
                        let got = [next.version(), next.last_number(), a.mode as u64, a.threshold as u64];
                        let want: Vec<u64> = f[4..].iter().map(|x| x.parse().unwrap()).collect();
                        assert_eq!(got[..], want[..], "{name}: new state");
                        state = Some(next);
                        yes += 1;
                    }
                    Err(_) => no += 1,
                }
            }
            other => panic!("unknown line: {other}"),
        }
    }
    (yes, no)
}

#[test]
fn fixed_vectors() {
    let text = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/vectors.txt")).unwrap();
    let (yes, no) = replay(&text);
    assert!(yes > 10 && no > 30, "vectors look incomplete: {yes} accepted, {no} rejected");
}

/// Set RANDOM_VECTORS to the output of `reference.py random SEED N`.
#[test]
fn random_vectors() {
    let Ok(path) = env::var("RANDOM_VECTORS") else {
        eprintln!("RANDOM_VECTORS is not set, so nothing was compared");
        return;
    };
    let (yes, no) = replay(&fs::read_to_string(path).unwrap());
    println!("random: {yes} accepted, {no} rejected, no differences");
    assert!(yes > 0 && no > 0);
}
