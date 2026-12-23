//! A release-signing group moves from Ed25519 to hybrid to post-quantum keys
//! while an attacker tries to take over at every stage.
//!
//!   cargo run --release -p demo           the story; fails if any outcome is unexpected
//!   cargo run --release -p demo -- time   how long the verified part takes

mod host;
mod people;

use host::{Host, Refused, Sig};
use people::*;
use std::time::Instant;
use verified_approval::{Reject, Verdict};

/// Submits a command and stops the demo if the outcome is not the expected one.
/// `file` is what arrives with the command, or `None` for a change of the group.
fn expect(who: &mut Host, what: &str, file: Option<&str>, command: &[u8], sigs: &[Sig], want: Result<(), Refused>) {
    let got = who.submit(command, sigs, file.map(str::as_bytes));
    let text = match &got {
        Ok(()) => "ACCEPTED".to_string(),
        Err(Refused::Rejected(e)) => format!("rejected ({e:?})"),
        Err(e) => format!("rejected ({e:?})"),
    };
    println!("  {what:<62} {text}");
    assert_eq!(got, want, "unexpected outcome: {what}");
}

fn story() {
    let d = sha256("demo project");
    let (alice, bob, carol) = (&Person::new(1, "alice"), &Person::new(2, "bob"), &Person::new(3, "carol"));
    let mallory = &Person::new(1, "mallory");
    let team = &[alice, bob, carol];
    let no = |r| Err(Refused::Rejected(r));
    let no_quorum = no(Reject::NoQuorum);

    println!("\n1. Alice, Bob and Carol sign releases with Ed25519. Any two are enough.");
    let start = genesis(&d, &authority(CLASSICAL, 2, team));
    let updated = &mut Host::new(&start).unwrap();
    let forgotten = &mut Host::new(&start).unwrap(); // a device that will miss the migration
    let r1 = release(&d, 1, 1, "app 1.0");
    expect(updated, "Alice and Bob approve app 1.0", Some("app 1.0"), &r1, &sign(&[alice, bob], &r1), Ok(()));
    expect(forgotten, "the same, on a device that will soon go offline", Some("app 1.0"), &r1, &sign(&[alice, bob], &r1), Ok(()));
    let m = release(&d, 1, 2, "malware");
    expect(updated, "ATTACK: Alice alone approves malware", Some("malware"), &m, &sign(&[alice], &m), no_quorum);
    expect(updated, "ATTACK: Alice signs the malware twice", Some("malware"), &m, &sign(&[alice, alice], &m), no_quorum);
    expect(updated, "ATTACK: replay the approval of app 1.0", Some("app 1.0"), &r1, &sign(&[alice, bob], &r1), no(Reject::OldNumber));

    println!("\n2. The group moves to hybrid: every signer now needs both signatures.");
    let hybrid = rotate(&d, 1, &authority(HYBRID, 2, team));
    expect(updated, "ATTACK: Alice alone changes the group", None, &hybrid, &sign(&[alice], &hybrid), no_quorum);
    expect(updated, "Bob and Carol approve the move", None, &hybrid, &sign(&[bob, carol], &hybrid), Ok(()));
    let r2 = release(&d, 2, 1, "app 2.0");
    expect(updated, "Alice and Carol approve app 2.0", Some("app 2.0"), &r2, &sign(&[alice, carol], &r2), Ok(()));
    let r = release(&d, 2, 2, "app 2.1");
    let s = sign(&[alice, bob], &r);
    expect(updated, "ATTACK: genuine approval of app 2.1, but the file is malware", Some("malware"), &r, &s, Err(Refused::WrongFile));
    let junk = vec![s[0].clone(); 1000];
    expect(updated, "ATTACK: waste time with a thousand copies of a signature", Some("app 2.1"), &r, &junk, Err(Refused::TooManySignatures));
    expect(updated, "the same approval with the real app 2.1", Some("app 2.1"), &r, &s, Ok(()));
    let old = release(&d, 1, 9, "app 1.9");
    expect(updated, "ATTACK: use an approval made for the old group", Some("app 1.9"), &old, &sign(team, &old), no(Reject::WrongVersion));

    println!("\n3. Ed25519 breaks completely. Mallory can forge anyone's Ed25519 signature.");
    let m = release(&d, 2, 3, "malware");
    expect(updated, "ATTACK: malware with all three Ed25519 signatures forged", Some("malware"), &m, &forge_classical(team, &m), no_quorum);
    let mut s = forge_classical(team, &m);
    s.push(alice.sign_pq(&m));
    expect(updated, "ATTACK: the same, plus Alice's stolen post-quantum key", Some("malware"), &m, &s, no_quorum);
    let takeover = |version| rotate(&d, version, &authority(HYBRID, 1, &[mallory]));
    let t = takeover(2);
    let s = [forge_classical(team, &t), sign(&[mallory], &t)].concat();
    expect(updated, "ATTACK: replace the group with Mallory", None, &t, &s, no_quorum);
    println!("  -- what if ML-DSA had broken instead? --");
    expect(updated, "ATTACK: malware with all three ML-DSA signatures forged", Some("malware"), &m, &forge_pq(team, &m), no_quorum);

    println!("\n   The forgotten device never left Ed25519, so nothing protects it.");
    let t = takeover(1);
    let s = [forge_classical(team, &t), sign(&[mallory], &t)].concat();
    expect(forgotten, "ATTACK SUCCEEDS: replace the group with Mallory", None, &t, &s, Ok(()));
    let m = release(&d, 2, 1, "malware");
    expect(forgotten, "ATTACK SUCCEEDS: Mallory approves malware", Some("malware"), &m, &sign(&[mallory], &m), Ok(()));

    println!("\n4. The group drops Ed25519 and uses only post-quantum keys.");
    let pq = rotate(&d, 2, &authority(PQ, 2, team));
    expect(updated, "Alice and Bob approve the move", None, &pq, &sign(&[alice, bob], &pq), Ok(()));
    let r3 = release(&d, 3, 1, "app 3.0");
    expect(updated, "Bob and Carol approve app 3.0", Some("app 3.0"), &r3, &sign(&[bob, carol], &r3), Ok(()));
    let m = release(&d, 3, 2, "malware");
    expect(updated, "ATTACK: malware with forged Ed25519 signatures", Some("malware"), &m, &forge_classical(team, &m), no_quorum);
    let back = rotate(&d, 3, &authority(CLASSICAL, 2, team));
    expect(updated, "ATTACK: trick everyone into signing a return to Ed25519", None, &back, &sign(team, &back), no(Reject::Downgrade));

    println!("\nEvery outcome was as expected. Moving to hybrid in time is what made the difference.");
}

/// Median time of one call, in microseconds.
fn median(mut f: impl FnMut()) -> f64 {
    let mut t: Vec<f64> = (0..2001)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(f64::total_cmp);
    t[t.len() / 2]
}

fn time() {
    let d = sha256("demo project");
    println!("{:<34} {:>10} {:>10} {:>12}", "median, microseconds", "checks", "step", "signatures");
    for n in [3u16, 16] {
        let people: Vec<Person> = (1..=n).map(|i| Person::new(i, &format!("person {i}"))).collect();
        let team: Vec<&Person> = people.iter().collect();
        let a = authority(HYBRID, n as u8, &team);
        let mut h = Host::new(&genesis(&d, &a)).unwrap();
        for (name, c, count) in [("release", release(&d, 1, 1, "app"), n), ("rotation", rotate(&d, 1, &a), 2 * n)] {
            let sigs = sign(&team, &c);
            let yes = vec![Verdict { classical: true, pq: true }; count as usize];
            let checks = median(|| drop(std::hint::black_box(h.state.checks(&c))));
            let step = median(|| drop(std::hint::black_box(h.state.step(&c, &yes))));
            let one = median(|| {
                assert_eq!(host::ed25519_valid(&sigs[0].key, &c, &sigs[0].bytes), Some(true));
                assert_eq!(host::ml_dsa_valid(&sigs[1].key, &c, &sigs[1].bytes), Some(true));
            });
            println!("{:<34} {checks:>10.1} {step:>10.1} {:>12.1}", format!("{name}, {n} hybrid signers"), one * count as f64);
            h.submit(&c, &sigs, (name == "release").then_some(b"app")).unwrap();
        }
    }
    println!("\"signatures\" is the time to check one signer's pair, times the number of signers to check.");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("time") {
        time()
    } else {
        story()
    }
}
