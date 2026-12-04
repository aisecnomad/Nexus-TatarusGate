//! Differential run of two `tatarus-crypto` crates (the one of this branch and the one on another
//! branch) over the same inputs. Both sit on aws-lc-rs, so this checks the wrapping code (framing, key
//! checks, length checks, accept/reject policy), not the primitives.
//!
//! Exit status 1 when a comparison that must agree (T1, T2, T3, T3b, T6, T6b, T9, T10) disagrees. T4, T4b, T5,
//! T7 and T8 are reports of designed differences between the two crates and do not change the status.
//! See tools/differential/README.md.
use std::sync::atomic::{AtomicBool, Ordering};

static DISAGREED: AtomicBool = AtomicBool::new(false);
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING};
use mine::{HmacKey, PublicKey, Secret, SignatureAlgorithm, SigningKey};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
    fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
    fn vec_upto(&mut self, max: u64) -> Vec<u8> { let n = self.below(max) as usize; self.bytes(n) }
    fn arr32(&mut self) -> [u8; 32] { let mut a = [0u8; 32]; for b in a.iter_mut() { *b = self.next() as u8; } a }
}

#[derive(Default)]
struct Tally { cases: u64, agree: u64, diffs: Vec<String> }
impl Tally {
    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        self.cases += 1;
        if ok { self.agree += 1 } else if self.diffs.len() < 8 { self.diffs.push(what()) }
    }
    fn report(&self, name: &str) {
        println!("{name:<58} cases={:<7} agree={:<7} differ={}", self.cases, self.agree, self.cases - self.agree);
        if self.agree != self.cases {
            DISAGREED.store(true, Ordering::Relaxed);
        }
        for d in &self.diffs { println!("    DIFF {d}"); }
    }
}

const ED_PKCS8_V1_PREFIX: [u8; 16] = [0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
// Group order L of Ed25519, little-endian.
const L: [u8; 32] = [0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10];
// P-256 group order n, big-endian.
const N: [u8; 32] = [0xff,0xff,0xff,0xff,0,0,0,0,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51];

fn add_le(a: &[u8;32], b: &[u8;32]) -> ([u8;32], bool) {
    let mut out = [0u8;32]; let mut carry = 0u16;
    for i in 0..32 { let s = a[i] as u16 + b[i] as u16 + carry; out[i] = s as u8; carry = s >> 8; }
    (out, carry != 0)
}
fn sub_be(a: &[u8;32], b: &[u8;32]) -> [u8;32] {
    let mut out = [0u8;32]; let mut borrow = 0i16;
    for i in (0..32).rev() { let mut d = a[i] as i16 - b[i] as i16 - borrow; if d < 0 { d += 256; borrow = 1 } else { borrow = 0 } out[i] = d as u8; }
    out
}

fn main() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);

    // ---- T1 SHA-256 ----
    let mut t = Tally::default();
    for len in (0..=300usize).chain((0..3000).map(|_| 0)) {
        let len = if len == 0 && t.cases > 301 { r.below(5000) as usize } else { len };
        let data = r.bytes(len);
        let a = *mine::sha256(&data).as_bytes();
        let b = theirs::sha256(&data).0;
        t.check(a == b, || format!("len {len}"));
        // incremental vs parts at a random split
        let cut = if len == 0 { 0 } else { r.below(len as u64 + 1) as usize };
        let mut h = mine::Sha256::new(); h.update(&data[..cut]); h.update(&data[cut..]);
        let inc = *h.finish().as_bytes();
        let parts = theirs::sha256_parts(&[&data[..cut], &data[cut..]]).0;
        t.check(inc == parts && inc == a, || format!("incremental len {len} cut {cut}"));
    }
    t.report("T1 sha256 (one-shot, incremental, parts)");

    // ---- T2 HMAC-SHA-256 (my API only takes 32-byte keys) ----
    let mut t = Tally::default();
    for _ in 0..4000 {
        let key = r.arr32();
        let mk = HmacKey::from_secret(&Secret::<32>::new(&key));
        let tk = theirs::KeyedHasher::from_bytes(&key);
        let data = r.vec_upto(600);
        let (a, b) = (mine::hmac_sha256(&mk, &data), tk.tag(&data));
        t.check(a == b, || "tag".into());
        let nf = r.below(5) as usize;
        let fields: Vec<Vec<u8>> = (0..nf).map(|_| r.vec_upto(40)).collect();
        let refs: Vec<&[u8]> = fields.iter().map(|f| f.as_slice()).collect();
        t.check(mine::hmac_sha256_fields(&mk, &refs) == tk.tag_fields(&refs), || format!("tag_fields {nf} fields"));
        // verification agreement on truncated, extended and bit-flipped tags
        let mut variants: Vec<Vec<u8>> = vec![a.to_vec(), vec![], a[..31].to_vec(), a[..16].to_vec(), [a.as_slice(), &[0]].concat()];
        let mut flipped = a.to_vec(); flipped[r.below(32) as usize] ^= 1 << r.below(8); variants.push(flipped);
        for v in variants {
            t.check(mine::verify_hmac_sha256(&mk, &data, &v) == tk.verify(&data, &v), || format!("verify tag len {}", v.len()));
        }
    }
    t.report("T2 HMAC-SHA-256 (32-byte keys): tag, fields, verify");

    // ---- T3 Ed25519: same seed, same bytes ----
    let mut t = Tally::default();
    let mut t3b = Tally::default();
    for _ in 0..1500 {
        let seed = r.arr32();
        let ts = theirs::Ed25519Signer::from_seed(&seed).unwrap();
        let der = [ED_PKCS8_V1_PREFIX.as_slice(), &seed].concat();
        let ms = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &der).unwrap();
        let (mp, tp) = (ms.public_key(), ts.public_key());
        t.check(mp.as_bytes() == tp.0, || "public key bytes".into());
        t.check(mp.to_spki_der() == tp.spki_der().to_vec(), || "SPKI DER".into());
        let msg = r.vec_upto(300);
        let (sm, st) = (ms.sign(&msg).unwrap(), ts.sign(&msg).to_vec());
        t.check(sm == st, || "deterministic signature bytes".into());
        t.check(mp.verify(&msg, &st).is_ok() && tp.verify(&msg, &sm).is_ok(), || "cross verify".into());
        // mutations: flip one bit of message or signature; both must agree (and reject)
        for _ in 0..6 {
            let (mut m2, mut s2) = (msg.clone(), sm.clone());
            if r.below(2) == 0 && !m2.is_empty() { let i = r.below(m2.len() as u64) as usize; m2[i] ^= 1 << r.below(8) } else { let i = r.below(64) as usize; s2[i] ^= 1 << r.below(8) }
            let (a, b) = (mp.verify(&m2, &s2).is_ok(), tp.verify(&m2, &s2).is_ok());
            t3b.check(a == b && !a, || format!("mutated accept mine={a} theirs={b}"));
        }
        // lengths 63, 65, empty
        for s in [&sm[..63], &[sm.as_slice(), &[0]].concat()[..], &[][..]] {
            t3b.check(mp.verify(&msg, s).is_ok() == tp.verify(&msg, s).is_ok(), || format!("sig len {}", s.len()));
        }
        // non-canonical S: S + L (RFC 8032 requires S < L)
        let s_part: [u8; 32] = sm[32..].try_into().unwrap();
        let (sl, carry) = add_le(&s_part, &L);
        if !carry {
            let mal = [&sm[..32], &sl[..]].concat();
            let (a, b) = (mp.verify(&msg, &mal).is_ok(), tp.verify(&msg, &mal).is_ok());
            t3b.check(a == b && !a, || format!("S+L malleable accepted mine={a} theirs={b}"));
        }
    }
    t.report("T3 Ed25519 same seed: keys, SPKI, signatures, cross-verify");
    t3b.report("T3b Ed25519 mutations, bad lengths, S+L malleability");

    // ---- T4 Ed25519 weak keys: small-order public keys ----
    // The 8 small-order points, each canonical, plus the non-canonical spellings (y >= p) and sign-bit variants.
    let weak: Vec<(&str, [u8; 32])> = {
        let h = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        vec![
            ("identity y=1", h("0100000000000000000000000000000000000000000000000000000000000000")),
            ("order-2 y=-1", h("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
            ("order-4 y=0 x+", h("0000000000000000000000000000000000000000000000000000000000000000")),
            ("order-4 y=0 x-", h("0000000000000000000000000000000000000000000000000000000000000080")),
            ("order-8 a", h("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")),
            ("order-8 b", h("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")),
            ("order-8 c", h("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")),
            ("order-8 d", h("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")),
            ("non-canonical identity y=p+1", h("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
            ("non-canonical y=p (= 0, order 4)", h("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")),
            ("identity with sign bit", h("0100000000000000000000000000000000000000000000000000000000000080")),
        ]
    };
    println!("\nT4 small-order Ed25519 public keys (R = identity encoding, S = 0, any message):");
    let mut forged_by_theirs = 0; let mut refused_by_mine = 0;
    for (name, key) in &weak {
        let mine_key = PublicKey::from_bytes(SignatureAlgorithm::Ed25519, key);
        let their_key = theirs::Ed25519PublicKey(*key);
        let mut sig_ok_any = false;
        for rbytes in [weak[0].1, weak[1].1, weak[2].1] {
            let mut sig = [0u8; 64]; sig[..32].copy_from_slice(&rbytes);
            let msg = r.bytes(24);
            if their_key.verify(&msg, &sig).is_ok() { sig_ok_any = true; }
        }
        if sig_ok_any { forged_by_theirs += 1 }
        if mine_key.is_err() { refused_by_mine += 1 }
        println!("    {name:<34} mine from_bytes: {:<22} theirs: forged signature verifies = {sig_ok_any}", match &mine_key { Ok(_) => "ACCEPTED".to_string(), Err(e) => format!("refused ({e})") });
    }
    println!("    -> mine refused {refused_by_mine}/{} keys at construction; theirs accepted all and {forged_by_theirs} verified a message-independent signature", weak.len());

    // T4b: for each weak key, the best R (among the 8 canonical small-order encodings) with S = 0,
    // and the share of 2000 random messages it verifies under theirs.
    println!("\nT4b share of 2000 random messages verified by a fixed signature (R = small-order point, S = 0) under theirs:");
    for (name, key) in weak.iter().take(8) {
        let their_key = theirs::Ed25519PublicKey(*key);
        let mut best = (0u32, "");
        for (rname, rb) in weak.iter().take(8) {
            let mut sig = [0u8; 64]; sig[..32].copy_from_slice(rb);
            let mut ok = 0u32;
            let mut rr = Rng(0x1234_5678_9abc_def1);
            for _ in 0..2000 { let m = rr.vec_upto(64); if their_key.verify(&m, &sig).is_ok() { ok += 1 } }
            if ok > best.0 { best = (ok, rname) }
        }
        println!("    {name:<20} best R = {:<14} verifies {:>4}/2000 messages ({:.1}%)", best.1, best.0, best.0 as f64 / 20.0);
    }

    // ---- T5 random 32-byte Ed25519 keys: parse decisions ----
    let (mut mine_ok, mut theirs_ok) = (0u32, 0u32);
    for _ in 0..20000 {
        let k = r.arr32();
        if PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &k).is_ok() { mine_ok += 1 }
        let spki = [&[0x30u8,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00][..], &k].concat();
        if theirs::Ed25519PublicKey::from_spki_der(&spki).is_ok() { theirs_ok += 1 }
    }
    println!("\nT5 random 32-byte Ed25519 keys (20000): mine accepts {mine_ok}, theirs accepts {theirs_ok} (theirs checks only the 12-byte SPKI prefix and the length)");

    // ---- T6 ES256 cross sign/verify ----
    let mut t = Tally::default();
    let mut t6b = Tally::default();
    for _ in 0..300 {
        let ms = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let ts = theirs::Es256Signer::generate().unwrap();
        let (mp, tp) = (ms.public_key(), ts.public_key().unwrap());
        let mp_from_theirs = PublicKey::from_bytes(SignatureAlgorithm::Es256, tp.as_uncompressed()).unwrap();
        let tp_from_mine = theirs::Es256PublicKey::from_uncompressed(mp.as_bytes()).unwrap();
        let msg = r.vec_upto(300);
        let (sm, st) = (ms.sign(&msg).unwrap(), ts.sign(&msg).unwrap());
        t.check(mp.verify(&msg, &sm).is_ok() && tp.verify(&msg, &st).is_ok(), || "self verify".into());
        t.check(mp_from_theirs.verify(&msg, &st).is_ok() && tp_from_mine.verify(&msg, &sm).is_ok(), || "cross verify".into());
        // DER: sign DER with the library using my exported pkcs8, verify with my DER path
        let pkcs8 = ms.to_pkcs8().unwrap();
        let der_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8).unwrap();
        let der_sig = der_pair.sign(&aws_lc_rs::rand::SystemRandom::new(), &msg).unwrap();
        t.check(mp.verify_es256_der(&msg, der_sig.as_ref()).is_ok() && mp.verify(&msg, der_sig.as_ref()).is_err(), || "DER accepted by DER path only".into());
        let fixed_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8).unwrap();
        let _ = fixed_pair;
        t.check(mp.verify_es256_der(&msg, &sm).is_err(), || "fixed form refused by DER path".into());
        // every one of the 512 signature bits flipped: both must reject and agree
        for bit in 0..512usize {
            let mut s2 = sm.clone(); s2[bit / 8] ^= 1 << (bit % 8);
            let (a, b) = (mp.verify(&msg, &s2).is_ok(), tp_from_mine.verify(&msg, &s2).is_ok());
            t6b.check(a == b && !a, || format!("bit {bit} mine={a} theirs={b}"));
        }
        // edge scalars: r or s = 0, = n, = n-1, and high-S form (n - s)
        let (rr, ss): ([u8; 32], [u8; 32]) = (sm[..32].try_into().unwrap(), sm[32..].try_into().unwrap());
        let n_minus_1 = { let mut x = N; x[31] -= 1; x };
        let high_s = sub_be(&N, &ss);
        let zero = [0u8; 32];
        for (label, sig) in [
            ("r=0", [zero, ss]), ("s=0", [rr, zero]), ("r=n", [N, ss]), ("s=n", [rr, N]),
            ("r=n-1", [n_minus_1, ss]), ("s=n-1", [rr, n_minus_1]), ("high-S (n-s)", [rr, high_s]),
            ("all zero", [zero, zero]), ("all ff", [[0xff; 32], [0xff; 32]]),
        ] {
            let sig = [sig[0].as_slice(), sig[1].as_slice()].concat();
            let (a, b) = (mp.verify(&msg, &sig).is_ok(), tp_from_mine.verify(&msg, &sig).is_ok());
            t6b.check(a == b, || format!("{label} mine={a} theirs={b}"));
            if label == "high-S (n-s)" && t6b.cases % 50 == 0 { /* sampled below */ }
        }
        // high-S acceptance, recorded separately
        let hs = [rr.as_slice(), high_s.as_slice()].concat();
        if mp.verify(&msg, &hs).is_ok() { t6b.diffs.truncate(8); }
    }
    t.report("T6 ES256 generated keys: self, cross, DER");
    t6b.report("T6b ES256 all 512 bit flips + edge scalars (agreement)");
    // report high-S behaviour once
    {
        let ms = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let mp = ms.public_key();
        let msg = b"high-s probe";
        let sm = ms.sign(msg).unwrap();
        let (rr, ss): ([u8; 32], [u8; 32]) = (sm[..32].try_into().unwrap(), sm[32..].try_into().unwrap());
        let hs = [rr.as_slice(), sub_be(&N, &ss).as_slice()].concat();
        let tp = theirs::Es256PublicKey::from_uncompressed(mp.as_bytes()).unwrap();
        println!("    high-S twin of a valid signature: mine verify={} theirs verify={}", mp.verify(msg, &hs).is_ok(), tp.verify(msg, &hs).is_ok());
    }

    // ---- T7 ES256 public key parsing ----
    let (mut m_ok, mut t_ok, mut t_verify_ok) = (0u32, 0u32, 0u32);
    for i in 0..20000 {
        let mut p = r.bytes(65); p[0] = 0x04;
        if i % 4 == 0 { p[0] = r.below(256) as u8 }
        if PublicKey::from_bytes(SignatureAlgorithm::Es256, &p).is_ok() { m_ok += 1 }
        if let Ok(k) = theirs::Es256PublicKey::from_uncompressed(&p) {
            t_ok += 1;
            let sig = r.bytes(64);
            if k.verify(b"x", &sig).is_ok() { t_verify_ok += 1 }
        }
    }
    println!("\nT7 random 65-byte strings (20000; 3/4 start with 0x04): mine accepts {m_ok} (on-curve check), theirs accepts {t_ok} at construction (length+0x04 only); theirs verifies {t_verify_ok} random signatures under them");
    let k33 = vec![0x02u8; 33];
    println!("   compressed 33-byte key: mine={:?} theirs={:?}", PublicKey::from_bytes(SignatureAlgorithm::Es256, &k33).map(|_| ()).map_err(|e| e.to_string()), theirs::Es256PublicKey::from_uncompressed(&k33).map(|_| ()).map_err(|e| e.to_string()));

    // ---- T9 HKDF: their MasterKey::derive against my hkdf_sha256 with their salt and info layout ----
    let mut t = Tally::default();
    let purposes: [(theirs::KeyPurpose, &[u8]); 5] = [
        (theirs::KeyPurpose::ReceiptArguments, b"receipt-arguments"),
        (theirs::KeyPurpose::ArgumentIndex, b"argument-index"),
        (theirs::KeyPurpose::ApprovalCode, b"approval-code"),
        (theirs::KeyPurpose::SessionSealing, b"session-sealing"),
        (theirs::KeyPurpose::BlockLabel, b"block-label"),
    ];
    for _ in 0..3000 {
        let ikm = { let n = 32 + r.below(70) as usize; r.bytes(n) };
        let scope: String = { let n = r.below(40) as usize; (0..n).map(|_| (b'a' + r.below(26) as u8) as char).collect() };
        let epoch = r.next();
        let data = r.vec_upto(100);
        let master = theirs::MasterKey::from_ikm(&ikm).unwrap();
        for (p, label) in &purposes {
            let their_tag = master.derive(*p, &scope, epoch).unwrap().tag(&data);
            let (ll, sl, eb) = ((label.len() as u64).to_be_bytes(), (scope.len() as u64).to_be_bytes(), epoch.to_be_bytes());
            let mut key = [0u8; 32];
            mine::hkdf_sha256(&ikm, b"tatarusgate/master/v1", &[b"tatarusgate/derive/v1", &ll, label, &sl, scope.as_bytes(), &eb], &mut key).unwrap();
            let my_tag = mine::hmac_sha256(&HmacKey::from_secret(&Secret::<32>::new(&key)), &data);
            t.check(their_tag == my_tag, || format!("purpose {:?} scope {scope:?}", p));
        }
    }
    t.report("T9 HKDF-SHA-256 + HMAC: MasterKey::derive reproduced");
    println!("    ikm shorter than 32 bytes: theirs from_ikm(31 bytes) = {:?}; mine hkdf_sha256(1-byte ikm) = {:?}; mine hkdf_sha256(empty ikm) = {:?}",
        theirs::MasterKey::from_ikm(&[1u8; 31]).map(|_| ()).map_err(|e| e.to_string()),
        { let mut o = [0u8; 32]; mine::hkdf_sha256(&[1u8], b"s", &[b"i"], &mut o).map_err(|e| e.to_string()) },
        { let mut o = [0u8; 32]; mine::hkdf_sha256(&[], b"s", &[b"i"], &mut o).map_err(|e| e.to_string()) });

    // ---- T10 digest text form and constant-time equality ----
    let mut t = Tally::default();
    for _ in 0..3000 {
        let data = r.vec_upto(64);
        let (md, td) = (mine::sha256(&data), theirs::sha256(&data));
        t.check(md.to_prefixed() == td.prefixed(), || "prefixed text".into());
        let valid = td.prefixed();
        let mut candidates: Vec<String> = vec![
            valid.clone(), valid.to_uppercase(), valid.replacen("sha256:", "SHA256:", 1), valid.replacen("sha256:", "sha-256:", 1),
            valid[7..].to_string(), format!("{valid}\n"), format!(" {valid}"), format!("{valid}0"), valid[..valid.len() - 1].to_string(),
            valid.replacen("sha256:", "sha256: ", 1), format!("sha256:{}", "g".repeat(64)), "sha256:".to_string(), String::new(),
        ];
        for _ in 0..8 {
            let mut chars: Vec<char> = valid.chars().collect();
            let i = r.below(chars.len() as u64) as usize;
            chars[i] = ['g', 'G', 'A', ' ', '\u{00e9}', '\u{ff10}', '\0', ':', '-'][r.below(9) as usize];
            candidates.push(chars.into_iter().collect());
        }
        for c in candidates {
            let (a, b) = (core_::Sha256Digest::from_prefixed(&c), theirs::Sha256Digest::parse_prefixed(&c));
            let same = match (&a, &b) { (Ok(x), Ok(y)) => x.as_bytes() == &y.0, (Err(_), Err(_)) => true, _ => false };
            t.check(same, || format!("parse {c:?}: mine ok={} theirs ok={}", a.is_ok(), b.is_ok()));
        }
        let (x, y) = (r.vec_upto(40), if r.below(2) == 0 { r.vec_upto(40) } else { Vec::new() });
        let y = if y.is_empty() { x.clone() } else { y };
        t.check(mine::constant_time_eq(&x, &y) == theirs::constant_time_eq(&x, &y), || "constant_time_eq".into());
    }
    t.report("T10 digest text form (parse accept/reject) and constant_time_eq");

    // ---- T8 key identifiers ----
    let seed = [7u8; 32];
    let ms = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &[ED_PKCS8_V1_PREFIX.as_slice(), &seed].concat()).unwrap();
    let ts = theirs::Ed25519Signer::from_seed(&seed).unwrap();
    println!("\nT8 key id of one Ed25519 key: mine={} theirs={}", ms.key_id().as_str(), ts.public_key().key_id());
    if DISAGREED.load(Ordering::Relaxed) {
        std::process::exit(1);
    }
}
