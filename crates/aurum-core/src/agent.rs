// SPDX-License-Identifier: GPL-3.0-only

//! The SSH agent protocol (draft-miller-ssh-agent-15): listing identities
//! and signing, nothing else (ADR 0028).
//!
//! The wire code here is written for this module and treats every message
//! as hostile: frames are capped, every length is checked against what is
//! left, and anything not understood gets `SSH_AGENT_FAILURE`. Keys come
//! from vault entries, are parsed with the `ssh-key` crate, and are wiped
//! when the [`Keys`] holding them is dropped.

use std::io::{self, Read};

use ssh_key::encoding::Encode;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::model::{Id, Model, SshKey};

/// The largest message accepted, length prefix excluded.
pub const MAX_FRAME: usize = 256 * 1024;

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

/// Signature flags (section 3.6.1).
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;

/// A request the agent answers. Everything else is [`Request::Unsupported`].
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Identities,
    Sign {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    /// Adding, removing, locking, extensions and unknown types: refused.
    Unsupported(u8),
    /// A message that does not parse.
    Malformed,
}

/// Reads one message. `Ok(None)` at a clean end of the stream.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "agent message length out of range",
        ));
    }
    let mut frame = vec![0u8; len];
    r.read_exact(&mut frame)?;
    Ok(Some(frame))
}

/// Reads SSH wire values (RFC 4251 section 5) from a message.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }
}

/// Parses one message, without its length prefix.
pub fn parse(frame: &[u8]) -> Request {
    let Some((&kind, body)) = frame.split_first() else {
        return Request::Malformed;
    };
    let mut w = Wire(body);
    match kind {
        REQUEST_IDENTITIES if body.is_empty() => Request::Identities,
        SIGN_REQUEST => {
            let parsed = (|| {
                let key_blob = w.string()?.to_vec();
                let data = w.string()?.to_vec();
                let flags = w.u32()?;
                w.0.is_empty().then_some(Request::Sign {
                    key_blob,
                    data,
                    flags,
                })
            })();
            parsed.unwrap_or(Request::Malformed)
        }
        REQUEST_IDENTITIES => Request::Malformed,
        other => Request::Unsupported(other),
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    // Every string written is far below 4 GiB: blobs, comments and
    // signatures of keys that parsed.
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Prefixes `body` with its length.
fn framed(body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    put_string(&mut out, &body);
    out
}

/// `SSH_AGENT_FAILURE`, framed.
pub fn failure() -> Vec<u8> {
    framed(vec![FAILURE])
}

/// A key loaded for the agent.
pub struct Loaded {
    /// The entry it came from.
    pub entry: Id,
    /// The public key blob, as clients name it.
    pub blob: Vec<u8>,
    /// The comment shown to clients.
    pub comment: String,
    /// "SHA256:..." fingerprint.
    pub fingerprint: String,
    /// Ask before each signature.
    pub confirm: bool,
    key: PrivateKey,
}

impl std::fmt::Debug for Loaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loaded")
            .field("fingerprint", &self.fingerprint)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Why a key did not load.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Not an OpenSSH private key this build understands.
    Parse,
    /// Encrypted, and the stored passphrase does not open it.
    Passphrase,
    /// A key type the agent does not sign with (P-521, security-key and
    /// other types outside the enabled set).
    Unsupported,
}

/// The key types this build signs with: Ed25519, ECDSA P-256 and P-384,
/// and RSA.
fn supported(key: &PrivateKey) -> bool {
    matches!(
        key.algorithm(),
        Algorithm::Ed25519
            | Algorithm::Rsa { .. }
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384
            }
    )
}

/// Parses the private key stored in an entry, decrypting it if needed.
pub fn load(entry: Id, title: &str, k: &SshKey) -> Result<Loaded, LoadError> {
    let parsed = PrivateKey::from_openssh(k.private_key.expose()).map_err(|_| LoadError::Parse)?;
    if !supported(&parsed) {
        return Err(LoadError::Unsupported);
    }
    let key = if parsed.is_encrypted() {
        parsed
            .decrypt(k.passphrase.expose())
            .map_err(|_| LoadError::Passphrase)?
    } else {
        parsed
    };
    let public = key.public_key();
    let blob = public.to_bytes().map_err(|_| LoadError::Parse)?;
    let comment = if !k.comment.is_empty() {
        k.comment.as_str().to_owned()
    } else if !key.comment().is_empty() {
        key.comment().as_str_lossy().to_owned()
    } else {
        title.to_owned()
    };
    Ok(Loaded {
        entry,
        blob,
        comment,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        confirm: k.confirm_on_use,
        key,
    })
}

/// Checks a private key file before it is stored: it must parse and, if
/// encrypted, open with `passphrase`. Returns its public key line and the
/// comment inside it.
pub fn inspect(private: &[u8], passphrase: &[u8]) -> Result<(String, String), LoadError> {
    let parsed = PrivateKey::from_openssh(private).map_err(|_| LoadError::Parse)?;
    if !supported(&parsed) {
        return Err(LoadError::Unsupported);
    }
    if parsed.is_encrypted() {
        // Only to check the passphrase; the result is wiped on drop.
        parsed
            .decrypt(passphrase)
            .map_err(|_| LoadError::Passphrase)?;
    }
    let public = parsed.public_key();
    let line = public.to_openssh().map_err(|_| LoadError::Parse)?;
    Ok((line, parsed.comment().as_str_lossy().to_owned()))
}

/// The SHA-256 fingerprint of a public key line, if it parses.
pub fn fingerprint(public_line: &str) -> Option<String> {
    ssh_key::PublicKey::from_openssh(public_line.trim())
        .ok()
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
}

/// The keys an agent serves.
#[derive(Debug, Default)]
pub struct Keys {
    keys: Vec<Loaded>,
}

impl Keys {
    /// Loads every key in `model` marked to add to the agent, outside the
    /// recycle bin. Returns the keys and, for each one that failed, its
    /// entry and why.
    pub fn from_model(model: &Model) -> (Self, Vec<(Id, LoadError)>) {
        let mut keys = Vec::new();
        let mut failed = Vec::new();
        for e in model.entries() {
            let d = e.data();
            let Some(k) = &d.ssh_key else { continue };
            if !k.add_to_agent || model.in_recycle_bin(e.group()) {
                continue;
            }
            match load(e.id(), d.title.as_str(), k) {
                // The same key twice is served once.
                Ok(l) if keys.iter().any(|x: &Loaded| x.blob == l.blob) => {}
                Ok(l) => keys.push(l),
                Err(why) => failed.push((e.id(), why)),
            }
        }
        (Self { keys }, failed)
    }

    pub fn list(&self) -> &[Loaded] {
        &self.keys
    }

    /// Answers one message. `confirm` is asked before a key marked
    /// confirm-on-use signs; it gets the key and the data's length.
    pub fn answer(&self, frame: &[u8], confirm: &mut dyn FnMut(&Loaded) -> bool) -> Vec<u8> {
        match parse(frame) {
            Request::Identities => {
                let mut body = vec![IDENTITIES_ANSWER];
                body.extend_from_slice(&(self.keys.len() as u32).to_be_bytes());
                for k in &self.keys {
                    put_string(&mut body, &k.blob);
                    put_string(&mut body, k.comment.as_bytes());
                }
                framed(body)
            }
            Request::Sign {
                key_blob,
                data,
                flags,
            } => self
                .sign(&key_blob, &data, flags, confirm)
                .map_or_else(failure, |sig| {
                    let mut body = vec![SIGN_RESPONSE];
                    put_string(&mut body, &sig);
                    framed(body)
                }),
            Request::Unsupported(_) | Request::Malformed => failure(),
        }
    }

    fn sign(
        &self,
        blob: &[u8],
        data: &[u8],
        flags: u32,
        confirm: &mut dyn FnMut(&Loaded) -> bool,
    ) -> Option<Zeroizing<Vec<u8>>> {
        use signature::Signer;
        let k = self.keys.iter().find(|k| k.blob == blob)?;
        if k.confirm && !confirm(k) {
            return None;
        }
        let sig = match k.key.key_data().rsa() {
            Some(rsa) => {
                // SHA-1 ("ssh-rsa") signatures are not made.
                let hash = if flags & RSA_SHA2_512 != 0 {
                    HashAlg::Sha512
                } else if flags & RSA_SHA2_256 != 0 {
                    HashAlg::Sha256
                } else {
                    return None;
                };
                (rsa, Some(hash)).try_sign(data).ok()?
            }
            None => k.key.try_sign(data).ok()?,
        };
        sig.encode_vec().ok().map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::SecretBytes;
    use crate::model::Text;
    use ssh_key::PublicKey;

    const ED: &str = include_str!("../tests/data/ssh/k_ed");
    const ED_PUB: &str = include_str!("../tests/data/ssh/k_ed.pub");
    const P256: &str = include_str!("../tests/data/ssh/k_p256");
    const P384: &str = include_str!("../tests/data/ssh/k_p384");
    const RSA: &str = include_str!("../tests/data/ssh/k_rsa");
    const RSA_PUB: &str = include_str!("../tests/data/ssh/k_rsa.pub");
    const P521: &str = include_str!("../tests/data/ssh/k_p521");

    fn ssh(private: &str, passphrase: &str, confirm: bool) -> SshKey {
        SshKey {
            private_key: SecretBytes::copy_from(private.as_bytes()),
            public_key: Text::default(),
            comment: Text::default(),
            passphrase: SecretBytes::copy_from(passphrase.as_bytes()),
            add_to_agent: true,
            confirm_on_use: confirm,
        }
    }

    fn keys(list: &[(&str, &str, bool)]) -> Keys {
        let mut keys = Vec::new();
        for (i, (k, p, c)) in list.iter().enumerate() {
            keys.push(load(Id::with_v4_bits([i as u8; 16]), "t", &ssh(k, p, *c)).unwrap());
        }
        Keys { keys }
    }

    fn sign_request(blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut m = vec![SIGN_REQUEST];
        put_string(&mut m, blob);
        put_string(&mut m, data);
        m.extend_from_slice(&flags.to_be_bytes());
        m
    }

    /// Strips the frame and checks the message type.
    fn body(reply: &[u8], kind: u8) -> Vec<u8> {
        let len = u32::from_be_bytes(reply[..4].try_into().unwrap()) as usize;
        assert_eq!(len, reply.len() - 4);
        assert_eq!(reply[4], kind, "{reply:?}");
        reply[5..].to_vec()
    }

    #[test]
    fn frames_are_read_and_capped() {
        let mut ok: &[u8] = &[0, 0, 0, 1, 11];
        assert_eq!(read_frame(&mut ok).unwrap(), Some(vec![11]));
        assert_eq!(read_frame(&mut ok).unwrap(), None);
        let mut zero: &[u8] = &[0, 0, 0, 0];
        assert!(read_frame(&mut zero).is_err());
        let big = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(read_frame(&mut &big[..]).is_err());
        let mut short: &[u8] = &[0, 0, 0, 5, 11];
        assert!(read_frame(&mut short).is_err());
    }

    #[test]
    fn requests_parse_strictly() {
        assert_eq!(parse(&[11]), Request::Identities);
        assert_eq!(parse(&[11, 0]), Request::Malformed);
        assert_eq!(parse(&[]), Request::Malformed);
        let m = sign_request(b"blob", b"data", 4);
        assert_eq!(
            parse(&m),
            Request::Sign {
                key_blob: b"blob".to_vec(),
                data: b"data".to_vec(),
                flags: 4
            }
        );
        // Truncated anywhere, or with bytes left over.
        for cut in 1..m.len() {
            assert_eq!(parse(&m[..cut]), Request::Malformed, "{cut}");
        }
        let mut extra = m.clone();
        extra.push(0);
        assert_eq!(parse(&extra), Request::Malformed);
        // A string length past the end.
        assert_eq!(parse(&[13, 0xff, 0xff, 0xff, 0xff]), Request::Malformed);
        // Adding keys (17), removing all (19), lock (22), extensions (27).
        for t in [17, 19, 22, 27, 200] {
            assert_eq!(parse(&[t, 1, 2, 3]), Request::Unsupported(t));
        }
    }

    #[test]
    fn random_messages_never_panic() {
        // A small xorshift generator: deterministic, no dependency.
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let k = keys(&[(ED, "", false)]);
        for _ in 0..20_000 {
            let len = (next() % 64) as usize;
            let mut m: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if let Some(first) = m.first_mut() {
                *first = [11, 13, 5, 27][(next() % 4) as usize];
            }
            let reply = k.answer(&m, &mut |_| true);
            assert!(reply.len() >= 5);
        }
    }

    #[test]
    fn keys_of_each_type_load_with_their_fingerprints() {
        let k = keys(&[
            (ED, "", false),
            (P256, "", false),
            (P384, "pass phrase", false),
            (RSA, "", false),
        ]);
        let ed_pub = PublicKey::from_openssh(ED_PUB.trim()).unwrap();
        assert_eq!(k.keys[0].blob, ed_pub.to_bytes().unwrap());
        assert_eq!(k.keys[0].comment, "test ed25519");
        assert!(k.keys[0].fingerprint.starts_with("SHA256:"));
        assert_eq!(k.keys[2].comment, "test p384 enc");
        assert_eq!(
            load(Id::with_v4_bits([0; 16]), "t", &ssh(P384, "wrong", false)).unwrap_err(),
            LoadError::Passphrase
        );
        assert_eq!(
            load(Id::with_v4_bits([0; 16]), "t", &ssh("not a key", "", false)).unwrap_err(),
            LoadError::Parse
        );
    }

    #[test]
    fn keys_are_inspected_before_storing() {
        let (line, comment) = inspect(ED.as_bytes(), b"").unwrap();
        assert_eq!(line, ED_PUB.trim());
        assert_eq!(comment, "test ed25519");
        assert!(inspect(P384.as_bytes(), b"pass phrase").is_ok());
        assert_eq!(
            inspect(P384.as_bytes(), b"nope"),
            Err(LoadError::Passphrase)
        );
        assert_eq!(inspect(b"junk", b""), Err(LoadError::Parse));
        let fp = fingerprint(&line).unwrap();
        assert_eq!(fp, keys(&[(ED, "", false)]).keys[0].fingerprint);
        assert_eq!(fingerprint("junk"), None);
    }

    #[test]
    fn keys_the_agent_cannot_sign_with_are_refused() {
        assert_eq!(inspect(P521.as_bytes(), b""), Err(LoadError::Unsupported));
        assert_eq!(
            load(Id::with_v4_bits([1; 16]), "t", &ssh(P521, "", false)).map(|_| ()),
            Err(LoadError::Unsupported)
        );
    }

    #[test]
    fn identities_are_listed() {
        let k = keys(&[(ED, "", false), (RSA, "", false)]);
        let b = body(&k.answer(&[11], &mut |_| true), IDENTITIES_ANSWER);
        let mut w = Wire(&b);
        assert_eq!(w.u32(), Some(2));
        assert_eq!(w.string().unwrap(), k.keys[0].blob.as_slice());
        assert_eq!(w.string().unwrap(), b"test ed25519");
        assert_eq!(w.string().unwrap(), k.keys[1].blob.as_slice());
        assert_eq!(w.string().unwrap(), b"test rsa");
        assert!(w.0.is_empty());
    }

    #[test]
    fn signatures_verify_and_rsa_uses_sha2() {
        use signature::Verifier;
        let k = keys(&[(ED, "", false), (P256, "", false), (RSA, "", false)]);
        let rsa_pub = PublicKey::from_openssh(RSA_PUB.trim()).unwrap();
        for (i, flags, alg) in [
            (0, 0, "ssh-ed25519"),
            (1, 0, "ecdsa-sha2-nistp256"),
            (2, RSA_SHA2_256, "rsa-sha2-256"),
            (2, RSA_SHA2_512, "rsa-sha2-512"),
        ] {
            let reply = k.answer(
                &sign_request(&k.keys[i].blob, b"session data", flags),
                &mut |_| true,
            );
            let b = body(&reply, SIGN_RESPONSE);
            let mut w = Wire(&b);
            let sig_blob = w.string().unwrap();
            assert!(w.0.is_empty());
            let sig = ssh_key::Signature::try_from(sig_blob).unwrap();
            assert_eq!(sig.algorithm().as_str(), alg);
            let public = PublicKey::from_bytes(&k.keys[i].blob).unwrap();
            public.key_data().verify(b"session data", &sig).unwrap();
        }
        assert_eq!(rsa_pub.to_bytes().unwrap(), k.keys[2].blob);
        // SHA-1 RSA signatures are refused.
        let reply = k.answer(&sign_request(&k.keys[2].blob, b"x", 0), &mut |_| true);
        assert_eq!(reply, failure());
        // An unknown key.
        let reply = k.answer(&sign_request(b"no such key", b"x", 0), &mut |_| true);
        assert_eq!(reply, failure());
    }

    #[test]
    fn confirm_on_use_is_asked_and_can_refuse() {
        let k = keys(&[(ED, "", true)]);
        let req = sign_request(&k.keys[0].blob, b"d", 0);
        let mut asked = 0;
        assert_eq!(
            k.answer(&req, &mut |_| {
                asked += 1;
                false
            }),
            failure()
        );
        let ok = k.answer(&req, &mut |_| {
            asked += 1;
            true
        });
        body(&ok, SIGN_RESPONSE);
        assert_eq!(asked, 2);
    }

    #[test]
    fn nothing_else_is_done() {
        let k = keys(&[(ED, "", false)]);
        for t in [17u8, 18, 19, 20, 22, 23, 25, 27] {
            assert_eq!(k.answer(&[t], &mut |_| true), failure());
        }
    }
}
