//! Safe wrappers over the native libdogecoin PQ C API.
//!
//! Compiled only when `build.rs` found a native libdogecoin and emitted the
//! `libdogecoin_linked` cfg. All declarations used here were verified against
//! the pinned checkout (`branch 0.1.5-dev @ bf3f9df`):
//! `include/dogecoin/pqc_{falcon,dilithium,raccoon}.h`.
//!
//! The C functions malloc their out-buffers; every wrapper copies the bytes
//! into a `Vec` and releases the original with `dogecoin_free` before
//! returning, so no allocation crosses the FFI boundary alive.

use std::ffi::c_void;

use crate::ffi::pqc::{
    dogecoin_dilithium2_commit_bytes, dogecoin_dilithium2_keypair, dogecoin_dilithium2_sign,
    dogecoin_dilithium2_verify, dogecoin_falcon512_commit_bytes, dogecoin_falcon512_keypair,
    dogecoin_falcon512_sign, dogecoin_falcon512_verify, dogecoin_raccoong44_commit_bytes,
    dogecoin_raccoong44_hd_derive_priv, dogecoin_raccoong44_hd_derive_pub,
    dogecoin_raccoong44_is_available, dogecoin_raccoong44_keypair, dogecoin_raccoong44_sign,
    dogecoin_raccoong44_verify,
};
use crate::ffi::{dogecoin_free, to_bool, Uint256};

use super::{Algorithm, CryptoError, KeyPair, SecretBytes};

/// Copy a malloc'd C out-buffer into Rust memory and free the original.
/// Returns `Ffi` on null pointers or zero length.
unsafe fn take_buf(ptr: *mut u8, len: usize, what: &'static str) -> Result<Vec<u8>, CryptoError> {
    if ptr.is_null() || len == 0 {
        return Err(CryptoError::Ffi(what));
    }
    let out = std::slice::from_raw_parts(ptr as *const u8, len).to_vec();
    dogecoin_free(ptr as *mut c_void);
    Ok(out)
}

macro_rules! pqc_keypair {
    ($ffi:ident, $algo:expr, $op:literal) => {{
        let (mut pk, mut sk) = (std::ptr::null_mut(), std::ptr::null_mut());
        let (mut pk_len, mut sk_len) = (0usize, 0usize);
        // SAFETY: out-pointers are valid locals; buffers (if any) are copied
        // then freed via take_buf. No aliasing: each pointer written once.
        let ok = unsafe { $ffi(&mut pk, &mut pk_len, &mut sk, &mut sk_len) };
        if !to_bool(ok) {
            return Err(CryptoError::Ffi($op));
        }
        let pk = unsafe { take_buf(pk, pk_len, $op) }?;
        let sk = unsafe { take_buf(sk, sk_len, $op) }?;
        Ok(KeyPair {
            algorithm: $algo,
            pk,
            sk: SecretBytes::new(sk),
        })
    }};
}

macro_rules! pqc_sign {
    ($ffi:ident, $sk:expr, $msg:expr, $op:literal) => {{
        let (mut sig, mut sig_len) = (std::ptr::null_mut(), 0usize);
        // SAFETY: borrows live for the call; out-buffer copied then freed.
        let ok = unsafe {
            $ffi(
                $sk.as_ptr(),
                $sk.len(),
                $msg.as_ptr(),
                $msg.len(),
                &mut sig,
                &mut sig_len,
            )
        };
        if !to_bool(ok) {
            return Err(CryptoError::Ffi($op));
        }
        unsafe { take_buf(sig, sig_len, $op) }
    }};
}

macro_rules! pqc_verify {
    ($ffi:ident, $pk:expr, $msg:expr, $sig:expr) => {{
        // SAFETY: read-only borrows live for the call; no out-pointers.
        let ok = unsafe {
            $ffi(
                $pk.as_ptr(),
                $pk.len(),
                $msg.as_ptr(),
                $msg.len(),
                $sig.as_ptr(),
                $sig.len(),
            )
        };
        if to_bool(ok) {
            Ok(true)
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }};
}

pub fn falcon_keypair() -> Result<KeyPair, CryptoError> {
    pqc_keypair!(
        dogecoin_falcon512_keypair,
        Algorithm::Falcon512,
        "dogecoin_falcon512_keypair"
    )
}

pub fn falcon_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    pqc_sign!(dogecoin_falcon512_sign, sk, msg, "dogecoin_falcon512_sign")
}

pub fn falcon_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    pqc_verify!(dogecoin_falcon512_verify, pk, msg, sig)
}

pub fn dilithium_keypair() -> Result<KeyPair, CryptoError> {
    pqc_keypair!(
        dogecoin_dilithium2_keypair,
        Algorithm::Dilithium2,
        "dogecoin_dilithium2_keypair"
    )
}

pub fn dilithium_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    pqc_sign!(
        dogecoin_dilithium2_sign,
        sk,
        msg,
        "dogecoin_dilithium2_sign"
    )
}

pub fn dilithium_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    pqc_verify!(dogecoin_dilithium2_verify, pk, msg, sig)
}

pub fn raccoon_available() -> bool {
    // SAFETY: no args, no out-pointers, pure query.
    to_bool(unsafe { dogecoin_raccoong44_is_available() })
}

pub fn raccoon_keypair() -> Result<KeyPair, CryptoError> {
    pqc_keypair!(
        dogecoin_raccoong44_keypair,
        Algorithm::RaccoonG44,
        "dogecoin_raccoong44_keypair"
    )
}

pub fn raccoon_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    pqc_sign!(
        dogecoin_raccoong44_sign,
        sk,
        msg,
        "dogecoin_raccoong44_sign"
    )
}

pub fn raccoon_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    pqc_verify!(dogecoin_raccoong44_verify, pk, msg, sig)
}

pub fn raccoon_hd_derive_priv(
    parent_sk: &[u8],
    parent_pk: &[u8],
    chaincode32: &[u8],
    index: u32,
    hardened: bool,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let mut cc = [0u8; 32];
    cc.copy_from_slice(chaincode32);
    let (mut csk, mut cpk) = (std::ptr::null_mut(), std::ptr::null_mut());
    let (mut csk_len, mut cpk_len) = (0usize, 0usize);
    // SAFETY: as above; chaincode copied to a fixed array first.
    let ok = unsafe {
        dogecoin_raccoong44_hd_derive_priv(
            parent_sk.as_ptr(),
            parent_sk.len(),
            parent_pk.as_ptr(),
            parent_pk.len(),
            &cc as *const Uint256,
            index,
            u8::from(hardened),
            &mut csk,
            &mut csk_len,
            &mut cpk,
            &mut cpk_len,
        )
    };
    if !to_bool(ok) {
        return Err(CryptoError::Ffi("dogecoin_raccoong44_hd_derive_priv"));
    }
    let csk = unsafe { take_buf(csk, csk_len, "dogecoin_raccoong44_hd_derive_priv") }?;
    let cpk = unsafe { take_buf(cpk, cpk_len, "dogecoin_raccoong44_hd_derive_priv") }?;
    Ok((csk, cpk))
}

pub fn raccoon_hd_derive_pub(
    parent_pk: &[u8],
    chaincode32: &[u8],
    index: u32,
) -> Result<Vec<u8>, CryptoError> {
    let mut cc = [0u8; 32];
    cc.copy_from_slice(chaincode32);
    let (mut cpk, mut cpk_len) = (std::ptr::null_mut(), 0usize);
    // SAFETY: as above.
    let ok = unsafe {
        dogecoin_raccoong44_hd_derive_pub(
            parent_pk.as_ptr(),
            parent_pk.len(),
            &cc as *const Uint256,
            index,
            &mut cpk,
            &mut cpk_len,
        )
    };
    if !to_bool(ok) {
        return Err(CryptoError::Ffi("dogecoin_raccoong44_hd_derive_pub"));
    }
    unsafe { take_buf(cpk, cpk_len, "dogecoin_raccoong44_hd_derive_pub") }
}

/// Native `commit_bytes` for cross-checking the pure-Rust [`super::commitment`].
pub fn commit_bytes(algorithm: Algorithm, pk: &[u8], sig: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    // SAFETY: read-only input borrows; `out` is a valid 32-byte buffer.
    let ok = unsafe {
        match algorithm {
            Algorithm::Falcon512 => dogecoin_falcon512_commit_bytes(
                pk.as_ptr(),
                pk.len(),
                sig.as_ptr(),
                sig.len(),
                &mut out as *mut Uint256,
            ),
            Algorithm::Dilithium2 => dogecoin_dilithium2_commit_bytes(
                pk.as_ptr(),
                pk.len(),
                sig.as_ptr(),
                sig.len(),
                &mut out as *mut Uint256,
            ),
            Algorithm::RaccoonG44 => dogecoin_raccoong44_commit_bytes(
                pk.as_ptr(),
                pk.len(),
                sig.as_ptr(),
                sig.len(),
                &mut out as *mut Uint256,
            ),
            Algorithm::Ecdsa => {
                return Err(CryptoError::UnsupportedAlgorithm(
                    "ecdsa has no PQ commitment".to_string(),
                ));
            }
        }
    };
    if !to_bool(ok) {
        return Err(CryptoError::Ffi("dogecoin_*_commit_bytes"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::commitment;
    use super::*;

    /// Pure-Rust commitment must equal native commit_bytes on identical input.
    #[test]
    fn native_commit_matches_pure_rust() {
        for algo in [Algorithm::Falcon512, Algorithm::Dilithium2] {
            let scheme = super::super::scheme(algo);
            let kp = scheme.keygen().unwrap();
            let msg = [0x5bu8; 32];
            let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();
            let native = commit_bytes(algo, &kp.pk, &sig).unwrap();
            assert_eq!(native, commitment::commitment32(&kp.pk, &sig));
        }
    }

    /// Cross-verify: pqcrypto signatures verify under native libdogecoin.
    #[test]
    fn cross_verify_pqcrypto_under_native() {
        let msg = [0x6cu8; 32];
        let falcon = super::super::scheme(Algorithm::Falcon512);
        let kp = falcon.keygen().unwrap();
        let sig = falcon.sign(kp.sk.as_bytes(), &msg).unwrap();
        assert_eq!(falcon_verify(&kp.pk, &msg, &sig).unwrap(), true);

        let dil = super::super::scheme(Algorithm::Dilithium2);
        let kp = dil.keygen().unwrap();
        let sig = dil.sign(kp.sk.as_bytes(), &msg).unwrap();
        assert_eq!(dilithium_verify(&kp.pk, &msg, &sig).unwrap(), true);
    }
}
