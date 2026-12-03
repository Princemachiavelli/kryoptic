// Copyright 2026 Josh Hoffer
// See LICENSE.txt file for terms

//! This module implements CKM_RSA_AES_KEY_WRAP, the composite key wrap that
//! lets an RSA key wrap key material larger than its modulus.
//!
//! [PKCS #11 Specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html),
//! RSA AES KEY WRAP (Version 3.1)
//!
//! Wrapping generates a temporary AES key of `ulAESKeyBits` bits, wraps it
//! under the RSA public key with CKM_RSA_PKCS_OAEP (using `pOAEPParams`),
//! wraps the target key under the temporary key with CKM_AES_KEY_WRAP_KWP
//! (RFC 5649), and returns the two results concatenated, RSA part first.
//! The temporary key is zeroized. Unwrapping splits the input at the RSA
//! modulus length and reverses the two steps.

use std::sync::LazyLock;

use crate::attribute::Attribute;
use crate::error::{Error, Result};
use crate::get_random_data;
use crate::mechanism::*;
use crate::misc::SecVec;
use crate::object::*;
use crate::ossl::aes::AesOperation;
use crate::ossl::rsa::*;
use crate::pkcs11::*;

/// The registered CKM_RSA_AES_KEY_WRAP mechanism
static RSA_AES_MECH: LazyLock<Box<dyn Mechanism>> = LazyLock::new(|| {
    Box::new(RsaAesKeyWrapMechanism {
        minfo: MechanismInfo::new(
            CKM_RSA_AES_KEY_WRAP,
            MIN_RSA_SIZE_BITS,
            MAX_RSA_SIZE_BITS,
            CKF_WRAP | CKF_UNWRAP,
            KeySizeKind::Bits,
            Some(CKK_RSA),
        ),
    })
});

/// Registers the CKM_RSA_AES_KEY_WRAP mechanism
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    mechs.add_mechanism(CKM_RSA_AES_KEY_WRAP, &RSA_AES_MECH);
}

/// The mechanism parameters, validated
struct Params {
    /// The temporary AES key length in bytes
    aes_len: usize,
    /// The CKM_RSA_PKCS_OAEP mechanism that wraps the temporary key
    oaep: CK_MECHANISM,
}

impl Params {
    /// Validates the CK_RSA_AES_KEY_WRAP_PARAMS of `mech`. The AES key size
    /// must be 128, 192 or 256 bits and the OAEP parameters must be present.
    fn parse(mech: &CK_MECHANISM) -> Result<Params> {
        let params = mech.get_parameters::<CK_RSA_AES_KEY_WRAP_PARAMS>()?;
        let aes_len = match params.ulAESKeyBits {
            128 | 192 | 256 => usize::try_from(params.ulAESKeyBits / 8)?,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID)?,
        };
        if params.pOAEPParams.is_null() {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        let oaep = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: params.pOAEPParams as CK_VOID_PTR,
            ulParameterLen: CK_ULONG::try_from(std::mem::size_of::<
                CK_RSA_PKCS_OAEP_PARAMS,
            >())?,
        };
        Ok(Params { aes_len, oaep })
    }
}

/// The CKM_AES_KEY_WRAP_KWP mechanism (default IV) used under the
/// temporary key
fn kwp_mech() -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    }
}

/// Builds the transient object that holds the temporary AES key. It is
/// marked for zeroization, so the key is wiped when the object drops.
fn temporary_aes_key(value: &[u8]) -> Result<Object> {
    let mut key = Object::new(CKO_SECRET_KEY);
    key.set_zeroize();
    key.set_attr(Attribute::from_ulong(CKA_KEY_TYPE, CKK_AES))?;
    key.set_attr(Attribute::from_sec_bytes(CKA_VALUE, SecVec::from(value)))?;
    Ok(key)
}

/// The CKM_RSA_AES_KEY_WRAP mechanism
#[derive(Debug)]
struct RsaAesKeyWrapMechanism {
    minfo: MechanismInfo,
}

impl Mechanism for RsaAesKeyWrapMechanism {
    fn mechinfo(&self) -> &MechanismInfo {
        &self.minfo
    }

    /// Wraps `key` under the RSA public `wrapping_key`.
    ///
    /// The output is the OAEP-wrapped temporary AES key (the modulus
    /// length) followed by the RFC 5649 wrap of the key's serialization
    /// (the raw value for a secret key, PKCS#8 for a private key).
    fn wrap_key(
        &self,
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        key: &Object,
        data: &mut [u8],
        key_template: &Box<dyn ObjectFactory>,
    ) -> Result<usize> {
        if self.info().flags & CKF_WRAP != CKF_WRAP {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match wrapping_key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_WRAP) {
            Ok(_) => (),
            Err(e) if e.rv() == CKR_KEY_TYPE_INCONSISTENT => {
                return Err(CKR_WRAPPING_KEY_TYPE_INCONSISTENT)?;
            }
            Err(e) => return Err(e),
        }
        let params = Params::parse(mech)?;
        let keydata =
            key_template.as_key_factory()?.export_for_wrapping(key)?;

        let mut kek = SecVec::sized(params.aes_len);
        get_random_data(&mut kek)?;
        let kek_obj = temporary_aes_key(&kek)?;

        /* sizes first: a size query or a short buffer wraps nothing */
        let rsa_len = RsaPKCSOperation::wrap(
            &params.oaep,
            wrapping_key,
            SecVec::from(&kek[..]),
            &mut [],
            self.info(),
        )?;
        let kwp = kwp_mech();
        let kwp_len = AesOperation::wrap(
            &kwp,
            &kek_obj,
            SecVec::from(&keydata[..]),
            &mut [],
        )?;
        let total = rsa_len + kwp_len;
        if data.len() == 0 {
            return Ok(total);
        }
        if data.len() < total {
            return Err(Error::buf_too_small(total));
        }

        let (rsa_out, kwp_out) = data.split_at_mut(rsa_len);
        let rsa_done = RsaPKCSOperation::wrap(
            &params.oaep,
            wrapping_key,
            kek,
            rsa_out,
            self.info(),
        )?;
        if rsa_done != rsa_len {
            return Err(CKR_GENERAL_ERROR)?;
        }
        let kwp_done = AesOperation::wrap(
            &kwp,
            &kek_obj,
            keydata,
            &mut kwp_out[..kwp_len],
        )?;
        Ok(rsa_done + kwp_done)
    }

    /// Unwraps `data` with the RSA private `wrapping_key` and imports the
    /// result through `key_template`.
    ///
    /// The input is split at the modulus length: the first part is
    /// OAEP-unwrapped to recover the temporary AES key, which must be
    /// `ulAESKeyBits` long, and the rest is RFC 5649-unwrapped under it.
    fn unwrap_key(
        &self,
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        data: &[u8],
        template: &[CK_ATTRIBUTE],
        key_template: &Box<dyn ObjectFactory>,
    ) -> Result<Object> {
        if self.info().flags & CKF_UNWRAP != CKF_UNWRAP {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match wrapping_key.check_key_ops(CKO_PRIVATE_KEY, CKK_RSA, CKA_UNWRAP) {
            Ok(_) => (),
            Err(e) if e.rv() == CKR_KEY_TYPE_INCONSISTENT => {
                return Err(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)?;
            }
            Err(e) => return Err(e),
        }
        let params = Params::parse(mech)?;

        let modulus_len = wrapping_key.get_attr_as_bytes(CKA_MODULUS)?.len();
        if data.len() <= modulus_len {
            return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
        }
        let (rsa_part, kwp_part) = data.split_at(modulus_len);

        /* an OAEP failure and a wrong-length key read the same as a KWP
         * failure, so the result does not tell which stage refused */
        let kek = match RsaPKCSOperation::unwrap(
            &params.oaep,
            wrapping_key,
            rsa_part,
            self.info(),
        ) {
            Ok(k) => k,
            Err(e) => match e.rv() {
                CKR_ENCRYPTED_DATA_INVALID | CKR_ENCRYPTED_DATA_LEN_RANGE => {
                    return Err(CKR_WRAPPED_KEY_INVALID)?
                }
                _ => return Err(e),
            },
        };
        if kek.len() != params.aes_len {
            return Err(CKR_WRAPPED_KEY_INVALID)?;
        }
        let kek_obj = temporary_aes_key(&kek)?;
        drop(kek);

        let keydata = AesOperation::unwrap(&kwp_mech(), &kek_obj, kwp_part)?;
        key_template
            .as_key_factory()?
            .import_from_wrapped(keydata, template)
    }
}
