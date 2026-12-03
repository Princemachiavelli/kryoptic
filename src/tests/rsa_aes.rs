// Copyright 2026 Josh Hoffer
// See LICENSE.txt file for terms

//! Tests for CKM_RSA_AES_KEY_WRAP

use crate::tests::*;

use serial_test::parallel;

const OAEP_SHA256: CK_RSA_PKCS_OAEP_PARAMS = CK_RSA_PKCS_OAEP_PARAMS {
    hashAlg: CKM_SHA256,
    mgf: CKG_MGF1_SHA256,
    source: CKZ_DATA_SPECIFIED,
    pSourceData: std::ptr::null_mut(),
    ulSourceDataLen: 0,
};

fn rsa_aes_params(
    bits: CK_ULONG,
    oaep: &CK_RSA_PKCS_OAEP_PARAMS,
) -> CK_RSA_AES_KEY_WRAP_PARAMS {
    CK_RSA_AES_KEY_WRAP_PARAMS {
        ulAESKeyBits: bits,
        pOAEPParams: oaep as *const _ as *mut _,
    }
}

fn rsa_aes_mech(params: &CK_RSA_AES_KEY_WRAP_PARAMS) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_RSA_AES_KEY_WRAP,
        pParameter: params as *const _ as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_RSA_AES_KEY_WRAP_PARAMS>()
            as CK_ULONG,
    }
}

/// Wraps `key` under `wkey`, querying the size first.
fn wrap(
    session: CK_SESSION_HANDLE,
    mech: &CK_MECHANISM,
    wkey: CK_OBJECT_HANDLE,
    key: CK_OBJECT_HANDLE,
) -> Result<Vec<u8>> {
    let mut len: CK_ULONG = 0;
    let ret = fn_wrap_key(
        session,
        mech as *const _ as CK_MECHANISM_PTR,
        wkey,
        key,
        std::ptr::null_mut(),
        &mut len,
    );
    if ret != CKR_OK {
        return Err(ret)?;
    }
    let mut out = vec![0u8; len as usize];
    let ret = fn_wrap_key(
        session,
        mech as *const _ as CK_MECHANISM_PTR,
        wkey,
        key,
        out.as_mut_ptr(),
        &mut len,
    );
    if ret != CKR_OK {
        return Err(ret)?;
    }
    out.truncate(len as usize);
    Ok(out)
}

fn unwrap(
    session: CK_SESSION_HANDLE,
    mech: &CK_MECHANISM,
    ukey: CK_OBJECT_HANDLE,
    data: &[u8],
    template: &TestTemplate,
) -> Result<CK_OBJECT_HANDLE> {
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        mech as *const _ as CK_MECHANISM_PTR,
        ukey,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut handle,
    );
    if ret != CKR_OK {
        return Err(ret)?;
    }
    Ok(handle)
}

/// An RSA 2048 pair whose halves may only wrap and unwrap, plus CKA_DECRYPT
/// on the private key when `decrypt` is set (for the decomposed check).
fn rsa_pair(
    session: CK_SESSION_HANDLE,
    decrypt: bool,
) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[(CKA_WRAP, true), (CKA_ENCRYPT, false), (CKA_VERIFY, false)],
        &[],
        &[],
        &[
            (CKA_UNWRAP, true),
            (CKA_DECRYPT, decrypt),
            (CKA_SIGN, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    ))
}

fn aes_key(session: CK_SESSION_HANDLE, value: &[u8]) -> CK_OBJECT_HANDLE {
    ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, value)],
        &[
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
            (CKA_ENCRYPT, true),
        ],
    ))
}

fn aes_template() -> TestTemplate {
    make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    )
}

#[test]
#[parallel]
fn test_rsa_aes_key_wrap_secret() {
    let mut testtokn =
        TestToken::initialized("test_rsa_aes_key_wrap_secret", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    let (hpub, hpri) = rsa_pair(session, true);
    let value = [0x5au8; 32];
    let hkey = aes_key(session, &value);

    for bits in [128, 192, 256] {
        let params = rsa_aes_params(bits, &OAEP_SHA256);
        let mech = rsa_aes_mech(&params);
        let wrapped = ret_or_panic!(wrap(session, &mech, hpub, hkey));
        /* modulus + RFC 5649 of 32 bytes (32 + 8) */
        assert_eq!(wrapped.len(), 256 + 40);

        let tmpl = aes_template();
        let h = ret_or_panic!(unwrap(session, &mech, hpri, &wrapped, &tmpl));
        assert_eq!(ret_or_panic!(extract_key_value(session, h)), value);

        /* decomposed: the first modulus-length bytes are the OAEP wrap of a
         * `bits` AES key, and the rest is the RFC 5649 wrap of the value
         * under it, opened here with the stand-alone mechanisms */
        let oaep = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS_OAEP,
            pParameter: &OAEP_SHA256 as *const _ as CK_VOID_PTR,
            ulParameterLen: std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>()
                as CK_ULONG,
        };
        let kek = ret_or_panic!(decrypt(session, hpri, &wrapped[..256], &oaep));
        assert_eq!(kek.len(), (bits / 8) as usize);
        let hkek = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_AES)],
            &[(CKA_VALUE, kek.as_slice())],
            &[(CKA_UNWRAP, true)],
        ));
        let kwp = CK_MECHANISM {
            mechanism: CKM_AES_KEY_WRAP_KWP,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let h =
            ret_or_panic!(unwrap(session, &kwp, hkek, &wrapped[256..], &tmpl));
        assert_eq!(ret_or_panic!(extract_key_value(session, h)), value);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_rsa_aes_key_wrap_private() {
    let mut testtokn =
        TestToken::initialized("test_rsa_aes_key_wrap_private", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    let (hpub, hpri) = rsa_pair(session, false);
    /* a second pair, whose private key (larger than the modulus once
     * serialized) is the one that moves */
    let (tpub, tpri) = rsa_pair(session, false);

    let params = rsa_aes_params(256, &OAEP_SHA256);
    let mech = rsa_aes_mech(&params);
    let wrapped = ret_or_panic!(wrap(session, &mech, hpub, tpri));
    assert!(wrapped.len() > 256 + 1024);

    let tmpl = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[(CKA_SIGN, true)],
    );
    let h = ret_or_panic!(unwrap(session, &mech, hpri, &wrapped, &tmpl));
    assert_eq!(
        ret_or_panic!(extract_value(session, h, CKA_MODULUS)),
        ret_or_panic!(extract_value(session, tpub, CKA_MODULUS))
    );

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_rsa_aes_key_wrap_refusals() {
    let mut testtokn =
        TestToken::initialized("test_rsa_aes_key_wrap_refusals", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    let (hpub, hpri) = rsa_pair(session, false);
    let hkey = aes_key(session, &[0x33u8; 16]);
    let params = rsa_aes_params(256, &OAEP_SHA256);
    let mech = rsa_aes_mech(&params);
    let tmpl = aes_template();

    /* a buffer one byte short reports the needed size */
    let mut len: CK_ULONG = 256 + 24 - 1;
    let mut out = vec![0u8; len as usize];
    let ret = fn_wrap_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        hpub,
        hkey,
        out.as_mut_ptr(),
        &mut len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(len, 256 + 24);

    /* bad parameters */
    let bad = rsa_aes_params(100, &OAEP_SHA256);
    err_or_panic!(
        wrap(session, &rsa_aes_mech(&bad), hpub, hkey),
        CKR_MECHANISM_PARAM_INVALID
    );
    let mut null_oaep = rsa_aes_params(256, &OAEP_SHA256);
    null_oaep.pOAEPParams = std::ptr::null_mut();
    err_or_panic!(
        wrap(session, &rsa_aes_mech(&null_oaep), hpub, hkey),
        CKR_MECHANISM_PARAM_INVALID
    );

    /* the wrapping key must be an RSA public key, the unwrapping key an RSA
     * private key */
    let hwrap = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &[0x44u8; 16])],
        &[(CKA_WRAP, true), (CKA_UNWRAP, true)],
    ));
    err_or_panic!(
        wrap(session, &mech, hwrap, hkey),
        CKR_WRAPPING_KEY_TYPE_INCONSISTENT
    );

    let wrapped = ret_or_panic!(wrap(session, &mech, hpub, hkey));
    err_or_panic!(
        unwrap(session, &mech, hwrap, &wrapped, &tmpl),
        CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT
    );

    /* too short to hold the RSA part and any key */
    err_or_panic!(
        unwrap(session, &mech, hpri, &wrapped[..256], &tmpl),
        CKR_WRAPPED_KEY_LEN_RANGE
    );

    /* tampering with either part, or unwrapping with another AES key size,
     * is refused with the same error */
    let mut bad_rsa = wrapped.clone();
    bad_rsa[10] ^= 1;
    err_or_panic!(
        unwrap(session, &mech, hpri, &bad_rsa, &tmpl),
        CKR_WRAPPED_KEY_INVALID
    );
    let mut bad_kwp = wrapped.clone();
    bad_kwp[256 + 3] ^= 1;
    err_or_panic!(
        unwrap(session, &mech, hpri, &bad_kwp, &tmpl),
        CKR_WRAPPED_KEY_INVALID
    );
    let other = rsa_aes_params(128, &OAEP_SHA256);
    err_or_panic!(
        unwrap(session, &rsa_aes_mech(&other), hpri, &wrapped, &tmpl),
        CKR_WRAPPED_KEY_INVALID
    );

    testtokn.finalize();
}
