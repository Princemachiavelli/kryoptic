// Copyright 2026 Josh Hoffer
// See LICENSE.txt file for terms

//! Tests for CKA_TRUSTED, which only the SO may set, and the
//! CKA_WRAP_WITH_TRUSTED policy it anchors

use crate::tests::*;

use serial_test::parallel;

fn so_login(session: CK_SESSION_HANDLE) {
    let ret = fn_login(
        session,
        CKU_SO,
        SO_PIN.as_ptr() as *mut _,
        SO_PIN.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
}

/// NSS has no SO once the user PIN is set (the test token sets it), so the
/// SO-only path cannot be exercised there; test_nssdb_init_token checks
/// that its PIN-less SO cannot set CKA_TRUSTED.
fn skip_without_so(testtokn: &mut TestToken) -> bool {
    if testtokn.dbtype == "nssdb" {
        testtokn.finalize();
        return true;
    }
    false
}

fn set_attr(
    session: CK_SESSION_HANDLE,
    handle: CK_OBJECT_HANDLE,
    attr: CK_ATTRIBUTE_TYPE,
    value: bool,
) -> CK_RV {
    let tmpl = make_attr_template(&[], &[], &[(attr, value)]);
    fn_set_attribute_value(
        session,
        handle,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
    )
}

fn get_bool(
    session: CK_SESSION_HANDLE,
    handle: CK_OBJECT_HANDLE,
    attr: CK_ATTRIBUTE_TYPE,
) -> bool {
    ret_or_panic!(extract_value(session, handle, attr)) != [0u8]
}

/// Generates, as the user, an RSA 2048 key pair, a token AES key that may
/// be wrapped only under a trusted key, and the user's own AES wrapping key.
/// Returns (public, private, protected, user wrapping key, modulus,
/// exponent) and leaves the session logged out.
#[cfg(feature = "rsa")]
fn user_keys(
    testtokn: &mut TestToken,
) -> (
    CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE,
    CK_OBJECT_HANDLE,
    Vec<u8>,
    Vec<u8>,
) {
    let session = testtokn.get_session(true);
    testtokn.login();
    let (hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[(CKA_TOKEN, true), (CKA_WRAP, true)],
        &[],
        &[],
        &[(CKA_TOKEN, true), (CKA_UNWRAP, true)],
    ));
    let hprotected = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_TOKEN, true),
            (CKA_EXTRACTABLE, true),
            (CKA_WRAP_WITH_TRUSTED, true),
            (CKA_SENSITIVE, false),
        ],
    ));
    let huserwrap = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_TOKEN, true), (CKA_WRAP, true)],
    ));
    let modulus = ret_or_panic!(extract_value(session, hpub, CKA_MODULUS));
    let exponent =
        ret_or_panic!(extract_value(session, hpub, CKA_PUBLIC_EXPONENT));
    testtokn.logout();
    (hpub, hpri, hprotected, huserwrap, modulus, exponent)
}

/// The template for a public copy of an RSA public key that may only wrap
fn rsa_copy(
    session: CK_SESSION_HANDLE,
    modulus: &[u8],
    exponent: &[u8],
    bools: &[(CK_ATTRIBUTE_TYPE, bool)],
) -> Result<CK_OBJECT_HANDLE> {
    let mut all = vec![
        (CKA_PRIVATE, false),
        (CKA_WRAP, true),
        (CKA_ENCRYPT, false),
        (CKA_VERIFY, false),
    ];
    all.extend_from_slice(bools);
    import_object(
        session,
        CKO_PUBLIC_KEY,
        &[(CKA_KEY_TYPE, CKK_RSA)],
        &[(CKA_MODULUS, modulus), (CKA_PUBLIC_EXPONENT, exponent)],
        &all,
    )
}

/// Only the SO creates a key with CKA_TRUSTED, and only a public or secret
/// key.
#[test]
#[parallel]
#[cfg(feature = "rsa")]
fn test_trusted_create_is_so_only() {
    let mut testtokn =
        TestToken::initialized("test_trusted_create_is_so_only", None);
    if skip_without_so(&mut testtokn) {
        return;
    }
    let (_, _, _, _, modulus, exponent) = user_keys(&mut testtokn);
    let session = testtokn.get_session(true);

    /* the user cannot */
    testtokn.login();
    err_or_panic!(
        rsa_copy(
            session,
            &modulus,
            &exponent,
            &[(CKA_TOKEN, true), (CKA_TRUSTED, true)]
        ),
        CKR_ATTRIBUTE_TYPE_INVALID
    );
    testtokn.logout();

    /* the SO can, on a token or session public key and a secret key */
    so_login(session);
    for token in [true, false] {
        let h = ret_or_panic!(rsa_copy(
            session,
            &modulus,
            &exponent,
            &[(CKA_TOKEN, token), (CKA_TRUSTED, true)]
        ));
        assert!(get_bool(session, h, CKA_TRUSTED));
    }
    let h = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &[0x22u8; 32])],
        &[(CKA_TOKEN, true), (CKA_WRAP, true), (CKA_TRUSTED, true)],
    ));
    assert!(get_bool(session, h, CKA_TRUSTED));
    /* explicitly untrusted is fine too */
    let h = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, true), (CKA_TRUSTED, false)]
    ));
    assert!(!get_bool(session, h, CKA_TRUSTED));

    /* a repeated CKA_TRUSTED is inconsistent */
    err_or_panic!(
        rsa_copy(
            session,
            &modulus,
            &exponent,
            &[(CKA_TRUSTED, true), (CKA_TRUSTED, false)]
        ),
        CKR_TEMPLATE_INCONSISTENT
    );

    /* a private key has no CKA_TRUSTED, even for the SO: the factory
     * refuses the unknown attribute (before it would report the missing
     * key material as CKR_TEMPLATE_INCOMPLETE) */
    err_or_panic!(
        import_object(
            session,
            CKO_PRIVATE_KEY,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[],
            &[(CKA_TOKEN, false), (CKA_TRUSTED, true)],
        ),
        CKR_ATTRIBUTE_VALUE_INVALID
    );

    testtokn.finalize();
}

/// Only the SO sets CKA_TRUSTED on an existing key, on token and session
/// objects alike, and the SO may also clear it.
#[test]
#[parallel]
#[cfg(feature = "rsa")]
fn test_trusted_set_is_so_only() {
    let mut testtokn =
        TestToken::initialized("test_trusted_set_is_so_only", None);
    if skip_without_so(&mut testtokn) {
        return;
    }
    let (hpub, _, _, _, modulus, exponent) = user_keys(&mut testtokn);
    let session = testtokn.get_session(true);

    /* the user cannot, on a token key or a session key */
    testtokn.login();
    assert_eq!(
        set_attr(session, hpub, CKA_TRUSTED, true),
        CKR_ATTRIBUTE_READ_ONLY
    );
    let hsess = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, false)]
    ));
    assert_eq!(
        set_attr(session, hsess, CKA_TRUSTED, true),
        CKR_ATTRIBUTE_READ_ONLY
    );
    testtokn.logout();

    so_login(session);
    /* a public token key */
    assert_eq!(set_attr(session, hpub, CKA_TRUSTED, true), CKR_OK);
    assert!(get_bool(session, hpub, CKA_TRUSTED));
    assert_eq!(set_attr(session, hpub, CKA_TRUSTED, false), CKR_OK);
    assert!(!get_bool(session, hpub, CKA_TRUSTED));
    /* a session key the SO made */
    let hsess = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, false)]
    ));
    assert_eq!(set_attr(session, hsess, CKA_TRUSTED, true), CKR_OK);
    assert!(get_bool(session, hsess, CKA_TRUSTED));
    /* the rest of the template is still checked */
    let tmpl =
        make_attr_template(&[], &[], &[(CKA_TRUSTED, true), (CKA_LOCAL, true)]);
    let ret = fn_set_attribute_value(
        session,
        hsess,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_READ_ONLY);
    /* and a non-modifiable key stays as it is */
    let hfixed = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, true), (CKA_MODIFIABLE, false)]
    ));
    assert_eq!(
        set_attr(session, hfixed, CKA_TRUSTED, true),
        CKR_ACTION_PROHIBITED
    );
    assert!(!get_bool(session, hfixed, CKA_TRUSTED));

    testtokn.finalize();
}

/// The camigrate `enforced` flow: the SO marks a copy of an RSA transport
/// key trusted, and the user can then wrap a CKA_WRAP_WITH_TRUSTED key out
/// under that copy with CKM_RSA_AES_KEY_WRAP, and under nothing else.
#[test]
#[parallel]
#[cfg(all(feature = "rsa", feature = "aes"))]
fn test_wrap_with_trusted_rsa_aes() {
    let mut testtokn =
        TestToken::initialized("test_wrap_with_trusted_rsa_aes", None);
    if skip_without_so(&mut testtokn) {
        return;
    }
    let (hpub, hpri, hprotected, huserwrap, modulus, exponent) =
        user_keys(&mut testtokn);
    let session = testtokn.get_session(true);

    so_login(session);
    let htrusted = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, true), (CKA_TRUSTED, true)]
    ));
    testtokn.logout();

    testtokn.login();
    let oaep = CK_RSA_PKCS_OAEP_PARAMS {
        hashAlg: CKM_SHA256,
        mgf: CKG_MGF1_SHA256,
        source: CKZ_DATA_SPECIFIED,
        pSourceData: std::ptr::null_mut(),
        ulSourceDataLen: 0,
    };
    let params = CK_RSA_AES_KEY_WRAP_PARAMS {
        ulAESKeyBits: 256,
        pOAEPParams: &oaep as *const _ as *mut _,
    };
    let mech = CK_MECHANISM {
        mechanism: CKM_RSA_AES_KEY_WRAP,
        pParameter: &params as *const _ as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_RSA_AES_KEY_WRAP_PARAMS>()
            as CK_ULONG,
    };
    let kwp = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let wrap = |m: &CK_MECHANISM, wkey: CK_OBJECT_HANDLE| -> CK_RV {
        let mut out = vec![0u8; 4096];
        let mut len = out.len() as CK_ULONG;
        fn_wrap_key(
            session,
            m as *const _ as CK_MECHANISM_PTR,
            wkey,
            hprotected,
            out.as_mut_ptr(),
            &mut len,
        )
    };

    /* not under the user's own keys, nor under the untrusted original */
    assert_eq!(wrap(&kwp, huserwrap), CKR_WRAPPING_KEY_HANDLE_INVALID);
    assert_eq!(wrap(&mech, hpub), CKR_WRAPPING_KEY_HANDLE_INVALID);
    /* and the user still cannot mint a trusted key by generation */
    err_or_panic!(
        generate_key(
            session,
            CKM_AES_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[(CKA_VALUE_LEN, 32)],
            &[],
            &[(CKA_WRAP, true), (CKA_TRUSTED, true)],
        ),
        CKR_ATTRIBUTE_TYPE_INVALID
    );

    /* under the SO-trusted copy it moves, and the private half opens it */
    let mut out = vec![0u8; 4096];
    let mut len = out.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        htrusted,
        hprotected,
        out.as_mut_ptr(),
        &mut len,
    );
    assert_eq!(ret, CKR_OK);
    out.truncate(len as usize);

    let tmpl = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[
            (CKA_TOKEN, false),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    );
    let mut h = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        hpri,
        out.as_mut_ptr(),
        out.len() as CK_ULONG,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut h,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        ret_or_panic!(extract_key_value(session, h)),
        ret_or_panic!(extract_key_value(session, hprotected))
    );

    testtokn.finalize();
}

/// Sets one attribute (any type) through C_SetAttributeValue
fn set_bytes(
    session: CK_SESSION_HANDLE,
    handle: CK_OBJECT_HANDLE,
    attr: CK_ATTRIBUTE_TYPE,
    value: &[u8],
) -> CK_RV {
    let tmpl = make_attr_template(&[], &[(attr, value)], &[]);
    fn_set_attribute_value(
        session,
        handle,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
    )
}

/// Copies an object with a one-attribute template
fn copy_with(
    session: CK_SESSION_HANDLE,
    handle: CK_OBJECT_HANDLE,
    tmpl: &TestTemplate,
) -> CK_RV {
    let mut copy = CK_INVALID_HANDLE;
    fn_copy_object(
        session,
        handle,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut copy,
    )
}

/// Once the SO has trusted a key, the user can neither point it at other
/// key material nor loosen the protected key, so the SO's choice is what
/// limits where a CKA_WRAP_WITH_TRUSTED key can go. Nor can the user make
/// a trusted key through unwrap or derive.
#[test]
#[parallel]
#[cfg(all(feature = "rsa", feature = "aes"))]
fn test_trusted_keys_cannot_be_retargeted() {
    let mut testtokn =
        TestToken::initialized("test_trusted_keys_cannot_be_retargeted", None);
    if skip_without_so(&mut testtokn) {
        return;
    }
    let (_, _, hprotected, _, modulus, exponent) = user_keys(&mut testtokn);
    let session = testtokn.get_session(true);

    so_login(session);
    let htrusted = ret_or_panic!(rsa_copy(
        session,
        &modulus,
        &exponent,
        &[(CKA_TOKEN, true), (CKA_TRUSTED, true)]
    ));
    let htrusted_aes = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &[0x22u8; 32])],
        &[
            (CKA_TOKEN, true),
            (CKA_PRIVATE, false),
            (CKA_WRAP, true),
            (CKA_TRUSTED, true),
        ],
    ));
    testtokn.logout();

    testtokn.login();
    let other_modulus = vec![0xc5u8; modulus.len()];
    let other_value = [0x33u8; 32];

    /* the trusted keys keep their key material, by set and by copy */
    assert_eq!(
        set_bytes(session, htrusted, CKA_MODULUS, &other_modulus),
        CKR_ATTRIBUTE_READ_ONLY
    );
    assert_eq!(
        set_bytes(session, htrusted, CKA_PUBLIC_EXPONENT, &[3]),
        CKR_ATTRIBUTE_READ_ONLY
    );
    assert_eq!(
        set_bytes(session, htrusted_aes, CKA_VALUE, &other_value),
        CKR_ATTRIBUTE_READ_ONLY
    );
    let tmpl = make_attr_template(&[], &[(CKA_MODULUS, &other_modulus)], &[]);
    assert_eq!(copy_with(session, htrusted, &tmpl), CKR_ATTRIBUTE_READ_ONLY);
    let tmpl = make_attr_template(&[], &[(CKA_VALUE, &other_value)], &[]);
    assert_eq!(
        copy_with(session, htrusted_aes, &tmpl),
        CKR_ATTRIBUTE_READ_ONLY
    );

    /* the protected key cannot drop CKA_WRAP_WITH_TRUSTED */
    assert_eq!(
        set_attr(session, hprotected, CKA_WRAP_WITH_TRUSTED, false),
        CKR_ATTRIBUTE_READ_ONLY
    );
    let tmpl = make_attr_template(&[], &[], &[(CKA_WRAP_WITH_TRUSTED, false)]);
    assert_eq!(
        copy_with(session, hprotected, &tmpl),
        CKR_ATTRIBUTE_READ_ONLY
    );
    assert!(get_bool(session, hprotected, CKA_WRAP_WITH_TRUSTED));

    /* unwrap and derive refuse CKA_TRUSTED, like generation */
    let hkek = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &[0x44u8; 32])],
        &[(CKA_WRAP, true), (CKA_UNWRAP, true), (CKA_DERIVE, true)],
    ));
    let hplain = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &[0x55u8; 32])],
        &[(CKA_EXTRACTABLE, true)],
    ));
    let kwp = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut wrapped = vec![0u8; 64];
    let mut len = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &kwp as *const _ as CK_MECHANISM_PTR,
        hkek,
        hplain,
        wrapped.as_mut_ptr(),
        &mut len,
    );
    assert_eq!(ret, CKR_OK);
    wrapped.truncate(len as usize);

    let trusted_tmpl = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[(CKA_WRAP, true), (CKA_TRUSTED, true)],
    );
    let mut h = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &kwp as *const _ as CK_MECHANISM_PTR,
        hkek,
        wrapped.as_mut_ptr(),
        wrapped.len() as CK_ULONG,
        trusted_tmpl.as_ptr() as *mut _,
        trusted_tmpl.len() as CK_ULONG,
        &mut h,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_TYPE_INVALID);

    let data = [0x66u8; 32];
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let derive = CK_MECHANISM {
        mechanism: CKM_AES_ECB_ENCRYPT_DATA,
        pParameter: &params as *const _ as CK_VOID_PTR,
        ulParameterLen: std::mem::size_of::<CK_KEY_DERIVATION_STRING_DATA>()
            as CK_ULONG,
    };
    let ret = fn_derive_key(
        session,
        &derive as *const _ as CK_MECHANISM_PTR,
        hkek,
        trusted_tmpl.as_ptr() as *mut _,
        trusted_tmpl.len() as CK_ULONG,
        &mut h,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_TYPE_INVALID);

    testtokn.finalize();
}
