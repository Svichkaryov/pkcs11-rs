use pkcs11_sys::*;

use crate::error::{Error, Result};

macro_rules! check_ck_func {
    ($fl:expr, [ $( $func_name:ident),* ] ) => {
        $(
            if $fl.$func_name.is_none() {
                return Err(Error::Module(format!(
                    "{} has no entry point defined in Cryptoki library",
                    stringify!($func_name)
                )));
            }
        )*
    };
}

// Every function in the Cryptoki API MUST have an entry point defined in the
// Cryptoki library's CK_FUNCTION_LIST structure.
pub(crate) fn check_ck_functional_list_valid(
    ck_func_list_ptr: *const CK_FUNCTION_LIST,
) -> Result<()> {
    // Implementation via iteration over a pointer starting from
    // the C_Initialize field is not suitable due to the lack of retrieve
    // a function name.
    unsafe {
        let fl = *ck_func_list_ptr;
        check_ck_func!(
            fl,
            [
                C_Initialize,
                C_Finalize,
                C_GetInfo,
                C_GetFunctionList,
                C_GetSlotList,
                C_GetSlotInfo,
                C_GetTokenInfo,
                C_GetMechanismList,
                C_GetMechanismInfo,
                C_InitToken,
                C_InitPIN,
                C_SetPIN,
                C_OpenSession,
                C_CloseSession,
                C_CloseAllSessions,
                C_GetSessionInfo,
                C_GetOperationState,
                C_SetOperationState,
                C_Login,
                C_Logout,
                C_CreateObject,
                C_CopyObject,
                C_DestroyObject,
                C_GetObjectSize,
                C_GetAttributeValue,
                C_SetAttributeValue,
                C_FindObjectsInit,
                C_FindObjects,
                C_FindObjectsFinal,
                C_EncryptInit,
                C_Encrypt,
                C_EncryptUpdate,
                C_EncryptFinal,
                C_DecryptInit,
                C_Decrypt,
                C_DecryptUpdate,
                C_DecryptFinal,
                C_DigestInit,
                C_Digest,
                C_DigestUpdate,
                C_DigestKey,
                C_DigestFinal,
                C_SignInit,
                C_Sign,
                C_SignUpdate,
                C_SignFinal,
                C_SignRecoverInit,
                C_SignRecover,
                C_VerifyInit,
                C_Verify,
                C_VerifyUpdate,
                C_VerifyFinal,
                C_VerifyRecoverInit,
                C_VerifyRecover,
                C_DigestEncryptUpdate,
                C_DecryptDigestUpdate,
                C_SignEncryptUpdate,
                C_DecryptVerifyUpdate,
                C_GenerateKey,
                C_GenerateKeyPair,
                C_WrapKey,
                C_UnwrapKey,
                C_DeriveKey,
                C_SeedRandom,
                C_GenerateRandom,
                C_GetFunctionStatus,
                C_CancelFunction,
                C_WaitForSlotEvent
            ]
        );
    }
    Ok(())
}

macro_rules! from_byte_slice_to_num {
    ($char_slice:expr) => {
        std::str::from_utf8($char_slice)
            .map_err(|_| Error::InvalidValue)?
            .parse()
            .map_err(|_| Error::InvalidValue)
    };
}

macro_rules! from_byte_slice_to_num_unchecked {
    ($char_slice:expr) => {
        std::str::from_utf8($char_slice)
            .expect(
                "CK_CHAR slice must hold numeric characters \
                from the character set in Table 3 from PKCS#11 spec",
            )
            .parse()
            .expect("CK_CHAR slice must represent a valid number per PKCS#11 spec")
    };
}

pub(crate) use {from_byte_slice_to_num, from_byte_slice_to_num_unchecked};

pub(crate) fn string_from_blank_padded(field: &[CK_UTF8CHAR]) -> String {
    let decoded_str = String::from_utf8_lossy(field);
    decoded_str.trim_end_matches(' ').to_string()
}

// Convert rust string to pkcs11 C label. Label points to the 32-byte label
// of the token (which MUST be padded with blank characters, and which
// MUST not be null-terminated).
pub(crate) fn c_label_from_str(label: &str) -> Result<[u8; 32]> {
    let mut c_label: [u8; 32] = [b' '; 32];

    let mut i = 0;
    for c in label.chars() {
        if c == '\0' {
            return Err(Error::InvalidInput);
        }
        if i + c.len_utf8() > 32 {
            break;
        }
        let mut buf = [0u8; 4];
        let bytes = c.encode_utf8(&mut buf).as_bytes();
        c_label[i..i + bytes.len()].copy_from_slice(bytes);
        i += bytes.len();
    }

    Ok(c_label)
}

#[cfg(test)]
mod tests {
    use super::*;

    // from_byte_slice_to_num!

    fn parse_u8_from_slice(slice: &[u8]) -> Result<u8> {
        let val: u8 = from_byte_slice_to_num!(slice)?;
        Ok(val)
    }

    #[test]
    fn test_from_byte_slice_to_num_u8() {
        let val = parse_u8_from_slice(b"12").unwrap();
        assert_eq!(val, 12);
    }

    fn parse_u16_from_slice(slice: &[u8]) -> Result<u16> {
        let val: u16 = from_byte_slice_to_num!(slice)?;
        Ok(val)
    }

    #[test]
    fn test_from_byte_slice_to_num_u16() {
        let val = parse_u16_from_slice(b"2024").unwrap();
        assert_eq!(val, 2024);
    }

    #[test]
    fn test_from_byte_slice_to_num_invalid() {
        let result = parse_u16_from_slice(b"abcd");
        assert!(result.is_err());
    }

    #[test]
    fn test_from_byte_slice_to_num_empty() {
        let result = parse_u16_from_slice(b"");
        assert!(result.is_err());
    }

    #[test]
    fn test_from_byte_slice_to_num_non_utf8() {
        let result = parse_u16_from_slice(&[0xff]);
        assert!(result.is_err());
    }

    // from_byte_slice_to_num_unchecked!

    #[test]
    fn test_from_byte_slice_to_num_unchecked_valid() {
        let val: u16 = from_byte_slice_to_num_unchecked!(b"2024");
        assert_eq!(val, 2024);
    }

    #[test]
    #[should_panic(expected = "CK_CHAR slice must represent a valid number")]
    fn test_from_byte_slice_to_num_unchecked_panics() {
        let _: u16 = from_byte_slice_to_num_unchecked!(b"abcd");
    }

    // string_from_blank_padded

    #[test]
    fn test_string_from_blank_padded_no_padding() {
        let input: &[u8] = b"hello";
        assert_eq!(string_from_blank_padded(input), "hello");
    }

    #[test]
    fn test_string_from_blank_padded_with_trailing_spaces() {
        let input: &[u8] = b"hello   ";
        assert_eq!(string_from_blank_padded(input), "hello");
    }

    #[test]
    fn test_string_from_blank_padded_all_spaces() {
        let input: &[u8] = b"     ";
        assert_eq!(string_from_blank_padded(input), "");
    }

    #[test]
    fn test_string_from_blank_padded_empty() {
        let input: &[u8] = b"";
        assert_eq!(string_from_blank_padded(input), "");
    }

    #[test]
    fn test_string_from_blank_padded_invalid_utf8() {
        let input: &[u8] = &[0xff, 0xfe];
        let result = string_from_blank_padded(input);
        assert!(result.contains('\u{FFFD}'));
    }

    // c_label_from_str

    #[test]
    fn test_c_label_from_str_short() {
        let label = c_label_from_str("test").unwrap();
        let expected = {
            let mut e = [b' '; 32];
            e[..4].copy_from_slice(b"test");
            e
        };
        assert_eq!(label, expected);
    }

    #[test]
    fn test_c_label_from_str_exact_32() {
        let s = "a".repeat(32);
        let label = c_label_from_str(&s).unwrap();
        assert_eq!(label, [b'a'; 32]);
    }

    #[test]
    fn test_c_label_from_str_over_32() {
        let s = "a".repeat(40);
        let label = c_label_from_str(&s).unwrap();
        // Should be truncated to 32 bytes
        assert_eq!(label, [b'a'; 32]);
    }

    #[test]
    fn test_c_label_from_str_contains_null() {
        let err = c_label_from_str("ab\0cd");
        assert!(err.is_err());
    }

    #[test]
    fn test_c_label_from_str_empty() {
        let label = c_label_from_str("").unwrap();
        assert_eq!(label, [b' '; 32]);
    }

    #[test]
    fn test_c_label_from_str_multi_byte_char() {
        // U+00E9 = é, 2 bytes in UTF-8
        let label = c_label_from_str("\u{00e9}").unwrap();
        assert_eq!(label[0], 0xC3);
        assert_eq!(label[1], 0xA9);
        assert_eq!(label[2..], [b' '; 30]);
    }
}
