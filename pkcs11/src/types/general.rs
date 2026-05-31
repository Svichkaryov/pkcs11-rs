use {bitflags::bitflags, secrecy::SecretString, std::convert::TryFrom};

use pkcs11_sys::*;

use crate::{
    ck_util::{
        from_byte_slice_to_num, from_byte_slice_to_num_unchecked,
        string_from_blank_padded,
    },
    error::{Error, Result},
};

// Ulong

/// An unsigned value.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ulong(CK_ULONG);

impl From<CK_ULONG> for Ulong {
    fn from(v: CK_ULONG) -> Self {
        Self(v)
    }
}

impl From<Ulong> for CK_ULONG {
    fn from(v: Ulong) -> Self {
        v.0
    }
}

impl TryFrom<usize> for Ulong {
    type Error = Error;

    fn try_from(ulong: usize) -> Result<Self> {
        Ok(Ulong(ulong.try_into().map_err(|_| Error::InvalidValue)?))
    }
}

impl From<Ulong> for usize {
    fn from(ulong: Ulong) -> Self {
        ulong.0 as usize
    }
}

// Version

/// Identifies the version of a Cryptoki interface, a Cryptoki library, or an
/// SSL or TLS implementation, or the hardware or firmware version of a slot
/// or token.
#[derive(Debug, Clone, Copy)]
pub struct Version(CK_VERSION);

impl Version {
    pub fn new(major: u8, minor: u8) -> Self {
        Self(CK_VERSION { major, minor })
    }

    pub fn major(&self) -> u8 {
        self.0.major
    }
    pub fn minor(&self) -> u8 {
        self.0.minor
    }
}

impl From<CK_VERSION> for Version {
    fn from(v: CK_VERSION) -> Self {
        Self(v)
    }
}

impl From<Version> for CK_VERSION {
    fn from(v: Version) -> Self {
        v.0
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.major() == other.major() && self.minor() == other.minor()
    }
}

impl Eq for Version {}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major(), self.minor())
    }
}

pub type SecretPin = SecretString;

// CK_DATE

/// Identifies a date.
#[derive(Debug, Clone, Copy)]
pub struct Date(CK_DATE);

impl Date {
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self> {
        let y = format!("{year:04}");
        let m = format!("{month:02}");
        let d = format!("{day:02}");

        Self::try_from(CK_DATE {
            year: y.as_bytes()[..4].try_into().unwrap(),
            month: m.as_bytes()[..2].try_into().unwrap(),
            day: d.as_bytes()[..2].try_into().unwrap(),
        })
    }

    pub fn new_empty() -> Self {
        Self(CK_DATE {
            year: "0000".as_bytes()[..4].try_into().unwrap(),
            month: "0000".as_bytes()[..2].try_into().unwrap(),
            day: "0000".as_bytes()[..2].try_into().unwrap(),
        })
    }

    pub fn year(&self) -> u16 {
        from_byte_slice_to_num_unchecked!(&self.0.year)
    }

    pub fn month(&self) -> u8 {
        from_byte_slice_to_num_unchecked!(&self.0.month)
    }

    pub fn day(&self) -> u8 {
        from_byte_slice_to_num_unchecked!(&self.0.day)
    }

    pub fn is_empty(&self) -> bool {
        self.year() == 0 && self.month() == 0 && self.day() == 0
    }
}

impl From<Date> for CK_DATE {
    fn from(v: Date) -> Self {
        v.0
    }
}

impl TryFrom<CK_DATE> for Date {
    type Error = Error;

    fn try_from(ck_date: CK_DATE) -> Result<Self> {
        let year: u16 = from_byte_slice_to_num!(&ck_date.year)?;
        let month: u8 = from_byte_slice_to_num!(&ck_date.month)?;
        let day: u8 = from_byte_slice_to_num!(&ck_date.day)?;

        if !(1900..=9999).contains(&year) {
            return Err(Error::InvalidValue);
        }
        if !(1..=12).contains(&month) {
            return Err(Error::InvalidValue);
        }
        if !(1..=31).contains(&day) {
            return Err(Error::InvalidValue);
        }

        Ok(Self(ck_date))
    }
}

/// Display format: YYYY-MM-DD
impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}",
            self.year(),
            self.month(),
            self.day()
        )
    }
}

impl PartialEq for Date {
    fn eq(&self, other: &Self) -> bool {
        self.year() == other.year()
            && self.month() == other.month()
            && self.day() == other.day()
    }
}

impl Eq for Date {}

// CK_INFO

bitflags! {
    #[derive(Debug, Clone)]
    struct InfoFlags: CK_FLAGS {
        // Reserved
    }
}

/// General information about Cryptoki.
#[derive(Debug, Clone)]
pub struct Info {
    cryptoki_version: Version,
    manufacturer_id: String,
    /// Bit flags reserved for future versions. MUST be zero for this version.
    _flags: InfoFlags,
    library_description: String,
    library_version: Version,
}

impl Info {
    /// Cryptoki interface version number, for compatibility with future
    /// revisions of this interface.
    pub fn cryptoki_version(&self) -> Version {
        self.cryptoki_version
    }

    /// ID of the Cryptoki library manufacturer. Max length is 32 bytes.
    pub fn manufacturer_id(&self) -> &str {
        &self.manufacturer_id
    }

    /// Character-string description of the library. Max length is 32 bytes.
    pub fn library_description(&self) -> &str {
        &self.library_description
    }

    /// Cryptoki library version number.
    pub fn library_version(&self) -> Version {
        self.library_version
    }
}

impl TryFrom<CK_INFO> for Info {
    type Error = Error;
    fn try_from(ck_info: CK_INFO) -> Result<Self> {
        if ck_info.flags != 0 {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            cryptoki_version: ck_info.cryptokiVersion.into(),
            manufacturer_id: string_from_blank_padded(&ck_info.manufacturerID),
            _flags: InfoFlags::empty(),
            library_description: string_from_blank_padded(&ck_info.libraryDescription),
            library_version: ck_info.libraryVersion.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::TryInto;

    // Ulong

    #[test]
    fn test_ulong_from_ck_ulong() {
        let ulong = Ulong::from(42);
        let ck_ulong: CK_ULONG = ulong.into();
        assert_eq!(ck_ulong, 42);
    }

    #[test]
    fn test_ulong_try_from_usize() {
        let ulong = Ulong::try_from(123usize).unwrap();
        let ck_ulong: CK_ULONG = ulong.into();
        assert_eq!(ck_ulong, 123);
    }

    // Version

    #[test]
    fn test_version_new() {
        let v = Version::new(3, 2);
        assert_eq!(v.major(), 3);
        assert_eq!(v.minor(), 2);
    }

    #[test]
    fn test_version_eq() {
        let a = Version::new(3, 0);
        let b = Version::new(3, 0);
        let c = Version::new(2, 40);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn test_version_from_ck_version() {
        let ck = CK_VERSION {
            major: 2,
            minor: 40,
        };
        let v = Version::from(ck);
        assert_eq!(v.major(), 2);
        assert_eq!(v.minor(), 40);
    }

    #[test]
    fn test_version_into_ck_version() {
        let v = Version::new(2, 1);
        let ck: CK_VERSION = v.into();
        assert_eq!(ck.major, 2);
        assert_eq!(ck.minor, 1);
    }

    // Date

    #[test]
    fn test_date_new_valid() {
        let d = Date::new(2026, 5, 15).unwrap();
        assert_eq!(d.year(), 2026);
        assert_eq!(d.month(), 5);
        assert_eq!(d.day(), 15);
    }

    #[test]
    fn test_date_eq() {
        let a = Date::new(2026, 6, 10).unwrap();
        let b = Date::new(2026, 6, 10).unwrap();
        let c = Date::new(2026, 10, 20).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_date_is_empty() {
        let empty = Date::new_empty();
        assert!(empty.is_empty());

        let not_empty = Date::new(2024, 1, 1).unwrap();
        assert!(!not_empty.is_empty());
    }

    #[test]
    fn test_date_invalid() {
        let err = Date::new(0, 0, 0);
        assert!(err.is_err());
        let err = Date::new(1899, 14, 51);
        assert!(err.is_err());
        let err = Date::new(10000, 14, 51);
        assert!(err.is_err());
    }

    #[test]
    fn test_date_invalid_year() {
        let err = Date::new(0, 0, 0);
        assert!(err.is_err());
        let err = Date::new(1899, 1, 1);
        assert!(err.is_err());
        let err = Date::new(10000, 1, 1);
        assert!(err.is_err());
    }

    #[test]
    fn test_date_invalid_month() {
        let err = Date::new(2024, 0, 1);
        assert!(err.is_err());
        let err = Date::new(2024, 13, 1);
        assert!(err.is_err());
    }

    #[test]
    fn test_date_invalid_day() {
        let err = Date::new(2024, 1, 0);
        assert!(err.is_err());
        let err = Date::new(2024, 1, 32);
        assert!(err.is_err());
    }

    #[test]
    fn test_date_from_ck_date() {
        let ck = CK_DATE {
            year: [b'2', b'0', b'2', b'6'],
            month: [b'0', b'6'],
            day: [b'1', b'5'],
        };
        let d: Date = ck.try_into().unwrap();
        assert_eq!(d.year(), 2026);
        assert_eq!(d.month(), 6);
        assert_eq!(d.day(), 15);
    }

    #[test]
    fn test_date_into_ck_date() {
        let d = Date::new(2026, 12, 25).unwrap();
        let ck: CK_DATE = d.into();
        assert_eq!(&ck.year, b"2026");
        assert_eq!(&ck.month, b"12");
        assert_eq!(&ck.day, b"25");
    }

    #[test]
    fn test_date_from_ck_date_invalid_year() {
        let ck = CK_DATE {
            year: [b'a', b'b', b'c', b'd'],
            month: [b'0', b'1'],
            day: [b'0', b'1'],
        };
        let err: Result<Date> = ck.try_into();
        assert!(err.is_err());
    }

    // Info

    fn string_to_blank_padded(src: &[u8], len: usize) -> [u8; 32] {
        let mut out = [b' '; 32];
        let copy_len = src.len().min(len);
        out[..copy_len].copy_from_slice(&src[..copy_len]);
        out
    }

    #[test]
    fn test_info_try_from_ck_info_valid() {
        let ck = CK_INFO {
            cryptokiVersion: CK_VERSION { major: 3, minor: 0 },
            manufacturerID: string_to_blank_padded(b"TestMfg       ", 32),
            flags: 0,
            libraryDescription: string_to_blank_padded(b"Test Lib       ", 32),
            libraryVersion: CK_VERSION { major: 1, minor: 0 },
        };
        let info = Info::try_from(ck).unwrap();
        assert_eq!(info.cryptoki_version(), Version::new(3, 0));
        assert_eq!(info.manufacturer_id(), "TestMfg");
        assert_eq!(info.library_description(), "Test Lib");
        assert_eq!(info.library_version(), Version::new(1, 0));
    }

    #[test]
    fn test_info_try_from_ck_info_nonzero_flags() {
        let ck = CK_INFO {
            cryptokiVersion: CK_VERSION { major: 3, minor: 0 },
            manufacturerID: [0u8; 32],
            flags: 1,
            libraryDescription: [0u8; 32],
            libraryVersion: CK_VERSION { major: 1, minor: 0 },
        };
        let err = Info::try_from(ck);
        assert!(err.is_err());
    }
}
