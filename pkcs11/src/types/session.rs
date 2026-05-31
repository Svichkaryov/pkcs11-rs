use {bitflags::bitflags, std::convert::TryFrom};

use pkcs11_sys::*;

use crate::error::{Error, Result};

use super::slot::Slot;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionHandle(CK_SESSION_HANDLE);

impl From<CK_SESSION_HANDLE> for SessionHandle {
    fn from(v: CK_SESSION_HANDLE) -> Self {
        Self(v)
    }
}

impl From<SessionHandle> for CK_SESSION_HANDLE {
    fn from(v: SessionHandle) -> Self {
        v.0
    }
}

impl std::fmt::Display for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session handle: {}", self.0)
    }
}

impl std::fmt::LowerHex for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session handle: {:08x}", self.0)
    }
}

impl std::fmt::UpperHex for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session handle: {:08X}", self.0)
    }
}

// CK_SESSION_INFO

bitflags! {
    /// Session Information Flags for [`CK_SESSION_INFO`](crate::doc_links::CK_SESSION_INFO)
    #[derive(Debug, Clone)]
    pub(crate) struct SessionInfoFlags: CK_FLAGS {
        const RW_SESSION = CKF_RW_SESSION;
        const SERIAL_SESSION = CKF_SERIAL_SESSION;
    }
}

/// Holds the session state, as described in
/// [`PKCS11-UG`](http://docs.oasis-open.org/pkcs11/pkcs11-ug/v2.40/pkcs11-ug-v2.40.html).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SessionState {
    /// The application has opened a read-only session. The application has
    /// read-only access to public token objects and read/write access
    /// to public session objects.
    RoPublic,
    /// The normal user has been authenticated to the token. The application
    /// has read-only access to all token objects (public or private) and
    /// read/write access to all session objects (public or private).
    RoUser,
    /// The application has opened a read/write session. The application has
    /// read/write access to all public objects.
    RwPublic,
    /// The normal user has been authenticated to the token. The application
    /// has read/write access to all objects.
    RwUser,
    /// The Security Officer has been authenticated to the token. The
    /// application has read/write access only to public objects on the token,
    /// not to private objects. The SO can set the normal user's PIN.
    RwSecurityOfficer,
}

impl TryFrom<CK_STATE> for SessionState {
    type Error = Error;

    fn try_from(value: CK_STATE) -> Result<Self> {
        match value {
            CKS_RO_PUBLIC_SESSION => Ok(Self::RoPublic),
            CKS_RO_USER_FUNCTIONS => Ok(Self::RoUser),
            CKS_RW_PUBLIC_SESSION => Ok(Self::RwPublic),
            CKS_RW_USER_FUNCTIONS => Ok(Self::RwUser),
            CKS_RW_SO_FUNCTIONS => Ok(Self::RwSecurityOfficer),
            _ => Err(Error::InvalidValue),
        }
    }
}

impl std::fmt::Display for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionState::RoPublic => write!(f, "Ro public"),
            SessionState::RoUser => write!(f, "Ro user"),
            SessionState::RwPublic => write!(f, "Rw public"),
            SessionState::RwUser => write!(f, "Rw user"),
            SessionState::RwSecurityOfficer => write!(f, "Rw security officer"),
            // _ => write!(f, "Unknown session state")
        }
    }
}

/// Provides information about a session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    slot_id: Slot,
    state: SessionState,
    /// Bit flags that define the type of session
    flags: SessionInfoFlags,
    device_error: u64,
}

impl SessionInfo {
    /// ID of the slot that interfaces with the token
    pub fn slot_id(&self) -> Slot {
        self.slot_id
    }

    /// The state of the session
    pub fn session_state(&self) -> SessionState {
        self.state
    }

    /// True if the session is read/write; false if the
    /// session is read-only
    pub fn rw_session(&self) -> bool {
        self.flags.contains(SessionInfoFlags::RW_SESSION)
    }

    /// This value is provided for backward compatibility,
    /// and should always be set to true
    pub fn serial_session(&self) -> bool {
        self.flags.contains(SessionInfoFlags::SERIAL_SESSION)
    }

    /// An error code defined by the cryptographic device. Used for errors
    /// not covered by Cryptoki.
    pub fn device_error(&self) -> u64 {
        self.device_error
    }
}

impl TryFrom<CK_SESSION_INFO> for SessionInfo {
    type Error = Error;

    fn try_from(session_info: CK_SESSION_INFO) -> Result<Self> {
        Ok(Self {
            slot_id: session_info.slotID.into(),
            state: SessionState::try_from(session_info.state)?,
            flags: SessionInfoFlags::from_bits_truncate(session_info.flags),
            #[allow(clippy::useless_conversion)]
            device_error: session_info.ulDeviceError.into(),
        })
    }
}

// CK_USER_TYPE

/// Holds the types of Cryptoki users.
#[derive(Debug, Copy, Clone)]
pub enum UserType {
    /// Security Officer
    So,
    /// Normal user
    User,
    /// Context Specific
    ContextSpecific,
}

#[doc(hidden)]
impl From<UserType> for CK_USER_TYPE {
    fn from(value: UserType) -> Self {
        match value {
            UserType::So => CKU_SO,
            UserType::User => CKU_USER,
            UserType::ContextSpecific => CKU_CONTEXT_SPECIFIC,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // SessionHandle

    #[test]
    fn test_handle_from_ck_session_handle() {
        let handle = SessionHandle::from(42);
        let ck: CK_SESSION_HANDLE = handle.into();
        assert_eq!(ck, 42);
    }

    // SessionState

    #[test]
    fn test_session_state_try_from_valid() {
        assert_eq!(
            SessionState::try_from(CKS_RO_PUBLIC_SESSION).unwrap(),
            SessionState::RoPublic
        );
        assert_eq!(
            SessionState::try_from(CKS_RO_USER_FUNCTIONS).unwrap(),
            SessionState::RoUser
        );
        assert_eq!(
            SessionState::try_from(CKS_RW_PUBLIC_SESSION).unwrap(),
            SessionState::RwPublic
        );
        assert_eq!(
            SessionState::try_from(CKS_RW_USER_FUNCTIONS).unwrap(),
            SessionState::RwUser
        );
        assert_eq!(
            SessionState::try_from(CKS_RW_SO_FUNCTIONS).unwrap(),
            SessionState::RwSecurityOfficer
        );
    }

    #[test]
    fn test_session_state_try_from_invalid() {
        let err = SessionState::try_from(999);
        assert!(err.is_err());
    }

    // SessionInfo

    #[test]
    fn test_session_info_try_from_valid() {
        let ck = CK_SESSION_INFO {
            slotID: 1,
            state: CKS_RW_USER_FUNCTIONS,
            flags: CKF_SERIAL_SESSION,
            ulDeviceError: 0,
        };
        let info = SessionInfo::try_from(ck).unwrap();
        let ck_slot: CK_SLOT_ID = info.slot_id().into();
        assert_eq!(ck_slot, 1);
        assert_eq!(info.session_state(), SessionState::RwUser);
        assert!(!info.rw_session());
        assert!(info.serial_session());
        assert_eq!(info.device_error(), 0);
    }

    #[test]
    fn test_session_info_rw_session() {
        let ck = CK_SESSION_INFO {
            slotID: 0,
            state: CKS_RW_PUBLIC_SESSION,
            flags: CKF_SERIAL_SESSION | CKF_RW_SESSION,
            ulDeviceError: 0,
        };
        let info = SessionInfo::try_from(ck).unwrap();
        assert!(info.rw_session());
    }

    // UserType

    #[test]
    fn test_user_type_to_ck_user_type() {
        assert_eq!(CK_USER_TYPE::from(UserType::So), CKU_SO);
        assert_eq!(CK_USER_TYPE::from(UserType::User), CKU_USER);
        assert_eq!(
            CK_USER_TYPE::from(UserType::ContextSpecific),
            CKU_CONTEXT_SPECIFIC
        );
    }

    // SessionInfoFlags

    #[test]
    fn test_session_info_flags_rw() {
        let flags =
            SessionInfoFlags::from_bits_truncate(CKF_SERIAL_SESSION | CKF_RW_SESSION);
        assert!(flags.contains(SessionInfoFlags::RW_SESSION));
        assert!(flags.contains(SessionInfoFlags::SERIAL_SESSION));
    }

    #[test]
    fn test_session_info_flags_serial_only() {
        let flags = SessionInfoFlags::from_bits_truncate(CKF_SERIAL_SESSION);
        assert!(!flags.contains(SessionInfoFlags::RW_SESSION));
        assert!(flags.contains(SessionInfoFlags::SERIAL_SESSION));
    }
}
