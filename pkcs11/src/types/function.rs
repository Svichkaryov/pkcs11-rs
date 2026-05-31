use pkcs11_sys::{CK_C_INITIALIZE_ARGS, CKF_OS_LOCKING_OK};

/// Structure containing information on how the library should deal with
/// multi-threaded access.
#[derive(Debug, Copy, Clone)]
pub enum InitializeArgs {
    /// The application won't be accessing the Cryptoki library from multiple
    /// threads simultaneously.
    Null,

    /// The application will be performing multi-threaded Cryptoki access, and
    /// the library needs to use the native operating system primitives to
    /// ensure safe multi-threaded access. If the library is unable to do this,
    /// [`initialize`] should return with the value [`CantLock`].
    ///
    /// [`initialize`]: crate::doc_links::Pkcs11Module::initialize
    /// [`CantLock`]: crate::doc_links::CryptokiRetVal::CantLock
    OsLocking,
}

impl From<InitializeArgs> for CK_C_INITIALIZE_ARGS {
    fn from(init_args: InitializeArgs) -> Self {
        let mut ck_c_init_arg = CK_C_INITIALIZE_ARGS::default();
        if let InitializeArgs::OsLocking = init_args {
            ck_c_init_arg.flags = CKF_OS_LOCKING_OK;
        }
        ck_c_init_arg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initialize_args_null() {
        let ck: CK_C_INITIALIZE_ARGS = InitializeArgs::Null.into();
        assert_eq!(ck.flags, 0);
    }

    #[test]
    fn test_initialize_args_os_locking() {
        let ck: CK_C_INITIALIZE_ARGS = InitializeArgs::OsLocking.into();
        assert_eq!(ck.flags, CKF_OS_LOCKING_OK);
    }
}
