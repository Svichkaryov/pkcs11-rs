use bitflags::bitflags;

use pkcs11_sys::*;

use crate::{ck_util::string_from_blank_padded, types::Version};

/// Identifies a slot.
///
/// A list of slots is returned by [`get_all_slots`], [`get_slots_with_token`] or
/// [`get_slots_with_initialized_token`].
///
/// [`get_all_slots`]: crate::doc_links::Pkcs11Module::get_all_slots
/// [`get_slots_with_token`]: crate::doc_links::Pkcs11Module::get_slots_with_token
/// [`get_slots_with_initialized_token`]: crate::doc_links::Pkcs11Module::get_slots_with_initialized_token
#[derive(Debug, Clone, Copy)]
pub struct Slot(CK_SLOT_ID);

impl From<CK_SLOT_ID> for Slot {
    fn from(v: CK_SLOT_ID) -> Self {
        Self(v)
    }
}

impl From<Slot> for CK_SLOT_ID {
    fn from(v: Slot) -> Self {
        v.0
    }
}

impl std::fmt::Display for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot id: {}", self.0)
    }
}

impl std::fmt::LowerHex for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot id: {:08x}", self.0)
    }
}

impl std::fmt::UpperHex for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot id: {:08X}", self.0)
    }
}

//

bitflags! {
    #[derive(Debug, Clone)]
    /// Slot information flags for [`CK_SLOT_INFO`](crate::doc_links::CK_SLOT_INFO)
    struct SlotInfoFlags: CK_FLAGS {
        const TOKEN_PRESENT = CKF_TOKEN_PRESENT;
        const REMOVABLE_DEVICE = CKF_REMOVABLE_DEVICE;
        const HW_SLOT = CKF_HW_SLOT;
    }
}

/// Information about a slot.
#[derive(Debug, Clone)]
pub struct SlotInfo {
    slot_description: String,
    manufacturer_id: String,
    /// Bits flags that provide capabilities of the slot.
    flags: SlotInfoFlags,
    hardware_version: Version,
    firmware_version: Version,
}

impl SlotInfo {
    /// Character-string description of the slot. Max length is 64 bytes.
    pub fn slot_description(&self) -> &str {
        &self.slot_description
    }

    /// ID of the slot manufacturer. Max length is 32 bytes.
    pub fn manufacturer_id(&self) -> &str {
        &self.manufacturer_id
    }

    /// Version number of the slot's hardware.
    pub fn hardware_version(&self) -> Version {
        self.hardware_version
    }

    /// Version number of the slot's firmware.
    pub fn firmware_version(&self) -> Version {
        self.firmware_version
    }

    /// True if a token is present in the slot (e.g., a device is
    /// in the reader).
    pub fn token_present(&self) -> bool {
        self.flags.contains(SlotInfoFlags::TOKEN_PRESENT)
    }

    /// True if the reader supports removable devices.
    ///
    /// For a given slot, this flag *never changes*.
    /// In addition, if this return `false` for a given slot, then the
    /// [`token_present`](Self::token_present) for that slot is always `true`.
    /// That is, if a slot does not support a removable device, then that slot
    /// always has a token in it.
    pub fn removable_device(&self) -> bool {
        self.flags.contains(SlotInfoFlags::REMOVABLE_DEVICE)
    }

    /// True if the slot is a hardware slot, as opposed to a software slot
    /// implementing a "soft token".
    pub fn hardware_slot(&self) -> bool {
        self.flags.contains(SlotInfoFlags::HW_SLOT)
    }
}

impl From<CK_SLOT_INFO> for SlotInfo {
    fn from(ck_slot_info: CK_SLOT_INFO) -> Self {
        Self {
            slot_description: string_from_blank_padded(&ck_slot_info.slotDescription),
            manufacturer_id: string_from_blank_padded(&ck_slot_info.manufacturerID),
            flags: SlotInfoFlags::from_bits_truncate(ck_slot_info.flags),
            hardware_version: ck_slot_info.hardwareVersion.into(),
            firmware_version: ck_slot_info.firmwareVersion.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Slot

    #[test]
    fn test_slot_from_ck_slot_id() {
        let slot = Slot::from(42);
        let ck: CK_ULONG = slot.into();
        assert_eq!(ck, 42);
    }

    // SlotInfo

    fn blank_padded_fixed<const N: usize>(src: &[u8]) -> [u8; N] {
        let mut out = [b' '; N];
        let copy_len = src.len().min(N);
        out[..copy_len].copy_from_slice(&src[..copy_len]);
        out
    }

    #[test]
    fn test_slot_info_from_ck_slot_info() {
        let ck = CK_SLOT_INFO {
            slotDescription: blank_padded_fixed(b"Slot 1       "),
            manufacturerID: blank_padded_fixed(b"Mfg          "),
            flags: CKF_TOKEN_PRESENT | CKF_HW_SLOT,
            hardwareVersion: CK_VERSION { major: 1, minor: 0 },
            firmwareVersion: CK_VERSION { major: 2, minor: 3 },
        };
        let info = SlotInfo::from(ck);
        assert_eq!(info.slot_description(), "Slot 1");
        assert_eq!(info.manufacturer_id(), "Mfg");
        assert!(info.token_present());
        assert!(!info.removable_device());
        assert!(info.hardware_slot());
        assert_eq!(info.hardware_version(), Version::new(1, 0));
        assert_eq!(info.firmware_version(), Version::new(2, 3));
    }
}
