//! What the device tells NervesHub about the firmware it is running.
//!
//! NervesHub reads device-reported metadata through the update tool that
//! recognises it (`NervesHub.Firmwares.UpdateTool.for_device_metadata/2`). We
//! declare `update_tool: "esp-idf"` so the choice is explicit rather than
//! sniffed.
//!
//! # No UUID
//!
//! We deliberately do not send a firmware UUID. NervesHub derives it from
//! `app_elf_sha256` using the same rule it applied when the image was uploaded,
//! so there is exactly one implementation of that convention and a device agent
//! cannot drift from it. We send the hash; the server does the rest.

use serde_json::{json, Value};

/// The fields NervesHub reads, all sourced from the running app's
/// `esp_app_desc_t` and image header.
#[derive(Debug, Clone, PartialEq)]
pub struct FirmwareMetadata {
    /// `PROJECT_NAME` — must match the NervesHub product name.
    pub project_name: String,
    /// `PROJECT_VER` — NervesHub normalises this to SemVer and rejects what it
    /// cannot read, so set it explicitly in CMakeLists.txt.
    pub version: String,
    /// Lowercase hex of `esp_app_desc_t.app_elf_sha256`.
    pub app_elf_sha256: String,
    /// The ESP-IDF version the image was built against.
    pub idf_ver: String,
    /// `esp_image_header_t.chip_id`.
    ///
    /// Read from the image header rather than from `esp_chip_info()`: the
    /// runtime's `esp_chip_model_t` and the image's `esp_chip_id_t` are
    /// different enumerations that happen to agree for most parts but not for
    /// the original ESP32 (model 1, chip id 0).
    pub chip_id: u16,
}

/// The part name for an `esp_image_header_t.chip_id`.
///
/// Same table NervesHub keys its platform and architecture off, so a device and
/// the server agree on what to call the thing. Note that a plain ESP32 is
/// `0x0000`: an id of zero is a real answer rather than a missing one, which is
/// worth knowing before treating it as unset.
pub fn chip_name(chip_id: u16) -> Option<&'static str> {
    match chip_id {
        0x0000 => Some("esp32"),
        0x0002 => Some("esp32s2"),
        0x0005 => Some("esp32c3"),
        0x0009 => Some("esp32s3"),
        0x000C => Some("esp32c2"),
        0x000D => Some("esp32c6"),
        0x0010 => Some("esp32h2"),
        0x0012 => Some("esp32p4"),
        0x0017 => Some("esp32c5"),
        _ => None,
    }
}

impl FirmwareMetadata {
    /// The `phx_join` payload.
    ///
    /// Both of the others are about an update the device is still working on,
    /// and `None` omits each. NervesHub abandons an update in progress for a
    /// device that joins naming neither.
    ///
    /// - `currently_downloading_uuid`: the firmware UUID of the image being
    ///   downloaded. Every NervesHub reads it, and keeps the update in progress.
    /// - `current_update_id`: the update's `update_id`, sent as
    ///   `current_update_id`. A NervesHub with update IDs keeps that attempt,
    ///   or reopens it if it went unanswered, and abandons any other.
    pub fn join_params(
        &self,
        device_api_version: &str,
        currently_downloading_uuid: Option<&str>,
        current_update_id: Option<&str>,
        boot: BootReport,
    ) -> Value {
        let mut params = json!({
            "device_api_version": device_api_version,
            "update_tool": "esp-idf",
            "esp_idf_project_name": self.project_name,
            "esp_idf_version": self.version,
            "esp_idf_app_elf_sha256": self.app_elf_sha256,
            "esp_idf_ver": self.idf_ver,
            "esp_idf_chip_id": self.chip_id,
        });

        if let Some(uuid) = currently_downloading_uuid {
            params["currently_downloading_uuid"] = json!(uuid);
        }

        if let Some(update_id) = current_update_id {
            params["current_update_id"] = json!(update_id);
        }

        params["meta"] = boot.payload();

        params
    }
}

/// What the device can say at join time about the image it is running.
///
/// Both facts are only knowable at startup, and both are read by NervesHub from
/// the join rather than from a later message -- which matters, because a device
/// that reverted may never get as far as sending anything else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootReport {
    /// The running image is not on probation: either it was confirmed, or it
    /// was never on probation because it arrived over a cable.
    pub firmware_validated: bool,
    /// The bootloader rolled back to this image because the last update failed
    /// to prove itself. NervesHub shows this as "Revert detected" and stops
    /// treating the device as merely out of date.
    pub firmware_auto_revert_detected: bool,
}

impl BootReport {
    pub fn payload(&self) -> Value {
        json!({
            "firmware_validated": self.firmware_validated,
            "firmware_auto_revert_detected": self.firmware_auto_revert_detected,
        })
    }
}

/// Reads the running application's metadata.
///
/// `esp_app_get_description()` supplies everything except `chip_id`, which
/// lives in the image header at offset 12 of the running partition.
#[cfg(target_os = "espidf")]
pub fn running_firmware() -> Result<FirmwareMetadata, crate::Error> {
    use esp_idf_svc::sys;

    // SAFETY: both calls return pointers to static/flash-mapped data owned by
    // the IDF, valid for the lifetime of the program.
    unsafe {
        let desc = sys::esp_app_get_description();
        if desc.is_null() {
            return Err(crate::Error::Metadata("no app description"));
        }
        let desc = &*desc;

        Ok(FirmwareMetadata {
            project_name: cstr(&desc.project_name),
            version: cstr(&desc.version),
            app_elf_sha256: hex(&desc.app_elf_sha256),
            idf_ver: cstr(&desc.idf_ver),
            chip_id: running_chip_id()?,
        })
    }
}

/// `esp_image_header_t.chip_id` — a little-endian u16 at offset 12 of the
/// running partition. Mirrors what NervesHub parses out of the uploaded image,
/// so the device and the server always agree on the platform.
#[cfg(target_os = "espidf")]
fn running_chip_id() -> Result<u16, crate::Error> {
    use esp_idf_svc::sys;

    unsafe {
        let partition = sys::esp_ota_get_running_partition();
        if partition.is_null() {
            return Err(crate::Error::Metadata("no running partition"));
        }

        let mut header = [0u8; 24];
        let err = sys::esp_partition_read(
            partition,
            0,
            header.as_mut_ptr() as *mut core::ffi::c_void,
            header.len(),
        );

        if err != sys::ESP_OK {
            return Err(crate::Error::Metadata("could not read image header"));
        }

        Ok(u16::from_le_bytes([header[12], header[13]]))
    }
}

#[cfg(target_os = "espidf")]
fn cstr(bytes: &[core::ffi::c_char]) -> String {
    let bytes: Vec<u8> = bytes
        .iter()
        .map(|c| *c as u8)
        .take_while(|c| *c != 0)
        .collect();

    String::from_utf8_lossy(&bytes).trim().to_string()
}

#[cfg(target_os = "espidf")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> FirmwareMetadata {
        FirmwareMetadata {
            project_name: "my_app".into(),
            version: "1.2.3".into(),
            app_elf_sha256: "ab".repeat(32),
            idf_ver: "v5.2.1".into(),
            chip_id: 9,
        }
    }

    #[test]
    fn join_params_match_what_nerveshub_reads() {
        let params = metadata().join_params("2.2.0", None, None, BootReport::default());

        // These key names are a contract with
        // NervesHub.Firmwares.UpdateTool.EspIdf.metadata_from_device/1.
        assert_eq!(params["update_tool"], "esp-idf");
        assert_eq!(params["esp_idf_project_name"], "my_app");
        assert_eq!(params["esp_idf_version"], "1.2.3");
        assert_eq!(params["esp_idf_ver"], "v5.2.1");
        assert_eq!(params["esp_idf_chip_id"], 9);
        assert_eq!(params["device_api_version"], "2.2.0");
    }

    #[test]
    fn no_uuid_is_sent() {
        let params = metadata().join_params("2.2.0", None, None, BootReport::default());
        assert!(params.get("uuid").is_none());
        assert!(params.get("nerves_fw_uuid").is_none());
    }

    #[test]
    fn currently_downloading_is_omitted_when_absent() {
        let params = metadata().join_params("2.2.0", None, None, BootReport::default());
        assert!(params.get("currently_downloading_uuid").is_none());
    }

    #[test]
    fn currently_downloading_is_included_when_present() {
        let params = metadata().join_params("2.2.0", Some("abc-123"), None, BootReport::default());
        assert_eq!(params["currently_downloading_uuid"], "abc-123");
    }

    // Older servers read only `currently_downloading_uuid`, so it goes
    // alongside the update ID rather than being replaced by it.
    #[test]
    fn the_current_update_id_goes_alongside_the_firmware_uuid() {
        let params = metadata().join_params(
            "2.2.0",
            Some("abc-123"),
            Some("4f1c2a9e-8d3b-4c6a-9e2f-1a2b3c4d5e6f"),
            BootReport::default(),
        );

        assert_eq!(params["currently_downloading_uuid"], "abc-123");
        assert_eq!(params["current_update_id"], "4f1c2a9e-8d3b-4c6a-9e2f-1a2b3c4d5e6f");
    }

    // Left out rather than sent as null or "", as a server before update IDs
    // has never seen the key.
    #[test]
    fn no_current_update_id_is_sent_without_one() {
        let params = metadata().join_params("2.2.0", Some("abc-123"), None, BootReport::default());
        assert!(params.get("current_update_id").is_none());
    }

    // NervesHub reads both of these from the join, under "meta". A device that
    // reverted may never send anything after the join, so the join is the only
    // place the fact reliably fits.
    // A plain ESP32 is id zero, so "no chip id" and "the most common chip" look
    // identical to anything treating zero as absent.
    #[test]
    fn chip_zero_is_a_real_part_and_not_a_missing_one() {
        assert_eq!(chip_name(0x0000), Some("esp32"));
    }

    #[test]
    fn the_chips_this_crate_is_built_for_are_named() {
        assert_eq!(chip_name(0x0009), Some("esp32s3"));
        assert_eq!(chip_name(0x000D), Some("esp32c6"));
        assert_eq!(chip_name(0xBEEF), None);
    }

    #[test]
    fn the_join_carries_what_the_device_knows_about_its_own_boot() {
        let boot = BootReport {
            firmware_validated: true,
            firmware_auto_revert_detected: false,
        };
        let params = metadata().join_params("2.2.0", None, None, boot);

        assert_eq!(params["meta"]["firmware_validated"], json!(true));
        assert_eq!(params["meta"]["firmware_auto_revert_detected"], json!(false));
    }

    #[test]
    fn a_revert_is_reported_as_the_platform_names_it() {
        let boot = BootReport {
            firmware_validated: false,
            firmware_auto_revert_detected: true,
        };
        let params = metadata().join_params("2.2.0", None, None, boot);

        assert_eq!(params["meta"]["firmware_auto_revert_detected"], json!(true));
        assert_eq!(params["meta"]["firmware_validated"], json!(false));
    }
}
