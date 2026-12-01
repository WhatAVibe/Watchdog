//! Authenticode and security-catalog verification.
//!
//! `WinVerifyTrust` on a file alone reports nearly every inbox Windows binary as
//! unsigned, because most of them are vouched for by a security catalog rather than
//! an embedded signature. This checks the catalog as well, so `cmd.exe` is not
//! reported as an unsigned stranger.

use std::{os::windows::ffi::OsStrExt, path::Path};

use windows::Win32::{
    Foundation::{CloseHandle, HWND},
    Security::{
        Cryptography::Catalog::{
            CATALOG_INFO, CryptCATAdminAcquireContext, CryptCATAdminCalcHashFromFileHandle,
            CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
            CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
        },
        Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW},
        WinTrust::{
            WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
            WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
            WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
            WTHelperProvDataFromStateData, WinVerifyTrustEx,
        },
    },
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING, SetFilePointer,
    },
};
use windows::core::PCWSTR;

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800B0101u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B010Au32 as i32;
const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B0004u32 as i32;
const CRYPT_E_SECURITY_SETTINGS: i32 = 0x80092026u32 as i32;

#[derive(Clone, Debug, Default)]
pub struct SignatureInfo {
    /// `signed`, `unsigned`, `invalid`, `expired`, or `unknown`.
    pub status: String,
    /// Human-readable provenance, such as the catalog that vouched for the file.
    pub detail: Option<String>,
    /// Best-effort publisher CN from the embedded signer certificate.
    pub publisher: Option<String>,
}

impl SignatureInfo {
    pub fn signed(&self) -> bool {
        self.status == "signed"
    }

    pub fn unsigned(&self) -> bool {
        self.status == "unsigned"
    }

    fn unknown(detail: impl Into<String>) -> Self {
        Self {
            status: "unknown".into(),
            detail: Some(detail.into()),
            publisher: None,
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn publisher_from_state(state: windows::Win32::Foundation::HANDLE) -> Option<String> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() {
            return None;
        }
        let context = (*cert).pCert;
        if context.is_null() {
            return None;
        }
        let mut buffer = [0u16; 512];
        let len = CertGetNameStringW(
            context,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buffer),
        );
        if len <= 1 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..len as usize - 1]))
    }
}

fn embedded(path: &str) -> (i32, Option<String>) {
    let wide_path = wide(path);
    unsafe {
        let mut file = WINTRUST_FILE_INFO::default();
        file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = PCWSTR::from_raw(wide_path.as_ptr());
        let mut data = WINTRUST_DATA::default();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let code = WinVerifyTrustEx(HWND::default(), &mut action, &mut data);
        let publisher = if code == 0 {
            publisher_from_state(data.hWVTStateData)
        } else {
            None
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrustEx(HWND::default(), &mut action, &mut data);
        (code, publisher)
    }
}

/// Returns `None` when the catalog subsystem itself is unavailable (for example a
/// permission problem); `Some(None)` when the lookup ran and found nothing.
fn catalog(path: &str) -> Option<Option<String>> {
    let wide_path = wide(path);
    unsafe {
        let handle = CreateFileW(
            PCWSTR::from_raw(wide_path.as_ptr()),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;

        let mut admin: isize = 0;
        if CryptCATAdminAcquireContext(&mut admin, None, None).is_err() {
            let _ = CloseHandle(handle);
            return None;
        }

        let mut size: u32 = 0;
        if !CryptCATAdminCalcHashFromFileHandle(handle, &mut size, None, None).as_bool()
            || size == 0
        {
            let _ = CryptCATAdminReleaseContext(admin, 0);
            let _ = CloseHandle(handle);
            return None;
        }
        let mut hash = vec![0u8; size as usize];
        let _ = SetFilePointer(handle, 0, None, FILE_BEGIN);
        if !CryptCATAdminCalcHashFromFileHandle(handle, &mut size, Some(hash.as_mut_ptr()), None)
            .as_bool()
        {
            let _ = CryptCATAdminReleaseContext(admin, 0);
            let _ = CloseHandle(handle);
            return None;
        }
        hash.truncate(size as usize);

        let catalog_handle = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
        let result = if catalog_handle == 0 {
            Some(None)
        } else {
            let mut info = CATALOG_INFO {
                cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                ..Default::default()
            };
            let detail = if CryptCATCatalogInfoFromContext(catalog_handle, &mut info, 0).is_ok() {
                let len = info
                    .wszCatalogFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(info.wszCatalogFile.len());
                Some(String::from_utf16_lossy(&info.wszCatalogFile[..len]))
            } else {
                None
            };
            let _ = CryptCATAdminReleaseCatalogContext(admin, catalog_handle, 0);
            Some(detail)
        };

        let _ = CryptCATAdminReleaseContext(admin, 0);
        let _ = CloseHandle(handle);
        result
    }
}

/// Verify a file, falling back to the security catalog when there is no embedded
/// Authenticode signature.
pub fn verify(path: &str) -> SignatureInfo {
    if path.is_empty() || !Path::new(path).exists() {
        return SignatureInfo::unknown("file is not present");
    }

    let (code, publisher) = embedded(path);
    match code {
        0 => SignatureInfo {
            status: "signed".into(),
            detail: Some("embedded Authenticode signature".into()),
            publisher,
        },
        TRUST_E_NOSIGNATURE => match catalog(path) {
            Some(Some(catalog_file)) => SignatureInfo {
                status: "signed".into(),
                detail: Some(format!("security catalog {catalog_file}")),
                publisher: None,
            },
            Some(None) => SignatureInfo {
                status: "unsigned".into(),
                detail: Some("no embedded signature or catalog entry".into()),
                publisher: None,
            },
            None => SignatureInfo::unknown("catalog lookup unavailable"),
        },
        code if code == CERT_E_EXPIRED => SignatureInfo {
            status: "expired".into(),
            detail: Some(format!("0x{code:08X}")),
            publisher,
        },
        code if code == CERT_E_UNTRUSTEDROOT
            || code == CERT_E_CHAINING
            || code == TRUST_E_EXPLICIT_DISTRUST
            || code == TRUST_E_SUBJECT_NOT_TRUSTED
            || code == CRYPT_E_SECURITY_SETTINGS =>
        {
            SignatureInfo {
                status: "invalid".into(),
                detail: Some(format!("0x{code:08X}")),
                publisher,
            }
        }
        code => SignatureInfo {
            status: "unknown".into(),
            detail: Some(format!("winverifytrust 0x{code:08X}")),
            publisher,
        },
    }
}

/// True when the PE optional header says this is a console (CUI) image. Used to
/// decide whether "no visible window" is meaningful for this process.
pub fn is_console_image(path: &str) -> bool {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if file.seek(SeekFrom::Start(e_lfanew)).is_err() {
        return false;
    }
    let mut pe = [0u8; 4];
    if file.read_exact(&mut pe).is_err() || &pe != b"PE\0\0" {
        return false;
    }
    // Subsystem lives at offset 68 of the optional header, which starts right after
    // the 20-byte COFF header.
    let subsystem_offset = e_lfanew + 4 + 20 + 68;
    if file.seek(SeekFrom::Start(subsystem_offset)).is_err() {
        return false;
    }
    let mut subsystem = [0u8; 2];
    if file.read_exact(&mut subsystem).is_err() {
        return false;
    }
    u16::from_le_bytes(subsystem) == 3 // IMAGE_SUBSYSTEM_WINDOWS_CUI
}
