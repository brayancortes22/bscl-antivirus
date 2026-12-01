#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;

#[cfg(windows)]
const WTD_UI_NONE: u32 = 2;
#[cfg(windows)]
const WTD_REVOKE_NONE: u32 = 0;
#[cfg(windows)]
const WTD_CHOICE_CATALOG: u32 = 2;
#[cfg(windows)]
const WTD_STATEACTION_VERIFY: u32 = 1;
#[cfg(windows)]
const WTD_STATEACTION_CLOSE: u32 = 2;
#[cfg(windows)]
const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
#[cfg(windows)]
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

#[cfg(windows)]
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(windows)]
#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[cfg(windows)]
#[repr(C)]
struct WinTrustCatalogInfo {
    cb_struct: u32,
    dw_catalog_version: u32,
    pcwsz_catalog_file_path: *const u16,
    pcwsz_member_tag: *const u16,
    pcwsz_member_file_path: *const u16,
    h_member_file: *mut c_void,
    pb_calculated_file_hash: *mut u8,
    cb_calculated_file_hash: u32,
    pc_catalog_context: *const c_void,
    h_cat_admin: *mut c_void,
}

#[cfg(windows)]
#[repr(C)]
struct WinTrustCatalogData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_catalog: *mut WinTrustCatalogInfo,
    dw_state_action: u32,
    h_wvt_state_data: *mut c_void,
    pwsz_url_reference: *const u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[cfg(windows)]
#[link(name = "wintrust")]
unsafe extern "system" {
    fn CryptCATAdminAcquireContext2(
        ph_cat_admin: *mut *mut c_void,
        pg_subsystem: *const Guid,
        pwsz_hash_algorithm: *const u16,
        p_strong_hash_policy: *const c_void,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminAcquireContext(
        ph_cat_admin: *mut *mut c_void,
        pg_subsystem: *const Guid,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(
        h_cat_admin: *mut c_void,
        h_file: *mut c_void,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: *mut c_void,
        pb_hash: *mut u8,
        cb_hash: u32,
        dw_flags: u32,
        ph_prev_cat_info: *mut *mut c_void,
    ) -> *mut c_void;
    fn CryptCATCatalogInfoFromContext(
        h_cat_info: *mut c_void,
        ps_cat_info: *mut CatalogInfo,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: *mut c_void,
        h_cat_info: *mut c_void,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseContext(h_cat_admin: *mut c_void, dw_flags: u32) -> i32;
    fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *mut Guid, p_wvt_data: *mut c_void) -> i32;
}

/// Checks whether a Windows file is trusted via signed system/vendor Security Catalogs (`.cat`).
#[cfg(windows)]
pub fn verify_catalog_trust(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let raw_handle = file.as_raw_handle();
    verify_with_algorithm(path, raw_handle, true) || verify_with_algorithm(path, raw_handle, false)
}

#[cfg(not(windows))]
pub fn verify_catalog_trust(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
fn verify_with_algorithm(path: &Path, raw_handle: *mut c_void, use_sha256: bool) -> bool {
    let mut h_cat_admin: *mut c_void = std::ptr::null_mut();
    let acquired = if use_sha256 {
        let alg: Vec<u16> = "SHA256\0".encode_utf16().collect();
        unsafe { CryptCATAdminAcquireContext2(&mut h_cat_admin, std::ptr::null(), alg.as_ptr(), std::ptr::null(), 0) }
    } else {
        unsafe { CryptCATAdminAcquireContext(&mut h_cat_admin, std::ptr::null(), 0) }
    };
    if acquired == 0 || h_cat_admin.is_null() {
        return false;
    }

    let mut hash_len: u32 = 0;
    unsafe { CryptCATAdminCalcHashFromFileHandle2(h_cat_admin, raw_handle, &mut hash_len, std::ptr::null_mut(), 0) };
    if hash_len == 0 || hash_len > 128 {
        unsafe { CryptCATAdminReleaseContext(h_cat_admin, 0) };
        return false;
    }

    let mut hash = vec![0u8; hash_len as usize];
    if unsafe { CryptCATAdminCalcHashFromFileHandle2(h_cat_admin, raw_handle, &mut hash_len, hash.as_mut_ptr(), 0) } == 0 {
        unsafe { CryptCATAdminReleaseContext(h_cat_admin, 0) };
        return false;
    }

    let member_tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
    let mut tag_wide: Vec<u16> = member_tag.encode_utf16().collect();
    tag_wide.push(0);
    let mut file_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    file_wide.push(0);

    let mut prev_cat: *mut c_void = std::ptr::null_mut();
    let mut verified = false;
    loop {
        let h_cat = unsafe { CryptCATAdminEnumCatalogFromHash(h_cat_admin, hash.as_mut_ptr(), hash_len, 0, &mut prev_cat) };
        if h_cat.is_null() {
            break;
        }
        let mut cat_info = CatalogInfo {
            cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
            wsz_catalog_file: [0u16; 260],
        };
        if unsafe { CryptCATCatalogInfoFromContext(h_cat, &mut cat_info, 0) } != 0
            && verify_catalog_member(&cat_info, &tag_wide, &file_wide, raw_handle, &mut hash, hash_len, h_cat_admin)
        {
            verified = true;
            unsafe { CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat, 0) };
            break;
        }
        prev_cat = h_cat;
    }

    unsafe { CryptCATAdminReleaseContext(h_cat_admin, 0) };
    verified
}

#[cfg(windows)]
fn verify_catalog_member(
    cat_info: &CatalogInfo,
    tag_wide: &[u16],
    file_wide: &[u16],
    raw_handle: *mut c_void,
    hash: &mut [u8],
    hash_len: u32,
    h_cat_admin: *mut c_void,
) -> bool {
    let mut action_guid = Guid {
        data1: 0x00aa_c56b,
        data2: 0xcd44,
        data3: 0x11d0,
        data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };
    let mut wci = WinTrustCatalogInfo {
        cb_struct: std::mem::size_of::<WinTrustCatalogInfo>() as u32,
        dw_catalog_version: 0,
        pcwsz_catalog_file_path: cat_info.wsz_catalog_file.as_ptr(),
        pcwsz_member_tag: tag_wide.as_ptr(),
        pcwsz_member_file_path: file_wide.as_ptr(),
        h_member_file: raw_handle,
        pb_calculated_file_hash: hash.as_mut_ptr(),
        cb_calculated_file_hash: hash_len,
        pc_catalog_context: std::ptr::null(),
        h_cat_admin,
    };
    let mut data = WinTrustCatalogData {
        cb_struct: std::mem::size_of::<WinTrustCatalogData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_CATALOG,
        p_catalog: &mut wci,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null(),
        dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    let status = unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action_guid, &mut data as *mut _ as *mut c_void) };
    data.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action_guid, &mut data as *mut _ as *mut c_void) };
    status == 0
}
