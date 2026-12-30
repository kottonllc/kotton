// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the account this process runs as holds alone, on Windows.
//!
//! [`OwnerOnly`] is the security descriptor of a thing that is this account's: the
//! account as its owner, and an access list of one entry, for that account, which takes
//! nothing from what surrounds it. It is given in the call that makes the thing.
//! [`owned_by_this_account`] is the question asked of a thing already open. The
//! device's store makes its file and lock so (`kotton-secret`), and each daemon's door
//! is a pipe made so, whose clients ask who owns it (`kotton-ipc`). On Unix the mode,
//! the owner and the kernel's name for a peer are these.
//!
//! The account is the user of this process's token, compared by SID and never by name.
//! No group stands for it: neither the administrators nor the system has an entry.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle as _};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, SE_FILE_OBJECT,
    SE_KERNEL_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TokenUser, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The revision `InitializeSecurityDescriptor` takes: its one value.
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

/// Memory the security calls allocate, freed with `LocalFree`.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the call that returned it, freed once.
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

struct Token(HANDLE);

impl Drop for Token {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: a handle `OpenProcessToken` returned, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// The account this process runs as, as its token's user: a buffer that holds a
/// `TOKEN_USER` at its front and the SID it points into.
struct ThisAccount(Vec<u64>);

impl ThisAccount {
    #[allow(unsafe_code)]
    fn read() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo-handle of this process; `token` is an out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        let mut length = 0u32;
        // SAFETY: asks the length only; the call is expected to fail with it set.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut length) };
        // Of u64, so the `TOKEN_USER` at its front is aligned, and long enough for one.
        let words = (length as usize).max(std::mem::size_of::<TOKEN_USER>()).div_ceil(8);
        let mut buffer = vec![0u64; words];
        // SAFETY: `buffer` holds at least `length` bytes.
        if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), length, &mut length) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buffer))
    }

    /// Its SID, which lives as long as this does.
    #[allow(unsafe_code)]
    fn sid(&self) -> PSID {
        // SAFETY: `read` filled the buffer with a `TOKEN_USER` at its front, aligned.
        unsafe { &*(self.0.as_ptr() as *const TOKEN_USER) }.User.Sid
    }
}

/// The security descriptor of a thing this account alone may reach: the account as its
/// owner, and a protected access list of one entry, for the account.
pub struct OwnerOnly {
    /// Boxed, so [`Self::attributes`] points at it wherever this is moved.
    descriptor: Box<SECURITY_DESCRIPTOR>,
    // What `descriptor` points into, held for as long as it is.
    _account: ThisAccount,
    _acl: Local,
}

impl OwnerOnly {
    #[allow(unsafe_code)]
    pub fn new() -> io::Result<Self> {
        let account = ThisAccount::read()?;
        let me = account.sid();
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: me.cast(),
            },
        };
        let mut acl: *mut ACL = null_mut();
        // SAFETY: one entry, read from `entry`; no list to add to; `acl` is an
        // out-pointer freed when `held` drops.
        let rc = unsafe { SetEntriesInAclW(1, &entry, null(), &mut acl) };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let held = Local(acl.cast());
        // SAFETY: a plain struct of integers and pointers, all zero before
        // `InitializeSecurityDescriptor` sets it.
        let mut descriptor: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { core::mem::zeroed() });
        let sd: PSECURITY_DESCRIPTOR = (&mut *descriptor as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: `sd` is the descriptor above, live for each call; the owner and the
        // list it is given to point to are on the heap and are kept beside it below.
        let ok = unsafe {
            InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) != 0
                && SetSecurityDescriptorOwner(sd, me, 0) != 0
                && SetSecurityDescriptorDacl(sd, 1, acl, 0) != 0
                && SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != 0
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { descriptor, _account: account, _acl: held })
    }

    /// The attributes a call that makes a file or a pipe takes, for a handle no child
    /// inherits. They point into `self`, which must outlive the call they are given to.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&*self.descriptor as *const SECURITY_DESCRIPTOR).cast_mut().cast(),
            bInheritHandle: 0,
        }
    }
}

/// What kind of thing an open handle is, which Windows is told when asked who owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Pipe,
}

/// An open thing's owner and access list, as Windows reports them: pointers into the
/// descriptor held beside them.
struct Reported {
    owner: PSID,
    dacl: *mut ACL,
    descriptor: Local,
}

#[allow(unsafe_code)]
fn reported(open: &impl AsHandle, kind: Kind) -> io::Result<Reported> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: a live handle, borrowed for the call; the out-pointers are live; the
    // descriptor is freed when `Reported` drops, and `owner` and `dacl` point into it.
    let rc = unsafe {
        GetSecurityInfo(
            open.as_handle().as_raw_handle() as HANDLE,
            match kind {
                Kind::File => SE_FILE_OBJECT,
                Kind::Pipe => SE_KERNEL_OBJECT,
            },
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(Reported { owner, dacl, descriptor: Local(descriptor) })
}

/// Whether the account this process runs as owns the thing `open` is a handle to, which
/// was opened for reading. A thing with no owner is not this account's.
#[allow(unsafe_code)]
pub fn owned_by_this_account(open: &impl AsHandle, kind: Kind) -> io::Result<bool> {
    let account = ThisAccount::read()?;
    let it = reported(open, kind)?;
    // SAFETY: two SIDs, neither null, each live: one in `it`, one in `account`.
    Ok(!it.owner.is_null() && unsafe { EqualSid(it.owner, account.sid()) } != 0)
}

/// What a thing's owner and access list are, read back from the thing: how a test of the
/// store or of a door asks whether it was made with [`OwnerOnly`].
#[derive(Debug, PartialEq, Eq)]
pub struct ReadBack {
    /// Whether the list takes nothing from what surrounds the thing.
    pub protected: bool,
    /// How many entries it has.
    pub entries: u32,
    /// Whether its first entry is for the account this process runs as.
    pub first_is_this_account: bool,
    /// Whether its owner is the account this process runs as.
    pub owner_is_this_account: bool,
}

impl ReadBack {
    /// What a thing made with [`OwnerOnly`] reads back as.
    pub const OWNER_ONLY: Self =
        Self { protected: true, entries: 1, first_is_this_account: true, owner_is_this_account: true };
}

/// The owner and access list of the thing `open` is a handle to, read back.
#[allow(unsafe_code)]
pub fn read_back(open: &impl AsHandle, kind: Kind) -> io::Result<ReadBack> {
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE,
        ACL_SIZE_INFORMATION,
    };
    let account = ThisAccount::read()?;
    let it = reported(open, kind)?;
    if it.dacl.is_null() {
        return Err(io::Error::other("it has no access list"));
    }
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: the descriptor just read.
    if unsafe { GetSecurityDescriptorControl(it.descriptor.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut size = ACL_SIZE_INFORMATION { AceCount: 0, AclBytesInUse: 0, AclBytesFree: 0 };
    // SAFETY: `dacl` points into the descriptor; `size` is the class's struct.
    let ok = unsafe {
        GetAclInformation(
            it.dacl,
            (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut first_is_this_account = false;
    if size.AceCount > 0 {
        let mut ace: *mut core::ffi::c_void = null_mut();
        // SAFETY: entry 0 of a list that has one.
        if unsafe { GetAce(it.dacl, 0, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the entries `SetEntriesInAclW` makes for `SET_ACCESS` are allow
        // entries, whose SID starts at `SidStart`.
        let sid = unsafe { std::ptr::addr_of!((*(ace as *const ACCESS_ALLOWED_ACE)).SidStart) };
        // SAFETY: two SIDs.
        first_is_this_account = unsafe { EqualSid(sid as PSID, account.sid()) } != 0;
    }
    Ok(ReadBack {
        protected: control & SE_DACL_PROTECTED != 0,
        entries: size.AceCount,
        first_is_this_account,
        // SAFETY: two SIDs, neither null; `owner` points into the descriptor still held.
        owner_is_this_account: !it.owner.is_null() && unsafe { EqualSid(it.owner, account.sid()) } != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The descriptor names this account and no other**, read from the descriptor
    /// itself: its owner is the account, it is a valid descriptor, and no child inherits its
    /// handle.
    #[test]
    #[allow(unsafe_code)]
    fn the_descriptor_names_this_account_and_no_other() {
        use windows_sys::Win32::Security::{GetSecurityDescriptorOwner, IsValidSecurityDescriptor};
        let made = OwnerOnly::new().unwrap();
        // Moved, and still whole: what it points to is on the heap.
        let made = Box::new(made);
        let attributes = made.attributes();
        let account = ThisAccount::read().unwrap();
        let mut owner: PSID = null_mut();
        let mut defaulted = 0;
        // SAFETY: `attributes` points into `made`, live here; the out-pointers are live.
        unsafe {
            assert_ne!(IsValidSecurityDescriptor(attributes.lpSecurityDescriptor), 0);
            assert_ne!(GetSecurityDescriptorOwner(attributes.lpSecurityDescriptor, &mut owner, &mut defaulted), 0);
            assert_ne!(EqualSid(owner, account.sid()), 0, "the owner is not this account");
        }
        assert_eq!(attributes.bInheritHandle, 0, "a child would inherit the handle");
    }
}
