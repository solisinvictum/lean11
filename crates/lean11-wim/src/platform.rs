//! Operating-system specifics in one place (Linux, macOS, Windows): file identity and times, positional
//! reads, free space and file-system kind, available memory, privileges.

use std::io;
use std::path::Path;

/// What the workspace needs to know about a file: identity (volume and file index, to recognise hard
/// links and replaced files), link count, size and times in nanoseconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub len: u64,
    pub mtime_ns: i64,
    /// Last metadata change (Unix ctime, Windows ChangeTime).
    pub ctime_ns: i64,
}

/// File-system family of a volume, as far as the build cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Fat,
    ExFat,
    Other,
}

/// Positional reads that fill the whole buffer (Unix `pread`, Windows `ReadFile` with an offset).
pub trait ReadExactAt {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::{FileExt, MetadataExt};

    impl ReadExactAt for std::fs::File {
        fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
            FileExt::read_exact_at(self, buf, offset)
        }
    }

    pub fn stat(p: &Path) -> io::Result<Stat> {
        stat_of(p, &std::fs::symlink_metadata(p)?)
    }

    pub fn stat_of(_p: &Path, m: &std::fs::Metadata) -> io::Result<Stat> {
        Ok(Stat {
            dev: m.dev(),
            ino: m.ino(),
            nlink: m.nlink(),
            len: m.len(),
            mtime_ns: m.mtime() * 1_000_000_000 + m.mtime_nsec(),
            ctime_ns: m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        })
    }

    pub fn fs_info(p: &Path) -> io::Result<(FsKind, u64)> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(target_os = "linux")]
        let kind = match st.f_type as u64 & 0xffff_ffff {
            0x4d44 => FsKind::Fat,
            0x2011_bab0 => FsKind::ExFat,
            _ => FsKind::Other,
        };
        #[cfg(target_os = "macos")]
        let kind = {
            let name = unsafe { std::ffi::CStr::from_ptr(st.f_fstypename.as_ptr()) }.to_string_lossy().to_ascii_lowercase();
            match name.as_str() {
                "msdos" => FsKind::Fat,
                "exfat" => FsKind::ExFat,
                _ => FsKind::Other,
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let kind = FsKind::Other;
        Ok((kind, (st.f_bavail as u64).saturating_mul(st.f_bsize as u64)))
    }

    pub fn volume_id(p: &Path) -> Option<u64> {
        std::fs::metadata(p).ok().map(|m| m.dev())
    }

    pub fn available_memory() -> Option<u64> {
        let m = std::fs::read_to_string("/proc/meminfo").ok()?;
        let kib: u64 = m.lines().find(|l| l.starts_with("MemAvailable:"))?.split_whitespace().nth(1)?.parse().ok()?;
        let host = kib * 1024;
        // in a container or a systemd unit with MemoryMax the cgroup's limit counts, not the host's memory
        Some(cgroup_room().map_or(host, |c| c.min(host)))
    }

    /// Room left under the memory limits of this process's cgroup (v2) and its parents: the smallest
    /// memory.max minus the memory in use on the way to the root; None without cgroup v2 or limits.
    fn cgroup_room() -> Option<u64> {
        let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let rel = own.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
        let mut dir = std::path::PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        let mut room: Option<u64> = None;
        loop {
            if let Some(r) = cgroup_dir_room(&dir) {
                room = Some(room.map_or(r, |o| o.min(r)));
            }
            if dir == std::path::Path::new("/sys/fs/cgroup") || !dir.pop() {
                break;
            }
        }
        room
    }

    pub(super) fn cgroup_dir_room(dir: &Path) -> Option<u64> {
        let max: u64 = std::fs::read_to_string(dir.join("memory.max")).ok()?.trim().parse().ok()?; // "max" = no limit
        // in use = anonymous memory: the page cache (memory.current counts it too) is given back on demand,
        // like MemAvailable does on the host
        let stat = std::fs::read_to_string(dir.join("memory.stat")).ok();
        let anon = stat.as_deref().and_then(|s| s.lines().find_map(|l| l.strip_prefix("anon "))?.trim().parse::<u64>().ok());
        let used = match anon {
            Some(a) => a,
            None => std::fs::read_to_string(dir.join("memory.current")).ok()?.trim().parse().ok()?,
        };
        Some(max.saturating_sub(used))
    }

    pub fn is_admin() -> bool {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() == 0 }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{FileExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FileBasicInfo,
        GetDiskFreeSpaceExW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetVolumeInformationW, GetVolumePathNameW,
    };

    impl ReadExactAt for std::fs::File {
        fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
            while !buf.is_empty() {
                match self.seek_read(buf, offset) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "failed to fill whole buffer")),
                    Ok(n) => {
                        buf = &mut buf[n..];
                        offset += n as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }

    /// 100 ns intervals since 1601 → ns since 1970.
    fn ns(t: i64) -> i64 {
        (t - 116_444_736_000_000_000).saturating_mul(100)
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain([0]).collect()
    }

    /// Identity and times through a handle (std exposes neither the file index nor the link count on
    /// stable Rust); directories and reparse points are opened themselves, not followed.
    pub fn stat_of(p: &Path, _m: &std::fs::Metadata) -> io::Result<Stat> {
        stat(p)
    }

    /// FILE_STAT_BASIC_INFORMATION (ntifs.h).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StatBasic {
        file_id: i64,
        creation_time: i64,
        last_access_time: i64,
        last_write_time: i64,
        change_time: i64,
        allocation_size: i64,
        end_of_file: i64,
        file_attributes: u32,
        reparse_tag: u32,
        number_of_links: u32,
        device_type: u32,
        device_characteristics: u32,
        reserved: u32,
        volume_serial_number: i64,
        file_id_128: [u8; 16],
    }
    type ByName = unsafe extern "system" fn(*const u16, i32, *mut core::ffi::c_void, u32) -> i32;
    const FILE_STAT_BASIC_BY_NAME_INFO: i32 = 3;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(module: *mut core::ffi::c_void, name: *const u8) -> *mut core::ffi::c_void;
    }

    /// GetFileInformationByName (Windows 11 24H2 and later), checked once against the open below
    /// for the first file asked; None where missing or where the two disagree.
    fn by_name(first: &Path) -> Option<ByName> {
        static F: std::sync::OnceLock<Option<ByName>> = std::sync::OnceLock::new();
        *F.get_or_init(|| {
            let lib: Vec<u16> = "kernelbase.dll".encode_utf16().chain([0]).collect();
            let m = unsafe {
                let m = GetModuleHandleW(lib.as_ptr());
                if m.is_null() { LoadLibraryW(lib.as_ptr()) } else { m }
            };
            if m.is_null() {
                return None;
            }
            let f = unsafe { GetProcAddress(m, c"GetFileInformationByName".as_ptr().cast()) };
            if f.is_null() {
                return None;
            }
            let f: ByName = unsafe { std::mem::transmute::<*mut core::ffi::c_void, ByName>(f) };
            let fast = stat_by_name(f, first).ok().flatten();
            let slow = stat_open(first).ok();
            let ok = fast.is_some() && fast == slow;
            log::debug!(target: "lean11_timing", "time      0.0 s  wim: GetFileInformationByName {} ({})", if ok { "used" } else { "not used" }, first.display());
            ok.then_some(f)
        })
    }

    /// Ok(None) for reparse points (left to the open, which does not follow them).
    fn stat_by_name(f: ByName, p: &Path) -> io::Result<Option<Stat>> {
        let w = wide(p);
        let mut b: StatBasic = unsafe { std::mem::zeroed() };
        if unsafe { f(w.as_ptr(), FILE_STAT_BASIC_BY_NAME_INFO, (&mut b as *mut StatBasic).cast(), std::mem::size_of::<StatBasic>() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if b.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(None);
        }
        Ok(Some(Stat {
            // the 32-bit serial GetFileInformationByHandle reports is the low half
            dev: b.volume_serial_number as u32 as u64,
            ino: b.file_id as u64,
            nlink: b.number_of_links as u64,
            len: b.end_of_file as u64,
            mtime_ns: ns(b.last_write_time),
            ctime_ns: ns(b.change_time),
        }))
    }

    /// Without a handle where Windows can (GetFileInformationByName reads the file record itself,
    /// not the directory entry, so no stale sizes or times through other hard links), else one open
    /// per file: on NTFS the open is the expensive part (HL-313).
    pub fn stat(p: &Path) -> io::Result<Stat> {
        if let Some(f) = by_name(p)
            && let Ok(Some(s)) = stat_by_name(f, p)
        {
            return Ok(s);
        }
        stat_open(p)
    }

    /// One open per file: a separate `symlink_metadata` first opened it a second time.
    fn stat_open(p: &Path) -> io::Result<Stat> {
        let f = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)?;
        let h = f.as_raw_handle() as HANDLE;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(h, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut basic: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandleEx(h, FileBasicInfo, (&mut basic as *mut FILE_BASIC_INFO).cast(), std::mem::size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Stat {
            dev: info.dwVolumeSerialNumber as u64,
            ino: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            nlink: info.nNumberOfLinks as u64,
            // size from the same handle as identity and times
            len: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
            mtime_ns: ns(basic.LastWriteTime),
            ctime_ns: ns(basic.ChangeTime),
        })
    }

    fn volume_root(p: &Path) -> io::Result<Vec<u16>> {
        let abs = std::path::absolute(p)?;
        let w = wide(&abs);
        // room for an extended-length mount path
        let mut root = vec![0u16; 32_768];
        if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(root)
    }

    pub fn fs_info(p: &Path) -> io::Result<(FsKind, u64)> {
        let root = volume_root(p)?;
        let mut free: u64 = 0;
        if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut fs_name = [0u16; 64];
        let ok = unsafe {
            GetVolumeInformationW(root.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs_name.as_mut_ptr(), fs_name.len() as u32)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf16_lossy(&fs_name[..fs_name.iter().position(|&c| c == 0).unwrap_or(0)]).to_ascii_uppercase();
        let kind = match name.as_str() {
            "FAT" | "FAT32" => FsKind::Fat,
            "EXFAT" => FsKind::ExFat,
            _ => FsKind::Other,
        };
        Ok((kind, free))
    }

    pub fn volume_id(p: &Path) -> Option<u64> {
        std::fs::metadata(p).ok()?;
        stat(p).ok().map(|s| s.dev)
    }

    pub fn available_memory() -> Option<u64> {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut st: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        st.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        (unsafe { GlobalMemoryStatusEx(&mut st) } != 0).then_some(st.ullAvailPhys)
    }

    /// Building needs no administrator on Windows either (hard links on NTFS, no mounts).
    pub fn is_admin() -> bool {
        false
    }
}

/// [`stat_of`] for a path (not following a final link).
pub use imp::stat;
pub use imp::{available_memory, fs_info, is_admin, stat_of, volume_id};

/// Hand the heap's free pages back to the system (glibc keeps them after large stages, and the
/// compressor threads are counted from the memory left). A no-op where the allocator returns them
/// by itself or offers no such call.
pub fn release_free_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only walks the allocator's own free lists.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn cgroup_room_counts_anonymous_memory_only() {
        let d = std::env::temp_dir().join(format!("lean11-cg-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("memory.max"), "1000\n").unwrap();
        std::fs::write(d.join("memory.current"), "900\n").unwrap();
        std::fs::write(d.join("memory.stat"), "anon 300\nfile 600\n").unwrap();
        assert_eq!(super::imp::cgroup_dir_room(&d), Some(700));
        // without memory.stat the whole memory.current counts
        std::fs::remove_file(d.join("memory.stat")).unwrap();
        assert_eq!(super::imp::cgroup_dir_room(&d), Some(100));
        // no limit
        std::fs::write(d.join("memory.max"), "max\n").unwrap();
        assert_eq!(super::imp::cgroup_dir_room(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
