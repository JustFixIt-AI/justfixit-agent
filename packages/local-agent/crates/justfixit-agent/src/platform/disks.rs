//! Volume enumeration for `SystemState.disks` and free-space checks.
//!
//! macOS does NOT use `sysinfo::Disks`. sysinfo 0.32 asks CoreFoundation for
//! `kCFURLVolumeAvailableCapacityForImportantUsageKey` on every mount from
//! `getfsstat` *before* dropping hidden ones, and Apple's CacheDelete framework
//! logs an error-level unified-log entry for each system volume it is asked
//! about (/dev, VM, Preboot, Recovery, Update, nobrowse DMGs, ...): ~24 errors
//! per call, 5,760/hour from one idle agent (measured 2026-10-03). Here mounts
//! are filtered from `getfsstat` flags first and only the survivors are queried.

use crate::DiskMetrics;
use std::path::Path;

/// User-visible local volumes with capacity and free space.
///
/// Free space is purgeable-aware on macOS ("available for important usage",
/// what Finder shows), matching what sysinfo reported before.
pub fn list_disks() -> Vec<DiskMetrics> {
  #[cfg(target_os = "macos")]
  {
    macos::list_disks()
  }
  #[cfg(not(target_os = "macos"))]
  {
    sysinfo::Disks::new_with_refreshed_list()
      .iter()
      .map(|d| {
        disk_metrics(
          d.name().to_string_lossy().to_string(),
          d.mount_point().to_string_lossy().to_string(),
          d.file_system().to_string_lossy().to_string(),
          d.total_space(),
          d.available_space(),
        )
      })
      .collect()
  }
}

/// Free bytes on the volume holding `path` (longest matching mount point).
pub fn available_bytes_for_path(disks: &[DiskMetrics], path: &Path) -> Option<u64> {
  disks
    .iter()
    .filter(|d| path.starts_with(&d.mount_point))
    .max_by_key(|d| d.mount_point.len())
    .map(|d| d.available_bytes)
}

fn disk_metrics(
  name: String,
  mount_point: String,
  fs_type: String,
  total_bytes: u64,
  available_bytes: u64,
) -> DiskMetrics {
  let used = total_bytes.saturating_sub(available_bytes);
  let usage_percent = if total_bytes > 0 {
    (used as f32 / total_bytes as f32) * 100.0
  } else {
    0.0
  };
  DiskMetrics {
    name,
    mount_point,
    total_bytes,
    available_bytes,
    usage_percent,
    fs_type,
  }
}

#[cfg(target_os = "macos")]
mod macos {
  use super::disk_metrics;
  use crate::DiskMetrics;

  #[derive(Debug, Clone)]
  pub(super) struct MountRecord {
    pub(super) mount_point: String,
    pub(super) fs_type: String,
    pub(super) flags: u32,
    pub(super) total_bytes: u64,
    pub(super) available_bytes: u64,
  }

  const PSEUDO_FS: &[&str] = &["devfs", "autofs", "nullfs"];

  /// Keep only what sysinfo used to report minus its double count:
  /// local (MNT_LOCAL), browsable (no MNT_DONTBROWSE), not a pseudo fs, and
  /// not under /System/Volumes/. That last rule also drops
  /// /System/Volumes/Data: it is the same APFS container as `/` (sealed
  /// system snapshot), so both report identical capacity and free space and
  /// keeping both double-weights the internal disk in averages.
  pub(super) fn is_user_volume(m: &MountRecord) -> bool {
    m.flags & libc::MNT_LOCAL as u32 != 0
      && m.flags & libc::MNT_DONTBROWSE as u32 == 0
      && !PSEUDO_FS.contains(&m.fs_type.as_str())
      && !m.mount_point.starts_with("/System/Volumes/")
  }

  pub(super) fn list_disks() -> Vec<DiskMetrics> {
    read_mounts()
      .into_iter()
      .filter(is_user_volume)
      .map(|m| {
        let info = cf::volume_info(&m.mount_point);
        let available = info
          .important_available
          .filter(|b| *b > 0)
          .unwrap_or(m.available_bytes);
        let name = info.name.unwrap_or_else(|| m.mount_point.clone());
        disk_metrics(name, m.mount_point, m.fs_type, m.total_bytes, available)
      })
      .collect()
  }

  fn c_chars_to_string(chars: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = chars
      .iter()
      .take_while(|c| **c != 0)
      .map(|c| *c as u8)
      .collect();
    String::from_utf8_lossy(&bytes).into_owned()
  }

  #[allow(unsafe_code)] // getfsstat(2) has no safe wrapper
  fn read_mounts() -> Vec<MountRecord> {
    // SAFETY: a null buffer with size 0 only asks for the mount count.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    let Ok(count) = usize::try_from(count) else {
      return vec![];
    };
    let capacity = count + 8;
    let Ok(bufsize) = libc::c_int::try_from(capacity * size_of::<libc::statfs>()) else {
      return vec![];
    };
    let mut buf: Vec<libc::statfs> = Vec::with_capacity(capacity);
    // SAFETY: `buf` owns room for `capacity` entries and `bufsize` is exactly
    // that many bytes; getfsstat writes at most `bufsize` bytes.
    let written = unsafe { libc::getfsstat(buf.as_mut_ptr(), bufsize, libc::MNT_NOWAIT) };
    let Ok(written) = usize::try_from(written) else {
      return vec![];
    };
    // SAFETY: the kernel initialised the first `written` (<= capacity) entries.
    unsafe { buf.set_len(written.min(capacity)) };

    buf
      .iter()
      .map(|s| {
        let bsize = u64::from(s.f_bsize);
        MountRecord {
          mount_point: c_chars_to_string(&s.f_mntonname),
          fs_type: c_chars_to_string(&s.f_fstypename),
          flags: s.f_flags,
          total_bytes: s.f_blocks.saturating_mul(bsize),
          available_bytes: s.f_bavail.saturating_mul(bsize),
        }
      })
      .collect()
  }

  /// Minimal CoreFoundation FFI for the two per-volume properties sysinfo
  /// used to read. Only ever called for volumes that passed `is_user_volume`.
  #[allow(unsafe_code)] // CoreFoundation C API has no safe wrapper in our deps
  mod cf {
    use std::ffi::{c_char, c_void};

    type CFTypeRef = *const c_void;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
      static kCFAllocatorDefault: CFTypeRef;
      static kCFURLVolumeNameKey: CFTypeRef;
      static kCFURLVolumeAvailableCapacityForImportantUsageKey: CFTypeRef;
      fn CFURLCreateFromFileSystemRepresentation(
        allocator: CFTypeRef,
        buffer: *const u8,
        len: isize,
        is_directory: u8,
      ) -> CFTypeRef;
      fn CFURLCopyResourcePropertyForKey(
        url: CFTypeRef,
        key: CFTypeRef,
        value: *mut CFTypeRef,
        error: *mut CFTypeRef,
      ) -> u8;
      fn CFGetTypeID(cf: CFTypeRef) -> usize;
      fn CFNumberGetTypeID() -> usize;
      fn CFStringGetTypeID() -> usize;
      fn CFNumberGetValue(number: CFTypeRef, the_type: isize, value: *mut c_void) -> u8;
      fn CFStringGetCString(s: CFTypeRef, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
      fn CFRelease(cf: CFTypeRef);
    }

    struct Owned(CFTypeRef);

    impl Owned {
      fn new(ptr: CFTypeRef) -> Option<Self> {
        (!ptr.is_null()).then_some(Self(ptr))
      }
    }

    impl Drop for Owned {
      fn drop(&mut self) {
        // SAFETY: `Owned` only wraps non-null pointers returned by CF
        // Create/Copy functions, which we own exactly once.
        unsafe { CFRelease(self.0) }
      }
    }

    #[derive(Debug, Default)]
    pub(super) struct VolumeInfo {
      pub(super) name: Option<String>,
      pub(super) important_available: Option<u64>,
    }

    pub(super) fn volume_info(mount_point: &str) -> VolumeInfo {
      let Ok(len) = isize::try_from(mount_point.len()) else {
        return VolumeInfo::default();
      };
      // SAFETY: the buffer is valid for `len` bytes; CF copies it.
      let url = unsafe {
        CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, mount_point.as_ptr(), len, 1)
      };
      let Some(url) = Owned::new(url) else {
        return VolumeInfo::default();
      };
      // SAFETY: the keys are CF-provided constant CFStrings.
      let (name_key, avail_key) = unsafe {
        (
          kCFURLVolumeNameKey,
          kCFURLVolumeAvailableCapacityForImportantUsageKey,
        )
      };
      VolumeInfo {
        name: copy_property(&url, name_key).and_then(|v| string_value(&v)),
        important_available: copy_property(&url, avail_key)
          .and_then(|v| i64_value(&v))
          .and_then(|n| u64::try_from(n).ok()),
      }
    }

    fn copy_property(url: &Owned, key: CFTypeRef) -> Option<Owned> {
      let mut value: CFTypeRef = std::ptr::null();
      // SAFETY: `url` is a live CFURL, `value` is a valid out-pointer, and a
      // null error pointer is allowed. The returned value follows the Copy
      // rule, so `Owned` releases it.
      let ok = unsafe {
        CFURLCopyResourcePropertyForKey(url.0, key, &raw mut value, std::ptr::null_mut())
      };
      if ok == 0 {
        return None;
      }
      Owned::new(value)
    }

    fn i64_value(v: &Owned) -> Option<i64> {
      // SAFETY: the type is checked before reading the number into an i64.
      unsafe {
        if CFGetTypeID(v.0) != CFNumberGetTypeID() {
          return None;
        }
        let mut out: i64 = 0;
        let ok = CFNumberGetValue(
          v.0,
          K_CF_NUMBER_SINT64_TYPE,
          (&raw mut out).cast::<c_void>(),
        );
        (ok != 0).then_some(out)
      }
    }

    fn string_value(v: &Owned) -> Option<String> {
      let mut buf = [0 as c_char; 1024];
      // SAFETY: the type is checked first; CFStringGetCString writes at most
      // `buf.len()` bytes including the NUL terminator.
      let ok = unsafe {
        CFGetTypeID(v.0) == CFStringGetTypeID()
          && CFStringGetCString(
            v.0,
            buf.as_mut_ptr(),
            buf.len() as isize,
            K_CF_STRING_ENCODING_UTF8,
          ) != 0
      };
      ok.then(|| super::c_chars_to_string(&buf))
    }
  }

  #[cfg(test)]
  mod tests {
    use super::*;

    fn mount(mount_point: &str, fs_type: &str, flags: i32) -> MountRecord {
      MountRecord {
        mount_point: mount_point.into(),
        fs_type: fs_type.into(),
        flags: flags as u32,
        total_bytes: 1_000,
        available_bytes: 400,
      }
    }

    const LOCAL: i32 = libc::MNT_LOCAL;
    const HIDDEN: i32 = libc::MNT_LOCAL | libc::MNT_DONTBROWSE;

    #[test]
    fn keeps_root_and_user_volumes() {
      assert!(is_user_volume(&mount(
        "/",
        "apfs",
        LOCAL | libc::MNT_RDONLY
      )));
      assert!(is_user_volume(&mount("/Volumes/Backup", "apfs", LOCAL)));
      assert!(is_user_volume(&mount("/Volumes/USB STICK", "msdos", LOCAL)));
      assert!(is_user_volume(&mount("/Volumes/Photos", "exfat", LOCAL)));
    }

    #[test]
    fn drops_every_mount_that_produced_cache_delete_errors() {
      let noisy = [
        mount("/dev", "devfs", HIDDEN),
        mount("/Volumes/Recovery", "apfs", HIDDEN),
        mount("/Volumes/JustFixIt AI", "hfs", HIDDEN | libc::MNT_RDONLY),
        mount("/System/Volumes/xarts", "apfs", HIDDEN),
        mount("/System/Volumes/iSCPreboot", "apfs", HIDDEN),
        mount("/System/Volumes/VM", "apfs", HIDDEN),
        mount("/System/Volumes/Update", "apfs", HIDDEN),
        mount("/System/Volumes/Update/mnt1", "apfs", HIDDEN),
        mount("/System/Volumes/Update/SFR/mnt1", "apfs", HIDDEN),
        mount("/System/Volumes/Preboot", "apfs", HIDDEN),
        mount("/System/Volumes/Hardware", "apfs", HIDDEN),
        mount("/System/Volumes/Data/home", "autofs", libc::MNT_DONTBROWSE),
      ];
      for m in &noisy {
        assert!(!is_user_volume(m), "{} must be filtered", m.mount_point);
      }
    }

    #[test]
    fn drops_system_role_volumes_even_without_nobrowse() {
      assert!(!is_user_volume(&mount(
        "/System/Volumes/Data",
        "apfs",
        LOCAL
      )));
      assert!(!is_user_volume(&mount("/System/Volumes/VM", "apfs", LOCAL)));
    }

    #[test]
    fn drops_pseudo_filesystems_and_network_mounts() {
      assert!(!is_user_volume(&mount("/dev", "devfs", LOCAL)));
      assert!(!is_user_volume(&mount("/net", "autofs", LOCAL)));
      assert!(!is_user_volume(&mount("/Volumes/share", "smbfs", 0)));
      assert!(!is_user_volume(&mount("/Volumes/nfs", "nfs", 0)));
    }

    #[test]
    fn live_enumeration_reports_root_with_real_numbers() {
      let disks = list_disks();
      let root = disks
        .iter()
        .find(|d| d.mount_point == "/")
        .expect("/ must always be listed");
      assert!(root.total_bytes > 0);
      assert!(root.available_bytes <= root.total_bytes);
      assert!((0.0..=100.0).contains(&root.usage_percent));
      assert!(
        disks
          .iter()
          .all(|d| !d.mount_point.starts_with("/System/Volumes/"))
      );
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn disk(mount_point: &str, available_bytes: u64) -> DiskMetrics {
    disk_metrics(
      "d".into(),
      mount_point.into(),
      "apfs".into(),
      1_000,
      available_bytes,
    )
  }

  #[test]
  fn available_bytes_uses_longest_matching_mount() {
    let disks = [disk("/", 100), disk("/Volumes/External", 700)];
    assert_eq!(
      available_bytes_for_path(&disks, Path::new("/Volumes/External/models")),
      Some(700)
    );
    assert_eq!(
      available_bytes_for_path(&disks, Path::new("/Users/me/.justfixit")),
      Some(100)
    );
    assert_eq!(available_bytes_for_path(&[], Path::new("/")), None);
  }

  #[test]
  fn usage_percent_matches_previous_formula() {
    let d = disk("/", 250);
    assert!((d.usage_percent - 75.0).abs() < f32::EPSILON);
    assert_eq!(
      disk_metrics("z".into(), "/".into(), "x".into(), 0, 0).usage_percent,
      0.0
    );
  }

  /// Live log-noise proof (run manually, see CHANGELOG 2026-10-03):
  /// `cargo test -p justfixit-agent --lib platform::disks::tests::live_ -- --ignored --nocapture --exact <name>`
  /// then `/usr/bin/log show --last 2m --style compact --predicate
  /// 'processID == <pid> AND (messageType == error OR messageType == fault)'`.
  #[test]
  #[ignore = "manual: live unified-log proof"]
  #[allow(clippy::print_stdout)]
  fn live_new_enumeration_three_passes() {
    println!("pid={}", std::process::id());
    for pass in 1..=3 {
      for d in list_disks() {
        println!(
          "pass {pass}: {} | {} | {} | total={} avail={} used={:.2}%",
          d.mount_point, d.name, d.fs_type, d.total_bytes, d.available_bytes, d.usage_percent
        );
      }
    }
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    for pass in 1..=3 {
      let state = rt
        .block_on(crate::agent::diagnostics::collect_system_state())
        .expect("collect");
      println!(
        "collect_system_state pass {pass}: {} disks",
        state.disks.len()
      );
    }
  }

  #[test]
  #[ignore = "manual: baseline for the live unified-log proof"]
  #[allow(clippy::print_stdout)]
  fn live_old_sysinfo_enumeration_three_passes() {
    println!("pid={}", std::process::id());
    for pass in 1..=3 {
      for d in &sysinfo::Disks::new_with_refreshed_list() {
        println!(
          "pass {pass}: {} | {} | {} | total={} avail={}",
          d.mount_point().display(),
          d.name().to_string_lossy(),
          d.file_system().to_string_lossy(),
          d.total_space(),
          d.available_space()
        );
      }
    }
  }
}
