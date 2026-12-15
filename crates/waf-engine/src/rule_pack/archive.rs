//! Reading a rule pack: a directory, a tar archive or a zstd-compressed tar
//! archive, into a bounded map of relative path to bytes.
//!
//! The tar reader is a small ustar reader written for exactly this: regular
//! files and directories are read, PAX and GNU metadata entries are skipped,
//! and links or devices are refused. Nothing is ever written where an archive
//! entry says: the verified files are installed under names the manifest
//! lists and [`super::manifest`] has checked.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use super::PackError;
use crate::checks::owasp::DATA_SUBDIR;

/// Most files a pack may hold (the archive's entries, the directory's files).
pub const MAX_FILES: usize = 4096;

/// The four bytes a zstd frame starts with.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const BLOCK: usize = 512;

/// The files of a pack, by relative path (`/`-separated).
pub type PackFiles = BTreeMap<String, Vec<u8>>;

/// Read a tar or zstd-compressed tar archive of at most `max_bytes`
/// (compressed and unpacked each).
///
/// # Errors
///
/// [`PackError::Archive`] for a malformed or oversized archive, a link or
/// device entry, or a repeated name.
pub fn read_archive(bytes: &[u8], max_bytes: u64) -> Result<PackFiles, PackError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(PackError::Archive(format!(
            "the archive is larger than {max_bytes} bytes"
        )));
    }
    if bytes.starts_with(&ZSTD_MAGIC) {
        let decoder = zstd::Decoder::new(bytes).map_err(|e| PackError::Archive(format!("zstd: {e}")))?;
        let mut tar = Vec::new();
        decoder
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut tar)
            .map_err(|e| PackError::Archive(format!("zstd: {e}")))?;
        if u64::try_from(tar.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(PackError::Archive(format!(
                "the unpacked archive is larger than {max_bytes} bytes"
            )));
        }
        return read_tar(&tar);
    }
    read_tar(bytes)
}

fn read_tar(bytes: &[u8]) -> Result<PackFiles, PackError> {
    let mut files = PackFiles::new();
    let mut offset = 0usize;
    loop {
        let Some(header) = bytes.get(offset..offset.saturating_add(BLOCK)) else {
            // A truncated archive without its end blocks: what was read is all.
            if offset >= bytes.len() {
                break;
            }
            return Err(PackError::Archive("truncated tar header".to_owned()));
        };
        if header.iter().all(|b| *b == 0) {
            break;
        }
        if !checksum_ok(header) {
            return Err(PackError::Archive("tar header checksum mismatch".to_owned()));
        }
        let size = octal(header.get(124..136).unwrap_or_default())
            .ok_or_else(|| PackError::Archive("tar entry with an invalid size".to_owned()))?;
        let size = usize::try_from(size).map_err(|_| PackError::Archive("tar entry too large".to_owned()))?;
        let data_start = offset.saturating_add(BLOCK);
        let data_end = data_start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| PackError::Archive("truncated tar entry".to_owned()))?;
        let typeflag = header.get(156).copied().unwrap_or(0);
        match typeflag {
            b'0' | 0 => {
                let name = entry_name(header)?;
                if !name.is_empty() {
                    if files.len() >= MAX_FILES {
                        return Err(PackError::Archive(format!("more than {MAX_FILES} files")));
                    }
                    let data = bytes.get(data_start..data_end).unwrap_or_default().to_vec();
                    if files.insert(name.clone(), data).is_some() {
                        return Err(PackError::Archive(format!("{name} appears twice in the archive")));
                    }
                }
            }
            // Directories, and PAX / GNU metadata entries (the names in this
            // format are short enough not to need them).
            b'5' | b'x' | b'g' | b'L' | b'K' => {}
            other => {
                return Err(PackError::Archive(format!(
                    "tar entry of type {:?} (a link or a device) is not allowed in a rule pack",
                    char::from(other)
                )));
            }
        }
        let padded = size.div_ceil(BLOCK).saturating_mul(BLOCK);
        offset = data_start.saturating_add(padded);
    }
    Ok(files)
}

/// The entry's path, `./` and a leading `/` removed.
fn entry_name(header: &[u8]) -> Result<String, PackError> {
    let field = |range: std::ops::Range<usize>| {
        let raw = header.get(range).unwrap_or_default();
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        raw.get(..end).unwrap_or_default()
    };
    let name = field(0..100);
    let prefix = if header.get(257..262) == Some(b"ustar".as_slice()) {
        field(345..500)
    } else {
        &[]
    };
    let mut full = Vec::with_capacity(prefix.len() + name.len() + 1);
    if !prefix.is_empty() {
        full.extend_from_slice(prefix);
        full.push(b'/');
    }
    full.extend_from_slice(name);
    let text = String::from_utf8(full).map_err(|_| PackError::Archive("tar entry name is not UTF-8".to_owned()))?;
    let mut trimmed = text.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    Ok(trimmed.trim_start_matches('/').trim_end_matches('/').to_owned())
}

fn octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field).ok()?;
    let text = text.trim_matches(|c: char| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn checksum_ok(header: &[u8]) -> bool {
    let Some(stored) = header.get(148..156).and_then(octal) else {
        return false;
    };
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) })
        .sum();
    sum == stored
}

/// Write `files` as a ustar archive (for the CLI's directory upload and for
/// tests). Paths are at most 100 bytes.
///
/// # Errors
///
/// [`PackError::Archive`] for a path longer than 100 bytes or a file larger
/// than the format's size field.
pub fn write_tar(files: &PackFiles) -> Result<Vec<u8>, PackError> {
    let mut out = Vec::new();
    for (name, data) in files {
        if name.len() > 100 {
            return Err(PackError::Archive(format!("{name}: path longer than 100 bytes")));
        }
        let mut header = [0u8; BLOCK];
        let put = |header: &mut [u8; BLOCK], at: usize, bytes: &[u8]| {
            for (i, b) in bytes.iter().enumerate() {
                if let Some(slot) = header.get_mut(at + i) {
                    *slot = *b;
                }
            }
        };
        put(&mut header, 0, name.as_bytes());
        put(&mut header, 100, b"0000644\0");
        put(&mut header, 108, b"0000000\0");
        put(&mut header, 116, b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        if size.len() != 12 {
            return Err(PackError::Archive(format!("{name}: file too large for a tar entry")));
        }
        put(&mut header, 124, size.as_bytes());
        put(&mut header, 136, b"00000000000\0");
        put(&mut header, 148, b"        ");
        put(&mut header, 156, b"0");
        put(&mut header, 257, b"ustar\x0000");
        let sum: u64 = header.iter().map(|b| u64::from(*b)).sum();
        put(&mut header, 148, format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = data
            .len()
            .div_ceil(BLOCK)
            .saturating_mul(BLOCK)
            .saturating_sub(data.len());
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, BLOCK * 2));
    Ok(out)
}

/// Read the files of a pack directory: the regular files at its top level
/// and in its `data/` directory, at most `max_bytes` in all. Symbolic links
/// are refused; other subdirectories are not read.
///
/// # Errors
///
/// [`PackError::Archive`] when the directory cannot be read, holds a link,
/// or is too large.
pub fn read_directory(dir: &Path, max_bytes: u64) -> Result<PackFiles, PackError> {
    let mut files = PackFiles::new();
    let mut total = 0u64;
    read_level(dir, "", &mut files, &mut total, max_bytes)?;
    let data = dir.join(DATA_SUBDIR);
    if std::fs::symlink_metadata(&data).is_ok_and(|m| m.is_dir()) {
        read_level(&data, DATA_SUBDIR, &mut files, &mut total, max_bytes)?;
    }
    Ok(files)
}

fn read_level(dir: &Path, prefix: &str, files: &mut PackFiles, total: &mut u64, max: u64) -> Result<(), PackError> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| PackError::Archive(format!("cannot read {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| PackError::Archive(format!("cannot read {}: {e}", dir.display())))?;
        let meta = std::fs::symlink_metadata(entry.path())
            .map_err(|e| PackError::Archive(format!("cannot read {}: {e}", entry.path().display())))?;
        if meta.file_type().is_symlink() {
            return Err(PackError::Archive(format!(
                "{} is a symbolic link; a rule pack holds regular files only",
                entry.path().display()
            )));
        }
        if !meta.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return Err(PackError::Archive(format!(
                "{}: file name is not UTF-8",
                entry.path().display()
            )));
        };
        *total = total.saturating_add(meta.len());
        if *total > max {
            return Err(PackError::Archive(format!("the pack is larger than {max} bytes")));
        }
        if files.len() >= MAX_FILES {
            return Err(PackError::Archive(format!("more than {MAX_FILES} files")));
        }
        let bytes = std::fs::read(entry.path())
            .map_err(|e| PackError::Archive(format!("cannot read {}: {e}", entry.path().display())))?;
        let key = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        files.insert(key, bytes);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample() -> PackFiles {
        let mut files = PackFiles::new();
        files.insert("pack.toml".to_owned(), b"name = \"x\"\n".to_vec());
        files.insert("a.yaml".to_owned(), vec![b'r'; 700]);
        files.insert("data/words.txt".to_owned(), b"one\ntwo\n".to_vec());
        files
    }

    #[test]
    fn tar_and_zstd_round_trip() {
        let files = sample();
        let tar = write_tar(&files).unwrap();
        assert_eq!(read_archive(&tar, 1 << 20).unwrap(), files);
        let zst = zstd::encode_all(tar.as_slice(), 3).unwrap();
        assert_eq!(read_archive(&zst, 1 << 20).unwrap(), files);
    }

    #[test]
    fn oversized_corrupt_and_link_entries_are_refused() {
        let tar = write_tar(&sample()).unwrap();
        assert!(read_archive(&tar, 100).is_err(), "archive over the limit");
        let zst = zstd::encode_all(vec![0u8; 4096].as_slice(), 3).unwrap();
        assert!(read_archive(&zst, 2048).is_err(), "unpacked over the limit");
        let mut bad = tar.clone();
        bad[10] ^= 1;
        assert!(read_archive(&bad, 1 << 20).is_err(), "checksum");
        let mut link = tar;
        link[156] = b'2';
        let sum: u64 = link
            .iter()
            .take(512)
            .enumerate()
            .map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) })
            .sum();
        link[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let err = read_archive(&link, 1 << 20).unwrap_err().to_string();
        assert!(err.contains("link"), "{err}");
    }

    #[test]
    fn a_directory_reads_top_level_and_data_files() {
        let dir = super::super::tests::TestDir::new("archive");
        for (name, bytes) in sample() {
            let path = dir.path().join(&name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        std::fs::create_dir_all(dir.path().join("other")).unwrap();
        std::fs::write(dir.path().join("other/skip.yaml"), b"x").unwrap();
        assert_eq!(read_directory(dir.path(), 1 << 20).unwrap(), sample());
        assert!(read_directory(dir.path(), 10).is_err());
    }
}
