//! Safe filesystem primitives (CWE-59 reparse-point rejection, non-blocking shared opens on
//! Windows, O(1)-memory bounded streaming line reading) and pure RFC 3339 timestamp parsing.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use acc_core::policy::{has_safe_windows_components, is_path_within_dir};

use crate::AdapterError;

/// Default maximum byte length accepted per streamed log line (512 KiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 512 * 1024;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;
#[cfg(windows)]
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
#[cfg(windows)]
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Persistent byte cursor for incremental bounded tailing of append-only log files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileCursor {
    /// Confirmed byte offset already processed (or discarded for oversized lines).
    pub offset: u64,
    /// When `true`, the tail of an oversized line is still being drained until `\n`.
    pub discarding_oversized: bool,
    /// Bytes already skipped while draining the active oversized line.
    pub oversized_skipped: usize,
}

/// Item emitted by [`read_new_lines_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadLineResult {
    /// Complete line terminating in `\n` (with trailing `\r\n` / `\n` stripped).
    Line(String),
    /// Line exceeded `max_line_bytes` and was drained safely without buffering it.
    OversizedDiscarded {
        /// Total bytes skipped for this oversized line (excluding the terminating `\n` if any).
        bytes_skipped: usize,
    },
}

/// Returns `true` if `metadata` represents a symlink or (on Windows) any NTFS reparse point
/// such as a directory junction or mount point.
#[must_use]
pub fn is_symlink_or_reparse_point(metadata: &Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Validates and canonicalizes an authorized root directory, rejecting unsafe NTFS components
/// and symlinks/reparse points on the root itself.
pub fn canonicalize_allowed_root(root: &Path) -> Result<PathBuf, AdapterError> {
    if !has_safe_windows_components(root) {
        return Err(AdapterError::SecurityViolation(format!(
            "allowed root failed component safety check: {}",
            root.display()
        )));
    }
    let meta = fs::symlink_metadata(root).map_err(|err| {
        AdapterError::Io(format!("stat allowed root '{}': {err}", root.display()))
    })?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(AdapterError::SecurityViolation(format!(
            "allowed root is a symlink or reparse point: {}",
            root.display()
        )));
    }
    if !meta.is_dir() {
        return Err(AdapterError::Config(format!(
            "allowed root is not a directory: {}",
            root.display()
        )));
    }
    fs::canonicalize(root).map_err(|err| {
        AdapterError::Io(format!(
            "canonicalize allowed root '{}': {err}",
            root.display()
        ))
    })
}

/// Verifies that `candidate` stays strictly inside `canonical_root` with no symlinks or
/// Windows reparse points in any descendant component inside `canonical_root` (CWE-59).
pub fn validate_path_within_root(
    candidate: &Path,
    canonical_root: &Path,
) -> Result<PathBuf, AdapterError> {
    if !has_safe_windows_components(candidate) || !has_safe_windows_components(canonical_root) {
        return Err(AdapterError::SecurityViolation(format!(
            "path failed component safety check: {}",
            candidate.display()
        )));
    }

    let relative = if candidate.is_absolute() {
        let stripped_cand = acc_core::policy::strip_verbatim_disk_prefix(candidate);
        let stripped_root = acc_core::policy::strip_verbatim_disk_prefix(canonical_root);
        if !is_path_within_dir(&stripped_cand, &stripped_root) {
            return Err(AdapterError::SecurityViolation(format!(
                "path '{}' escapes allowed root '{}'",
                candidate.display(),
                canonical_root.display()
            )));
        }
        let root_count = stripped_root.components().count();
        stripped_cand
            .components()
            .skip(root_count)
            .collect::<PathBuf>()
    } else {
        candidate.to_path_buf()
    };

    // Walk every descendant component without following links/junctions before canonicalizing.
    let mut current = canonical_root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current).map_err(|err| {
                    AdapterError::Io(format!("stat '{}': {err}", current.display()))
                })?;
                if is_symlink_or_reparse_point(&meta) {
                    return Err(AdapterError::SecurityViolation(format!(
                        "symlink or reparse point rejected (CWE-59): {}",
                        current.display()
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AdapterError::SecurityViolation(format!(
                    "disallowed path component in '{}'",
                    candidate.display()
                )));
            }
        }
    }

    let canonical = fs::canonicalize(&current)
        .map_err(|err| AdapterError::Io(format!("canonicalize '{}': {err}", current.display())))?;
    if !is_path_within_dir(&canonical, canonical_root) {
        return Err(AdapterError::SecurityViolation(format!(
            "canonical path '{}' escapes allowed root '{}'",
            canonical.display(),
            canonical_root.display()
        )));
    }
    Ok(canonical)
}

/// Opens a regular file inside `canonical_root` for read-only access without following
/// reparse points and without blocking concurrent writers/rotations on Windows.
pub fn open_safe_readonly(candidate: &Path, canonical_root: &Path) -> Result<File, AdapterError> {
    let canonical = validate_path_within_root(candidate, canonical_root)?;
    let mut options = OpenOptions::new();
    options.read(true);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options
        .open(&canonical)
        .map_err(|err| AdapterError::Io(format!("open '{}': {err}", canonical.display())))?;

    // Re-check metadata on the opened handle to narrow the TOCTOU window (CWE-59).
    let meta = file
        .metadata()
        .map_err(|err| AdapterError::Io(format!("fstat '{}': {err}", canonical.display())))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(AdapterError::SecurityViolation(format!(
            "opened handle is a symlink or reparse point: {}",
            canonical.display()
        )));
    }
    if !meta.is_file() {
        return Err(AdapterError::SecurityViolation(format!(
            "target is not a regular file: {}",
            canonical.display()
        )));
    }
    Ok(file)
}

/// Reads an entire small file safely up to `max_bytes`, failing if the file exceeds `max_bytes`.
pub fn read_bounded_file(
    candidate: &Path,
    canonical_root: &Path,
    max_bytes: usize,
) -> Result<String, AdapterError> {
    let file = open_safe_readonly(candidate, canonical_root)?;
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| AdapterError::Io(format!("read '{}': {err}", candidate.display())))?;
    if buf.len() > max_bytes {
        return Err(AdapterError::Io(format!(
            "file '{}' exceeds byte limit ({max_bytes})",
            candidate.display()
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Returns the modification time of `file` as milliseconds since Unix epoch, if available.
#[must_use]
pub fn file_mtime_ms(path: &Path, canonical_root: &Path) -> Option<i64> {
    let file = open_safe_readonly(path, canonical_root).ok()?;
    let modified = file.metadata().ok()?.modified().ok()?;
    system_time_to_ms(modified)
}

/// Converts a [`SystemTime`] to milliseconds since Unix epoch using saturating arithmetic.
#[must_use]
pub fn system_time_to_ms(time: SystemTime) -> Option<i64> {
    let duration = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(duration.as_millis()).ok()
}

/// Incrementally reads newly appended complete lines from `candidate` with a strict
/// `max_line_bytes` memory cap per line.
///
/// - Detects truncation/rotation (`file_len < cursor.offset`) and resets `cursor`.
/// - Leaves `cursor.offset` unchanged on incomplete trailing lines at EOF.
/// - Drains oversized lines in O(1) memory across reads until `\n` is encountered.
pub fn read_new_lines_bounded(
    candidate: &Path,
    canonical_root: &Path,
    cursor: &mut FileCursor,
    max_line_bytes: usize,
) -> Result<Vec<ReadLineResult>, AdapterError> {
    let limit = max_line_bytes.max(1);
    let mut file = open_safe_readonly(candidate, canonical_root)?;
    let file_len = file
        .metadata()
        .map_err(|err| AdapterError::Io(format!("fstat '{}': {err}", candidate.display())))?
        .len();

    if file_len < cursor.offset {
        *cursor = FileCursor::default();
    }
    if file_len == cursor.offset {
        return Ok(Vec::new());
    }

    file.seek(SeekFrom::Start(cursor.offset))
        .map_err(|err| AdapterError::Io(format!("seek '{}': {err}", candidate.display())))?;

    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line_buf: Vec<u8> = Vec::new();
    let mut results: Vec<ReadLineResult> = Vec::new();

    loop {
        if cursor.discarding_oversized {
            let mut found_newline = false;
            let consumed;
            {
                let chunk = match reader.fill_buf() {
                    Ok(buf) => buf,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(AdapterError::Io(format!(
                            "read '{}': {err}",
                            candidate.display()
                        )));
                    }
                };
                if chunk.is_empty() {
                    break;
                }
                if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
                    consumed = pos.saturating_add(1);
                    cursor.oversized_skipped = cursor.oversized_skipped.saturating_add(pos);
                    found_newline = true;
                } else {
                    consumed = chunk.len();
                    cursor.oversized_skipped = cursor.oversized_skipped.saturating_add(chunk.len());
                }
            }
            reader.consume(consumed);
            cursor.offset = cursor
                .offset
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            if found_newline {
                results.push(ReadLineResult::OversizedDiscarded {
                    bytes_skipped: cursor.oversized_skipped,
                });
                cursor.discarding_oversized = false;
                cursor.oversized_skipped = 0;
            }
            continue;
        }

        let mut found_newline = false;
        let consumed;
        let mut exceeded = false;
        let mut discarded_prefix_len = 0usize;
        {
            let chunk = match reader.fill_buf() {
                Ok(buf) => buf,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(AdapterError::Io(format!(
                        "read '{}': {err}",
                        candidate.display()
                    )));
                }
            };
            if chunk.is_empty() {
                // Partial line at EOF without '\n': do not advance cursor.offset.
                break;
            }
            if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
                let raw_line = &chunk[..pos];
                consumed = pos.saturating_add(1);
                if line_buf.len().saturating_add(raw_line.len()) > limit {
                    exceeded = true;
                    discarded_prefix_len = line_buf.len();
                    cursor.oversized_skipped = line_buf.len().saturating_add(raw_line.len());
                    line_buf.clear();
                } else {
                    line_buf.extend_from_slice(raw_line);
                }
                found_newline = true;
            } else {
                consumed = chunk.len();
                if line_buf.len().saturating_add(chunk.len()) > limit {
                    exceeded = true;
                    discarded_prefix_len = line_buf.len();
                    cursor.oversized_skipped = line_buf.len().saturating_add(chunk.len());
                    line_buf.clear();
                } else {
                    line_buf.extend_from_slice(chunk);
                }
            }
        }
        reader.consume(consumed);

        if exceeded {
            let advance = discarded_prefix_len.saturating_add(consumed);
            let advance_u64 = u64::try_from(advance).unwrap_or(u64::MAX);
            cursor.offset = cursor.offset.saturating_add(advance_u64);
            if found_newline {
                results.push(ReadLineResult::OversizedDiscarded {
                    bytes_skipped: cursor.oversized_skipped,
                });
                cursor.oversized_skipped = 0;
            } else {
                cursor.discarding_oversized = true;
            }
            continue;
        }

        if found_newline {
            let line_advance = line_buf.len().saturating_add(1);
            cursor.offset = cursor
                .offset
                .saturating_add(u64::try_from(line_advance).unwrap_or(u64::MAX));
            if line_buf.last() == Some(&b'\r') {
                let _ = line_buf.pop();
            }
            results.push(ReadLineResult::Line(
                String::from_utf8_lossy(&line_buf).into_owned(),
            ));
            line_buf.clear();
        }
    }

    Ok(results)
}

/// Parses an RFC 3339 timestamp string (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`) into Unix
/// epoch milliseconds without external date/time dependencies.
#[must_use]
pub fn parse_rfc3339_to_ms(input: &str) -> Option<i64> {
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 {
        return None;
    }

    let year = parse_digits(bytes.get(0..4)?)?;
    if *bytes.get(4)? != b'-' {
        return None;
    }
    let month = parse_digits(bytes.get(5..7)?)?;
    if *bytes.get(7)? != b'-' {
        return None;
    }
    let day = parse_digits(bytes.get(8..10)?)?;
    let sep = *bytes.get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let hour = parse_digits(bytes.get(11..13)?)?;
    if *bytes.get(13)? != b':' {
        return None;
    }
    let minute = parse_digits(bytes.get(14..16)?)?;
    if *bytes.get(16)? != b':' {
        return None;
    }
    let second = parse_digits(bytes.get(17..19)?)?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut idx = 19usize;
    let mut millis = 0i64;
    if bytes.get(idx) == Some(&b'.') {
        idx = idx.saturating_add(1);
        let frac_start = idx;
        while let Some(&b) = bytes.get(idx) {
            if b.is_ascii_digit() {
                idx = idx.saturating_add(1);
            } else {
                break;
            }
        }
        let frac_len = idx.saturating_sub(frac_start);
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        let frac_bytes = bytes.get(frac_start..idx)?;
        let mut factor = 100i64;
        for &b in frac_bytes.iter().take(3) {
            millis = millis.saturating_add(i64::from(b.saturating_sub(b'0')) * factor);
            factor /= 10;
        }
    }

    let tz_offset_secs = match bytes.get(idx)? {
        b'Z' | b'z' => {
            if idx.saturating_add(1) != bytes.len() {
                return None;
            }
            0i64
        }
        sign @ (b'+' | b'-') => {
            if idx.saturating_add(6) != bytes.len() || *bytes.get(idx.saturating_add(3))? != b':' {
                return None;
            }
            let off_h = parse_digits(bytes.get(idx.saturating_add(1)..idx.saturating_add(3))?)?;
            let off_m = parse_digits(bytes.get(idx.saturating_add(4)..idx.saturating_add(6))?)?;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            let total = off_h
                .saturating_mul(3_600)
                .saturating_add(off_m.saturating_mul(60));
            if *sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(tz_offset_secs)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

fn parse_digits(slice: &[u8]) -> Option<i64> {
    let mut acc = 0i64;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(i64::from(b.saturating_sub(b'0')))?;
    }
    Some(acc)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since `1970-01-01`.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
