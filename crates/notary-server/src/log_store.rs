//! Append-only binary log segments, the source of truth of the notary.
//!
//! Frame: `[u32 len][u64 leaf_index][u32 crc32][payload_jcs_bytes]`, little endian; the CRC
//! covers the leaf index and the payload.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crc32fast::Hasher as Crc32;

use crate::error::ApiError;

const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
const FRAME_HEADER: usize = 16;

/// Where one entry lives on disk.
#[derive(Clone, Copy)]
struct Location {
    segment: u32,
    /// Offset of the frame inside its segment.
    offset: u32,
    len: u32,
}

/// Read access to the log. Cheap to clone; sees entries as soon as the writer has synced them.
#[derive(Clone)]
pub struct LogReader {
    dir: PathBuf,
    index: Arc<RwLock<Vec<Location>>>,
}

/// The single writer of the log. Holds an exclusive lock on the log directory.
pub struct LogStore {
    reader: LogReader,
    segment: u32,
    file: File,
    size: u64,
    /// A write or fsync failed and the state on disk is unknown: nothing may be appended until
    /// a restart has recovered the tail.
    poisoned: bool,
    lock: File,
}

fn io_err(what: &str, e: std::io::Error) -> ApiError {
    ApiError::internal(format!("{what}: {e}"))
}

impl LogReader {
    /// Open the log read-only, next to a running server. An unfinished frame at the end is ignored.
    pub fn open(dir: &Path) -> Result<Self, ApiError> {
        Self::open_with(dir, |_, _| {})
    }

    /// Like [`Self::open`], passing every entry to `visit` on the way.
    pub fn open_with(dir: &Path, mut visit: impl FnMut(u64, &[u8])) -> Result<Self, ApiError> {
        let mut index = Vec::new();
        scan_log(dir, &mut index, &mut visit)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            index: Arc::new(RwLock::new(index)),
        })
    }

    pub fn len(&self) -> u64 {
        self.index.read().unwrap().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The files of the log and how much of each holds complete entries.
    pub fn segments(&self) -> Vec<(PathBuf, u64)> {
        let mut sizes = std::collections::BTreeMap::new();
        for l in self.index.read().unwrap().iter() {
            let end = u64::from(l.offset) + FRAME_HEADER as u64 + u64::from(l.len);
            sizes.insert(l.segment, end);
        }
        sizes
            .into_iter()
            .map(|(n, size)| (segment_path(&self.dir, n), size))
            .collect()
    }

    /// Entries in `[from, to)`, clamped to the log.
    pub fn read_range(&self, from: u64, to: u64) -> Result<Vec<(u64, Vec<u8>)>, ApiError> {
        self.read_limited(from, to, usize::MAX)
    }

    /// Like [`Self::read_range`], but stops once about `max_bytes` were read (always at least
    /// one entry).
    pub fn read_limited(
        &self,
        from: u64,
        to: u64,
        max_bytes: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ApiError> {
        let locations: Vec<Location> = {
            let index = self.index.read().unwrap();
            let to = to.min(index.len() as u64) as usize;
            let from = from.min(to as u64) as usize;
            let mut bytes = 0usize;
            index[from..to]
                .iter()
                .take_while(|l| {
                    let fits = bytes == 0 || bytes + l.len as usize <= max_bytes;
                    bytes += l.len as usize;
                    fits
                })
                .copied()
                .collect()
        };
        let mut out = Vec::with_capacity(locations.len());
        let mut open: Option<(u32, BufReader<File>)> = None;
        for (i, loc) in locations.into_iter().enumerate() {
            let leaf_index = from + i as u64;
            if open.as_ref().is_none_or(|(n, _)| *n != loc.segment) {
                let mut file = File::open(segment_path(&self.dir, loc.segment))
                    .map_err(|e| io_err("open log segment", e))?;
                file.seek(SeekFrom::Start(u64::from(loc.offset)))
                    .map_err(|e| io_err("seek log segment", e))?;
                open = Some((loc.segment, BufReader::new(file)));
            }
            let (_, file) = open.as_mut().expect("opened above");
            match read_frame(file).map_err(|e| io_err("read log entry", e))? {
                Frame::Entry { index, payload } if index == leaf_index => {
                    out.push((index, payload))
                }
                _ => {
                    return Err(ApiError::internal(format!(
                        "corrupt log entry at leaf_index {leaf_index}"
                    )));
                }
            }
        }
        Ok(out)
    }
}

/// Closing the file would do, unless a child process was being started at that moment: it holds a
/// copy of every open file until its own program runs.
impl Drop for LogStore {
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

impl LogStore {
    pub fn open(dir: &Path) -> Result<Self, ApiError> {
        Self::open_with(dir, |_, _| {})
    }

    /// Open the log for writing, passing every entry to `visit` on the way (the log is read
    /// once). An unfinished frame at the end, left by a crash during a write that was never
    /// acknowledged, is cut off and kept aside in a `.torn` file.
    pub fn open_with(dir: &Path, mut visit: impl FnMut(u64, &[u8])) -> Result<Self, ApiError> {
        fs::create_dir_all(dir).map_err(|e| io_err("create log dir", e))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("log.lock"))
            .map_err(|e| io_err("open log lock", e))?;
        lock.try_lock().map_err(|e| {
            ApiError::internal(format!(
                "the log in {} is in use by another notary process: {e}",
                dir.display()
            ))
        })?;

        let mut index = Vec::new();
        let tail = scan_log(dir, &mut index, &mut visit)?;
        let (segment, size) = match tail {
            Some(tail) => {
                if tail.valid < tail.actual {
                    cut_torn_tail(dir, &tail)?;
                }
                (tail.segment, tail.valid)
            }
            None => (1, 0),
        };
        let file = open_segment(dir, segment)?;
        Ok(Self {
            reader: LogReader {
                dir: dir.to_path_buf(),
                index: Arc::new(RwLock::new(index)),
            },
            segment,
            file,
            size,
            poisoned: false,
            lock,
        })
    }

    pub fn reader(&self) -> LogReader {
        self.reader.clone()
    }

    pub fn len(&self) -> u64 {
        self.reader.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Append canonical payloads with one write and one fsync. Either all of them are in the
    /// log afterwards or, on error, none is. Returns the index of the first.
    pub fn append(&mut self, payloads: &[Vec<u8>]) -> Result<u64, ApiError> {
        if self.poisoned {
            return Err(ApiError::internal(
                "the log is read-only after a failed write; restart to recover",
            ));
        }
        let first = self.len();
        let mut buf = Vec::new();
        let mut offsets = Vec::with_capacity(payloads.len());
        for (i, payload) in payloads.iter().enumerate() {
            let len = u32::try_from(payload.len())
                .map_err(|_| ApiError::internal("log entry exceeds u32 max"))?;
            let index = first + i as u64;
            offsets.push((buf.len() as u64, len));
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&index.to_le_bytes());
            buf.extend_from_slice(&checksum(index, payload).to_le_bytes());
            buf.extend_from_slice(payload);
        }
        if self.size > 0 && self.size + buf.len() as u64 > MAX_SEGMENT_BYTES {
            let next = self.segment + 1;
            self.file = open_segment(&self.reader.dir, next)?;
            self.segment = next;
            self.size = 0;
        }
        if let Err(e) = self
            .file
            .write_all(&buf)
            .and_then(|()| self.file.sync_data())
        {
            // Take the partial frames back; whether that reached the disk is unknown as well.
            let undone = self
                .file
                .set_len(self.size)
                .and_then(|()| self.file.sync_all());
            self.poisoned = true;
            tracing::error!(error = %e, undone = undone.is_ok(), "writing the log failed");
            return Err(ApiError::unavailable("the log cannot be written"));
        }
        let mut index = self.reader.index.write().unwrap();
        for (offset, len) in offsets {
            index.push(Location {
                segment: self.segment,
                offset: u32::try_from(self.size + offset)
                    .map_err(|_| ApiError::internal("log segment exceeds u32 max"))?,
                len,
            });
        }
        self.size += buf.len() as u64;
        Ok(first)
    }
}

fn checksum(index: u64, payload: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(&index.to_le_bytes());
    crc.update(payload);
    crc.finalize()
}

enum Frame {
    Entry {
        index: u64,
        payload: Vec<u8>,
    },
    /// The file ends inside this frame.
    Truncated,
    /// Complete, but the checksum is wrong.
    Corrupt,
    End,
}

fn read_frame(file: &mut impl Read) -> std::io::Result<Frame> {
    let mut header = Vec::with_capacity(FRAME_HEADER);
    file.by_ref()
        .take(FRAME_HEADER as u64)
        .read_to_end(&mut header)?;
    if header.is_empty() {
        return Ok(Frame::End);
    }
    if header.len() < FRAME_HEADER {
        return Ok(Frame::Truncated);
    }
    let len = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes"));
    let index = u64::from_le_bytes(header[4..12].try_into().expect("8 bytes"));
    let crc = u32::from_le_bytes(header[12..16].try_into().expect("4 bytes"));
    let mut payload = Vec::new();
    file.by_ref()
        .take(u64::from(len))
        .read_to_end(&mut payload)?;
    if payload.len() < len as usize {
        return Ok(Frame::Truncated);
    }
    if checksum(index, &payload) != crc {
        return Ok(Frame::Corrupt);
    }
    Ok(Frame::Entry { index, payload })
}

/// The last segment: how much of it is valid and how long the file is.
struct Tail {
    segment: u32,
    valid: u64,
    actual: u64,
}

fn scan_log(
    dir: &Path,
    index: &mut Vec<Location>,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> Result<Option<Tail>, ApiError> {
    let segments = list_segments(dir)?;
    let mut tail = None;
    for (pos, number) in segments.iter().enumerate() {
        let is_last = pos + 1 == segments.len();
        let file = File::open(segment_path(dir, *number)).map_err(|e| io_err("open segment", e))?;
        let actual = file
            .metadata()
            .map_err(|e| io_err("stat segment", e))?
            .len();
        let mut file = BufReader::with_capacity(1 << 20, file);
        let mut valid = 0u64;
        loop {
            let expected = index.len() as u64;
            match read_frame(&mut file).map_err(|e| io_err("read segment", e))? {
                Frame::End => break,
                Frame::Entry {
                    index: found,
                    payload,
                } => {
                    if found != expected {
                        return Err(ApiError::internal(format!(
                            "corrupt log segment {number}: expected leaf_index {expected}, got {found}"
                        )));
                    }
                    visit(found, &payload);
                    index.push(Location {
                        segment: *number,
                        offset: u32::try_from(valid)
                            .map_err(|_| ApiError::internal("log segment exceeds u32 max"))?,
                        len: payload.len() as u32,
                    });
                    valid += (FRAME_HEADER + payload.len()) as u64;
                }
                Frame::Truncated if is_last && !entries_follow(dir, *number, valid, expected)? => {
                    break;
                }
                Frame::Corrupt
                    if is_last
                        && file
                            .stream_position()
                            .map_err(|e| io_err("read segment", e))?
                            == actual =>
                {
                    break;
                }
                Frame::Truncated | Frame::Corrupt => {
                    return Err(ApiError::internal(format!(
                        "corrupt log segment {number} at leaf_index {expected}, with entries after it: restore it from a backup"
                    )));
                }
            }
        }
        tail = Some(Tail {
            segment: *number,
            valid,
            actual,
        });
    }
    Ok(tail)
}

/// Whether whole entries lie behind the point where reading stopped. Then it is no unfinished
/// write but a damaged length, and cutting the file there would throw those entries away.
fn entries_follow(dir: &Path, segment: u32, from: u64, expected: u64) -> Result<bool, ApiError> {
    let mut rest = Vec::new();
    File::open(segment_path(dir, segment))
        .and_then(|mut file| {
            file.seek(SeekFrom::Start(from))?;
            file.read_to_end(&mut rest)
        })
        .map_err(|e| io_err("read log tail", e))?;
    let possible = expected + 1..=expected + (rest.len() / FRAME_HEADER) as u64;
    Ok(rest
        .windows(FRAME_HEADER)
        .enumerate()
        .skip(1)
        .filter(|(_, header)| {
            let index = u64::from_le_bytes(header[4..12].try_into().expect("8 bytes"));
            possible.contains(&index)
        })
        .any(|(at, _)| matches!(read_frame(&mut &rest[at..]), Ok(Frame::Entry { .. }))))
}

fn cut_torn_tail(dir: &Path, tail: &Tail) -> Result<(), ApiError> {
    let path = segment_path(dir, tail.segment);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| io_err("open segment", e))?;
    let mut torn = Vec::new();
    file.seek(SeekFrom::Start(tail.valid))
        .and_then(|_| file.read_to_end(&mut torn))
        .map_err(|e| io_err("read torn log tail", e))?;
    let backup = path.with_extension(format!("{}.torn", tail.valid));
    fs::write(&backup, &torn).map_err(|e| io_err("save torn log tail", e))?;
    file.set_len(tail.valid)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err("cut torn log tail", e))?;
    sync_dir(dir)?;
    tracing::warn!(
        segment = tail.segment,
        bytes = torn.len(),
        saved_to = %backup.display(),
        "the log ended in an unfinished write; it was cut off"
    );
    Ok(())
}

/// A new file survives a crash only once its directory entry is on disk too.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), ApiError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err("sync directory", e))
}

fn open_segment(dir: &Path, number: u32) -> Result<File, ApiError> {
    let path = segment_path(dir, number);
    let is_new = !path.exists();
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| io_err("open log segment", e))?;
    if is_new {
        sync_dir(dir)?;
    }
    Ok(file)
}

fn segment_path(dir: &Path, number: u32) -> PathBuf {
    dir.join(format!("seg-{number:08}.log"))
}

fn list_segments(dir: &Path) -> Result<Vec<u32>, ApiError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| io_err("read log dir", e))? {
        let name = entry.map_err(|e| io_err("read log dir", e))?.file_name();
        if let Some(number) = name
            .to_string_lossy()
            .strip_prefix("seg-")
            .and_then(|r| r.strip_suffix(".log"))
            .and_then(|n| n.parse().ok())
        {
            out.push(number);
        }
    }
    out.sort_unstable();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn filled(dir: &Path) -> PathBuf {
        let mut log = LogStore::open(dir).unwrap();
        log.append(&[b"one".to_vec(), b"two".to_vec()]).unwrap();
        log.append(&[b"three".to_vec()]).unwrap();
        segment_path(dir, 1)
    }

    #[test]
    fn a_torn_tail_is_cut_off_and_kept_aside() {
        let dir = TempDir::new().unwrap();
        let path = filled(dir.path());
        let intact = fs::read(&path).unwrap();
        for cut in [1usize, 7, 20] {
            // Another entry whose write stopped `cut` bytes in.
            let mut bytes = intact.clone();
            let mut frame = 4u32.to_le_bytes().to_vec();
            frame.extend_from_slice(&3u64.to_le_bytes());
            frame.extend_from_slice(&checksum(3, b"four").to_le_bytes());
            frame.extend_from_slice(b"four");
            bytes.extend_from_slice(&frame[..cut.min(frame.len() - 1)]);
            fs::write(&path, &bytes).unwrap();

            let mut seen = Vec::new();
            let mut log = LogStore::open_with(dir.path(), |_, p| seen.push(p.to_vec())).unwrap();
            assert_eq!(seen, [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
            assert_eq!(fs::read(&path).unwrap(), intact);
            assert_eq!(log.append(&[b"next".to_vec()]).unwrap(), 3);
            assert_eq!(log.reader().read_range(2, 9).unwrap().len(), 2);
            drop(log);
            fs::write(&path, &intact).unwrap();
        }
        assert!(
            fs::read_dir(dir.path()).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".torn"))
        );
    }

    #[test]
    fn damage_before_the_tail_is_an_error() {
        let dir = TempDir::new().unwrap();
        let path = filled(dir.path());
        let mut bytes = fs::read(&path).unwrap();
        bytes[FRAME_HEADER] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        assert!(LogStore::open(dir.path()).is_err());
    }

    #[test]
    fn a_damaged_length_is_no_torn_tail() {
        let dir = TempDir::new().unwrap();
        let path = filled(dir.path());
        let mut bytes = fs::read(&path).unwrap();
        bytes[2] = 0xff;
        fs::write(&path, &bytes).unwrap();
        assert!(LogStore::open(dir.path()).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes, "nothing was cut");
    }

    /// Whatever happens to the file, a log opens with a beginning of what was written or not at
    /// all, and only the last entry may be missing without an error.
    #[test]
    fn a_damaged_log_never_shows_other_entries() {
        let dir = TempDir::new().unwrap();
        let path = filled(dir.path());
        let intact = fs::read(&path).unwrap();
        let written = [&b"one"[..], b"two", b"three"];
        for at in 0..intact.len() {
            for change in [0x01, 0x80, 0xff] {
                let mut bytes = intact.clone();
                bytes[at] ^= change;
                fs::write(&path, &bytes).unwrap();
                let mut seen = Vec::new();
                if LogStore::open_with(dir.path(), |_, p| seen.push(p.to_vec())).is_ok() {
                    assert_eq!(seen, written[..2], "byte {at} ^ {change}");
                }
            }
            fs::write(&path, &intact[..at]).unwrap();
            let mut seen = Vec::new();
            LogStore::open_with(dir.path(), |_, p| seen.push(p.to_vec())).unwrap();
            assert_eq!(seen, written[..seen.len()], "cut at {at}");
        }
    }

    #[test]
    fn only_one_writer_at_a_time() {
        let dir = TempDir::new().unwrap();
        let first = LogStore::open(dir.path()).unwrap();
        assert!(LogStore::open(dir.path()).is_err());
        assert!(LogReader::open(dir.path()).is_ok());
        drop(first);
        assert!(LogStore::open(dir.path()).is_ok());
    }

    #[test]
    fn reads_are_limited_by_size() {
        let dir = TempDir::new().unwrap();
        filled(dir.path());
        let reader = LogReader::open(dir.path()).unwrap();
        assert_eq!(reader.read_limited(0, 3, 6).unwrap().len(), 2);
        assert_eq!(reader.read_limited(0, 3, 1).unwrap().len(), 1);
        assert_eq!(reader.read_range(5, 3).unwrap().len(), 0);
    }
}
