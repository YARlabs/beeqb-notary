use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crc32fast::Hasher as Crc32;
use notary_core::jcs::canonicalize_struct;
use notary_core::merkle::hash_leaf;
use notary_core::types::LogEntryPayload;

use crate::error::ApiError;

const MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

/// Append-only binary Merkle log segment store.
/// Frame format: `[u32 len][u64 leaf_index][u32 crc32][payload_jcs_bytes]`
pub struct LogStore {
    dir: PathBuf,
    current_segment_num: u32,
    current_file: File,
    current_size: u64,
    next_leaf_index: u64,
}

impl LogStore {
    pub fn open(dir: &Path) -> Result<Self, ApiError> {
        fs::create_dir_all(dir)
            .map_err(|e| ApiError::internal(format!("failed to create log dir: {e}")))?;

        let mut segments = list_segments(dir)?;
        if segments.is_empty() {
            let seg_path = segment_path(dir, 1);
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .append(true)
                .open(&seg_path)
                .map_err(|e| ApiError::internal(format!("failed to open segment 1: {e}")))?;
            return Ok(Self {
                dir: dir.to_path_buf(),
                current_segment_num: 1,
                current_file: file,
                current_size: 0,
                next_leaf_index: 0,
            });
        }

        segments.sort_by_key(|(n, _)| *n);
        let mut expected_idx = 0u64;
        for (_, path) in &segments {
            let entries = read_segment_file(path)?;
            for (idx, _) in entries {
                if idx != expected_idx {
                    return Err(ApiError::internal(format!(
                        "corrupt log segment: expected leaf_index {expected_idx}, got {idx}"
                    )));
                }
                expected_idx += 1;
            }
        }

        let (last_num, last_path) = segments.last().unwrap();
        let meta = fs::metadata(last_path)
            .map_err(|e| ApiError::internal(format!("stat segment failed: {e}")))?;
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(last_path)
            .map_err(|e| ApiError::internal(format!("open segment failed: {e}")))?;

        Ok(Self {
            dir: dir.to_path_buf(),
            current_segment_num: *last_num,
            current_file: file,
            current_size: meta.len(),
            next_leaf_index: expected_idx,
        })
    }

    pub fn next_leaf_index(&self) -> u64 {
        self.next_leaf_index
    }

    /// Append a `LogEntryPayload` (canonicalized via JCS) and `sync_data()`.
    /// Returns `(leaf_index, leaf_hash, raw_jcs_bytes)`.
    pub fn append(
        &mut self,
        payload: &LogEntryPayload,
    ) -> Result<(u64, [u8; 32], Vec<u8>), ApiError> {
        let jcs = canonicalize_struct(payload)?;
        let bytes = jcs.into_bytes();
        let len: u32 = bytes
            .len()
            .try_into()
            .map_err(|_| ApiError::internal("log entry exceeds u32 max"))?;
        let leaf_index = self.next_leaf_index;

        if self.current_size + 16 + bytes.len() as u64 > MAX_SEGMENT_BYTES {
            self.rotate_segment()?;
        }

        let mut crc = Crc32::new();
        crc.update(&leaf_index.to_le_bytes());
        crc.update(&bytes);
        let checksum = crc.finalize();

        let mut frame = Vec::with_capacity(16 + bytes.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&leaf_index.to_le_bytes());
        frame.extend_from_slice(&checksum.to_le_bytes());
        frame.extend_from_slice(&bytes);

        self.current_file
            .write_all(&frame)
            .map_err(|e| ApiError::internal(format!("log write failed: {e}")))?;
        self.current_file
            .sync_data()
            .map_err(|e| ApiError::internal(format!("log fsync failed: {e}")))?;

        self.current_size += frame.len() as u64;
        self.next_leaf_index += 1;

        let leaf_hash = hash_leaf(&bytes);
        Ok((leaf_index, leaf_hash, bytes))
    }

    fn rotate_segment(&mut self) -> Result<(), ApiError> {
        self.current_segment_num += 1;
        let path = segment_path(&self.dir, self.current_segment_num);
        self.current_file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(|e| ApiError::internal(format!("failed to rotate segment: {e}")))?;
        self.current_size = 0;
        Ok(())
    }

    /// Load all entries across all segments in order, verifying CRC32 and contiguous indices.
    pub fn load_all(&self) -> Result<Vec<(u64, Vec<u8>)>, ApiError> {
        let mut segments = list_segments(&self.dir)?;
        segments.sort_by_key(|(n, _)| *n);
        let mut out = Vec::new();
        for (_, path) in segments {
            let entries = read_segment_file(&path)?;
            out.extend(entries);
        }
        Ok(out)
    }

    /// Stream entries in `[from, to)` (0-based leaf indices) without loading the entire log into memory.
    pub fn read_range(&self, from: u64, to: u64) -> Result<Vec<(u64, Vec<u8>)>, ApiError> {
        if from >= to {
            return Ok(Vec::new());
        }
        let mut segments = list_segments(&self.dir)?;
        segments.sort_by_key(|(n, _)| *n);
        let mut out = Vec::new();
        for (_, path) in segments {
            let mut f = File::open(&path).map_err(|e| {
                ApiError::internal(format!("open segment {} failed: {e}", path.display()))
            })?;
            let mut hdr = [0u8; 16];
            loop {
                match f.read_exact(&mut hdr) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(ApiError::internal(format!("read segment header: {e}"))),
                }
                let len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let leaf_index = u64::from_le_bytes(hdr[4..12].try_into().unwrap());
                let expected_crc = u32::from_le_bytes(hdr[12..16].try_into().unwrap());

                if leaf_index >= to {
                    return Ok(out);
                }
                if leaf_index < from {
                    f.seek(SeekFrom::Current(len as i64))
                        .map_err(|e| ApiError::internal(format!("seek segment failed: {e}")))?;
                    continue;
                }

                let mut payload = vec![0u8; len];
                f.read_exact(&mut payload)
                    .map_err(|e| ApiError::internal(format!("truncated log frame payload: {e}")))?;

                let mut crc = Crc32::new();
                crc.update(&leaf_index.to_le_bytes());
                crc.update(&payload);
                if crc.finalize() != expected_crc {
                    return Err(ApiError::internal(format!(
                        "CRC32 mismatch at leaf_index {leaf_index}"
                    )));
                }
                out.push((leaf_index, payload));
            }
        }
        Ok(out)
    }
}

fn segment_path(dir: &Path, num: u32) -> PathBuf {
    dir.join(format!("seg-{num:08}.log"))
}

fn list_segments(dir: &Path) -> Result<Vec<(u32, PathBuf)>, ApiError> {
    let mut out = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| ApiError::internal(format!("read_dir failed: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| ApiError::internal(format!("dir entry error: {e}")))?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if let Some(rest) = s.strip_prefix("seg-").and_then(|r| r.strip_suffix(".log"))
            && let Ok(num) = rest.parse::<u32>()
        {
            out.push((num, entry.path()));
        }
    }
    Ok(out)
}

fn read_segment_file(path: &Path) -> Result<Vec<(u64, Vec<u8>)>, ApiError> {
    let mut f = File::open(path)
        .map_err(|e| ApiError::internal(format!("open segment {} failed: {e}", path.display())))?;
    f.seek(SeekFrom::Start(0))
        .map_err(|e| ApiError::internal(format!("seek failed: {e}")))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| ApiError::internal(format!("read segment failed: {e}")))?;

    let mut pos = 0usize;
    let mut entries = Vec::new();
    while pos < buf.len() {
        if pos + 16 > buf.len() {
            return Err(ApiError::internal("truncated log frame header"));
        }
        let len = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        let leaf_index = u64::from_le_bytes(buf[pos + 4..pos + 12].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(buf[pos + 12..pos + 16].try_into().unwrap());
        pos += 16;
        if pos + len > buf.len() {
            return Err(ApiError::internal("truncated log frame payload"));
        }
        let payload = buf[pos..pos + len].to_vec();
        pos += len;

        let mut crc = Crc32::new();
        crc.update(&leaf_index.to_le_bytes());
        crc.update(&payload);
        if crc.finalize() != expected_crc {
            return Err(ApiError::internal(format!(
                "CRC32 mismatch at leaf_index {leaf_index}"
            )));
        }
        entries.push((leaf_index, payload));
    }
    Ok(entries)
}
