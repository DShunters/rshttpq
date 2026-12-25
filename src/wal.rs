//! Write-ahead log with PostgreSQL-like semantics: LSN, CRC-32, fsync,
//! replay, truncation, and rotation.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::error::Error;
use crate::http::{HttpVersion, Request};

const MAGIC: u32 = 0x5741_4C31; // "WAL1"
const FORMAT_VERSION: u32 = 1;
const RECORD_ENQUEUE: u32 = 1;
const RECORD_DISPATCHED: u32 = 2;
const RECORD_TRUNCATE: u32 = 3;

const FIXED_HEADER_LEN: usize = 36;
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_RECORDS: u64 = 10_000;
const TRUNCATE_EVERY: u64 = 1000;

/// CRC-32 (IEEE) over `data`.
pub fn crc32(data: &[u8]) -> u32 {
    let table = crc_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = usize::try_from((crc ^ u32::from(b)) & 0xFF).unwrap_or(0);
        crc = table[idx] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

fn crc_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        const POLY: u32 = 0xEDB8_8320;
        let mut table = [0u32; 256];
        for i in 0..256u32 {
            let mut crc = i;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ POLY
                } else {
                    crc >> 1
                };
            }
            table[i as usize] = crc;
        }
        table
    })
}

/// Encode a single WAL record (header + payload + CRC-32).
fn encode_record(lsn: u64, record_type: u32, request_id: u64, payload: &[u8]) -> Vec<u8> {
    let record_len = u32::try_from(FIXED_HEADER_LEN + payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(FIXED_HEADER_LEN + payload.len() + 4);
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&record_len.to_le_bytes());
    out.extend_from_slice(&record_type.to_le_bytes());
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(payload);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// Read a little-endian `u32` from `data` at `pos` (bounds must be pre-checked).
fn read_u32_at(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}

/// Read a little-endian `u64` from `data` at `pos` (bounds must be pre-checked).
fn read_u64_at(data: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes([
        data[pos],
        data[pos + 1],
        data[pos + 2],
        data[pos + 3],
        data[pos + 4],
        data[pos + 5],
        data[pos + 6],
        data[pos + 7],
    ])
}

struct ParsedRecord {
    lsn: u64,
    record_len: u32,
    record_type: u32,
    request_id: u64,
    payload: Vec<u8>,
}

/// Parse all valid records from a byte buffer. Stops at the first invalid
/// record (truncated tail after a crash).
fn parse_records(data: &[u8]) -> Vec<ParsedRecord> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + FIXED_HEADER_LEN > data.len() {
            break;
        }
        let magic = read_u32_at(data, pos);
        if magic != MAGIC {
            break;
        }
        let version = read_u32_at(data, pos + 4);
        if version != FORMAT_VERSION {
            break;
        }
        let lsn = read_u64_at(data, pos + 8);
        let record_len = read_u32_at(data, pos + 16) as usize;
        let record_type = read_u32_at(data, pos + 20);
        let request_id = read_u64_at(data, pos + 24);
        let payload_len = read_u32_at(data, pos + 32) as usize;
        if record_len != FIXED_HEADER_LEN + payload_len {
            break;
        }
        // The CRC (4 bytes) follows the record; require it to be fully present.
        if pos + record_len + 4 > data.len() {
            break;
        }
        let payload = data[pos + FIXED_HEADER_LEN..pos + FIXED_HEADER_LEN + payload_len].to_vec();
        let stored_crc = read_u32_at(data, pos + FIXED_HEADER_LEN + payload_len);
        let computed_crc = crc32(&data[pos..pos + FIXED_HEADER_LEN + payload_len]);
        if stored_crc != computed_crc {
            break;
        }
        records.push(ParsedRecord {
            lsn,
            record_len: u32::try_from(record_len).unwrap_or(u32::MAX),
            record_type,
            request_id,
            payload,
        });
        pos += record_len + 4; // + CRC-32
    }
    records
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn serialize_request(req: &Request) -> Vec<u8> {
    let mut out = Vec::new();
    push_str(&mut out, &req.method);
    push_str(&mut out, &req.path);
    out.extend_from_slice(
        &u32::try_from(req.headers.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for (name, value) in &req.headers {
        push_str(&mut out, name);
        push_str(&mut out, value);
    }
    out.extend_from_slice(
        &u32::try_from(req.body.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(&req.body);
    out
}

fn read_len_prefixed(payload: &[u8], cursor: &mut usize) -> Result<Vec<u8>, Error> {
    if *cursor + 4 > payload.len() {
        return Err(Error::Wal("truncated length".into()));
    }
    let len = read_u32_at(payload, *cursor) as usize;
    *cursor += 4;
    if *cursor + len > payload.len() {
        return Err(Error::Wal("truncated data".into()));
    }
    let data = payload[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(data)
}

fn read_u32(payload: &[u8], cursor: &mut usize) -> Result<u32, Error> {
    if *cursor + 4 > payload.len() {
        return Err(Error::Wal("truncated u32".into()));
    }
    let v = read_u32_at(payload, *cursor);
    *cursor += 4;
    Ok(v)
}

fn deserialize_request(payload: &[u8]) -> Result<Request, Error> {
    let mut cursor = 0usize;
    let method = String::from_utf8(read_len_prefixed(payload, &mut cursor)?)
        .map_err(|_| Error::Wal("invalid method encoding".into()))?;
    let path = String::from_utf8(read_len_prefixed(payload, &mut cursor)?)
        .map_err(|_| Error::Wal("invalid path encoding".into()))?;
    let headers_count = read_u32(payload, &mut cursor)? as usize;
    let mut headers = Vec::with_capacity(headers_count);
    for _ in 0..headers_count {
        let name = String::from_utf8(read_len_prefixed(payload, &mut cursor)?)
            .map_err(|_| Error::Wal("invalid header name encoding".into()))?;
        let value = String::from_utf8(read_len_prefixed(payload, &mut cursor)?)
            .map_err(|_| Error::Wal("invalid header value encoding".into()))?;
        headers.push((name, value));
    }
    let body = read_len_prefixed(payload, &mut cursor)?;
    if cursor != payload.len() {
        return Err(Error::Wal("trailing bytes in payload".into()));
    }
    Ok(Request {
        method,
        path,
        version: HttpVersion::Http11,
        headers,
        body,
    })
}

/// Result of replaying the WAL.
pub struct ReplayResult {
    /// LSN to assign to the next record.
    pub next_lsn: u64,
    /// Request id to assign to the next enqueue.
    pub next_id: u64,
    /// Epoch of the current (highest) WAL file.
    pub next_epoch: u64,
    /// Total number of valid records.
    pub record_count: u64,
    /// Truncation point (records before this LSN are deletable).
    pub up_to_lsn: u64,
    /// Restored (enqueued but not dispatched) requests in FIFO order.
    pub restored: Vec<(u64, Request)>,
}

fn wal_filename(epoch: u64) -> String {
    format!("wal-{epoch:010}.log")
}

fn list_wal_files(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    // A missing directory means there is nothing to replay (first start).
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(e) => return Err(Error::Wal(format!("read_dir: {e}"))),
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::Wal(format!("dir entry: {e}")))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        let is_log = std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("log"));
        if lower.starts_with("wal-") && is_log {
            files.push(entry.path());
        }
    }
    files.sort_by_key(|p| file_epoch(p));
    Ok(files)
}

/// Replay all WAL files in epoch order and rebuild the pending-request state.
pub fn replay(dir: &Path) -> Result<ReplayResult, Error> {
    let files = list_wal_files(dir)?;
    let mut pending: BTreeMap<u64, (u64, Vec<u8>)> = BTreeMap::new();
    let mut next_lsn: u64 = 0;
    let mut next_id: u64 = 0;
    let mut up_to_lsn: u64 = 0;
    let mut record_count: u64 = 0;
    let mut next_epoch: u64 = 1;

    for file in &files {
        let epoch = file_epoch(file);
        next_epoch = next_epoch.max(epoch);
        let data =
            std::fs::read(file).map_err(|e| Error::Wal(format!("read {}: {e}", file.display())))?;
        for rec in parse_records(&data) {
            record_count += 1;
            next_lsn = next_lsn.max(rec.lsn + u64::from(rec.record_len));
            next_id = next_id.max(rec.request_id);
            match rec.record_type {
                RECORD_ENQUEUE => {
                    pending.insert(rec.request_id, (rec.lsn, rec.payload));
                }
                RECORD_DISPATCHED => {
                    pending.remove(&rec.request_id);
                }
                RECORD_TRUNCATE if rec.payload.len() == 8 => {
                    up_to_lsn = read_u64_at(&rec.payload, 0);
                }
                _ => {}
            }
        }
    }

    let mut restored = Vec::with_capacity(pending.len());
    for (id, (_lsn, payload)) in pending {
        let req = deserialize_request(&payload)?;
        restored.push((id, req));
    }

    Ok(ReplayResult {
        next_lsn,
        next_id: next_id + 1,
        next_epoch,
        record_count,
        up_to_lsn,
        restored,
    })
}

fn file_epoch(path: &Path) -> u64 {
    let Some(name) = path.file_name().and_then(|f| f.to_str()) else {
        return 0;
    };
    name.trim_start_matches("wal-")
        .trim_end_matches(".log")
        .parse::<u64>()
        .unwrap_or(0)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| Error::Wal(format!("chmod {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), Error> {
    Ok(())
}

fn wal_err(e: &std::io::Error) -> Error {
    Error::Wal(format!("i/o: {e}"))
}

/// An open WAL writer.
pub struct Wal {
    dir: PathBuf,
    file: File,
    current_file: PathBuf,
    current_lsn: u64,
    record_count: u64,
    file_size: u64,
    up_to_lsn: u64,
    dispatched_since_truncate: u64,
}

impl Wal {
    /// Open (or create) the WAL using a prior replay result.
    pub fn open_with(dir: &Path, state: &ReplayResult) -> Result<Wal, Error> {
        std::fs::create_dir_all(dir).map_err(|e| wal_err(&e))?;
        set_mode(dir, 0o700)?;
        let epoch = state.next_epoch;
        let current_file = dir.join(wal_filename(epoch));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&current_file)
            .map_err(|e| wal_err(&e))?;
        set_mode(&current_file, 0o600)?;
        let file_size = file.metadata().map_err(|e| wal_err(&e))?.len();
        // Continue appending after any existing content (restart or rotation).
        file.seek(SeekFrom::End(0)).map_err(|e| wal_err(&e))?;
        Ok(Wal {
            dir: dir.to_path_buf(),
            file,
            current_file,
            current_lsn: state.next_lsn,
            record_count: state.record_count,
            file_size,
            up_to_lsn: state.up_to_lsn,
            dispatched_since_truncate: 0,
        })
    }

    /// Write an ENQUEUE record and fsync it. Returns the assigned LSN.
    pub fn write_enqueue(&mut self, request_id: u64, req: &Request) -> Result<u64, Error> {
        let payload = serialize_request(req);
        let lsn = self.current_lsn;
        let record = encode_record(lsn, RECORD_ENQUEUE, request_id, &payload);
        self.file.write_all(&record).map_err(|e| wal_err(&e))?;
        self.file.sync_all().map_err(|e| wal_err(&e))?;
        self.advance(&record);
        self.maybe_rotate()?;
        Ok(lsn)
    }

    /// Write a DISPATCHED record and fsync it. Emits a TRUNCATE every
    /// `TRUNCATE_EVERY` dispatches.
    pub fn write_dispatched(
        &mut self,
        request_id: u64,
        min_pending_lsn: Option<u64>,
    ) -> Result<(), Error> {
        let lsn = self.current_lsn;
        let record = encode_record(lsn, RECORD_DISPATCHED, request_id, &[]);
        self.file.write_all(&record).map_err(|e| wal_err(&e))?;
        self.file.sync_all().map_err(|e| wal_err(&e))?;
        self.advance(&record);
        self.dispatched_since_truncate += 1;
        if self.dispatched_since_truncate >= TRUNCATE_EVERY {
            self.write_truncate(min_pending_lsn)?;
        }
        self.maybe_rotate()?;
        Ok(())
    }

    /// Write a TRUNCATE record. `up_to_lsn` is `min_pending_lsn` if present,
    /// otherwise the current LSN (everything is deletable).
    pub fn write_truncate(&mut self, min_pending_lsn: Option<u64>) -> Result<(), Error> {
        let up_to_lsn = min_pending_lsn.unwrap_or(self.current_lsn);
        let payload = up_to_lsn.to_le_bytes().to_vec();
        let lsn = self.current_lsn;
        let record = encode_record(lsn, RECORD_TRUNCATE, 0, &payload);
        self.file.write_all(&record).map_err(|e| wal_err(&e))?;
        self.file.sync_all().map_err(|e| wal_err(&e))?;
        self.advance(&record);
        self.up_to_lsn = up_to_lsn;
        self.dispatched_since_truncate = 0;
        Ok(())
    }

    fn advance(&mut self, record: &[u8]) {
        self.current_lsn += record.len() as u64;
        self.record_count += 1;
        self.file_size += record.len() as u64;
    }

    fn maybe_rotate(&mut self) -> Result<(), Error> {
        if self.file_size > MAX_FILE_SIZE || self.record_count > MAX_RECORDS {
            self.rotate()?;
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<(), Error> {
        self.file.sync_all().map_err(|e| wal_err(&e))?;
        let data = std::fs::read(&self.current_file).map_err(|e| wal_err(&e))?;
        let records = parse_records(&data);
        let live: Vec<ParsedRecord> = records
            .into_iter()
            .filter(|r| r.lsn >= self.up_to_lsn)
            .collect();
        let name = self
            .current_file
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("wal");
        let tmp = self.dir.join(format!("{name}.tmp"));
        {
            let mut f = File::create(&tmp).map_err(|e| wal_err(&e))?;
            set_mode(&tmp, 0o600)?;
            for rec in &live {
                let bytes = encode_record(rec.lsn, rec.record_type, rec.request_id, &rec.payload);
                f.write_all(&bytes).map_err(|e| wal_err(&e))?;
            }
            f.sync_all().map_err(|e| wal_err(&e))?;
        }
        std::fs::rename(&tmp, &self.current_file).map_err(|e| wal_err(&e))?;
        self.file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.current_file)
            .map_err(|e| wal_err(&e))?;
        self.file.seek(SeekFrom::End(0)).map_err(|e| wal_err(&e))?;
        // Each record occupies `record_len` plus its 4-byte CRC.
        self.file_size = live.iter().map(|r| u64::from(r.record_len) + 4).sum();
        self.record_count = live.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn crc32_empty() {
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn record_roundtrip() {
        let payload = b"hello world".to_vec();
        let record = encode_record(100, RECORD_ENQUEUE, 42, &payload);
        let parsed = parse_records(&record);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].lsn, 100);
        assert_eq!(parsed[0].record_type, RECORD_ENQUEUE);
        assert_eq!(parsed[0].request_id, 42);
        assert_eq!(parsed[0].payload, payload);
    }

    #[test]
    fn parse_stops_at_bad_crc() {
        let good = encode_record(0, RECORD_ENQUEUE, 1, b"abc");
        let mut buf = good.clone();
        buf.push(0xFF); // corrupt tail
        let parsed = parse_records(&buf);
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn parse_stops_at_truncated_header() {
        let good = encode_record(0, RECORD_ENQUEUE, 1, b"abc");
        let mut buf = good.clone();
        buf.extend_from_slice(&[0u8; 5]); // partial next record
        let parsed = parse_records(&buf);
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn request_roundtrip() {
        let req = Request {
            method: "POST".into(),
            path: "/v1/completions".into(),
            version: HttpVersion::Http11,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Custom".into(), "value with spaces".into()),
            ],
            body: b"{}".to_vec(),
        };
        let payload = serialize_request(&req);
        let back = deserialize_request(&payload).unwrap();
        assert_eq!(back.method, req.method);
        assert_eq!(back.path, req.path);
        assert_eq!(back.headers, req.headers);
        assert_eq!(back.body, req.body);
    }

    #[test]
    fn replay_rebuilds_pending() {
        let dir = std::env::temp_dir().join(format!("wal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let req1 = Request {
            method: "GET".into(),
            path: "/a".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: vec![],
        };
        let req2 = Request {
            method: "GET".into(),
            path: "/b".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: vec![],
        };

        let state = ReplayResult {
            next_lsn: 0,
            next_id: 1,
            next_epoch: 1,
            record_count: 0,
            up_to_lsn: 0,
            restored: vec![],
        };
        let mut wal = Wal::open_with(&dir, &state).unwrap();
        let lsn1 = wal.write_enqueue(1, &req1).unwrap();
        let _lsn2 = wal.write_enqueue(2, &req2).unwrap();
        wal.write_dispatched(1, Some(lsn1)).unwrap();
        drop(wal);

        let replayed = replay(&dir).unwrap();
        assert_eq!(replayed.restored.len(), 1);
        assert_eq!(replayed.restored[0].0, 2);
        assert_eq!(replayed.restored[0].1.path, "/b");
        assert_eq!(replayed.next_id, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reopen_appends_not_overwrites() {
        let dir = std::env::temp_dir().join(format!("wal-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let req1 = Request {
            method: "GET".into(),
            path: "/a".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: b"body-a".to_vec(),
        };
        let req2 = Request {
            method: "GET".into(),
            path: "/b".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: b"body-b".to_vec(),
        };

        let state = ReplayResult {
            next_lsn: 0,
            next_id: 1,
            next_epoch: 1,
            record_count: 0,
            up_to_lsn: 0,
            restored: vec![],
        };
        // Run 1: enqueue two requests.
        let mut wal = Wal::open_with(&dir, &state).unwrap();
        let lsn1 = wal.write_enqueue(1, &req1).unwrap();
        let _lsn2 = wal.write_enqueue(2, &req2).unwrap();
        drop(wal);

        // Run 2 (restart): replay, reopen, dispatch request 1.
        let replayed = replay(&dir).unwrap();
        assert_eq!(replayed.restored.len(), 2);
        let mut wal = Wal::open_with(&dir, &replayed).unwrap();
        wal.write_dispatched(1, Some(lsn1)).unwrap();
        drop(wal);

        // Run 3 (restart): request 2 must survive (the dispatch did not
        // overwrite the start of the file).
        let replayed = replay(&dir).unwrap();
        let ids: Vec<u64> = replayed.restored.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![2]);
        assert_eq!(replayed.restored[0].1.path, "/b");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_stops_at_truncated_crc() {
        let req = Request {
            method: "GET".into(),
            path: "/a".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: b"data".to_vec(),
        };
        let payload = serialize_request(&req);
        let record = encode_record(0, RECORD_ENQUEUE, 1, &payload);
        // Drop the trailing CRC: the record is incomplete and must be ignored.
        let truncated = &record[..record.len() - 4];
        let parsed = parse_records(truncated);
        assert_eq!(parsed.len(), 0);
    }
}
