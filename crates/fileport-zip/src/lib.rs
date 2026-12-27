//! A minimal streaming ZIP writer for archives whose members are stored
//! without compression.
//!
//! Design goals:
//!
//! * **No server load.** Data is copied through unchanged; the only per-byte
//!   work is the CRC-32 the format requires.
//! * **No buffering.** Nothing is spooled to disk or memory; only the central
//!   directory (a few dozen bytes per member) is kept until the end.
//! * **Predictable size.** Because nothing is compressed, the exact size of
//!   the archive follows from the member names and sizes alone, see
//!   [`archive_size`]. That allows sending a `Content-Length` up front.
//!
//! * **Resumable.** The archive is a pure function of the member list and the
//!   file contents, so any tail of it can be produced again without
//!   producing the bytes before it, see [`ZipWriter::resume`]. That is what
//!   makes HTTP range requests on a generated archive possible.
//!
//! ZIP64 structures are emitted only where needed (members ≥ 4 GiB, offsets
//! ≥ 4 GiB, more than 65534 members) to stay compatible with old readers for
//! ordinary archives. A member that needs ZIP64 for any reason uses it
//! consistently in its local header, data descriptor and central directory
//! record: Info-ZIP `unzip` derives the descriptor width from the central
//! record and rejects archives where the two disagree.

use std::future::Future;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_DESCRIPTOR: u32 = 0x0807_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_EOCD64: u32 = 0x0606_4b50;
const SIG_EOCD64_LOCATOR: u32 = 0x0706_4b50;

const U32_MAX: u64 = 0xFFFF_FFFF;
const U16_MAX: u64 = 0xFFFF;

/// General purpose flag: sizes/CRC follow the data in a descriptor.
const FLAG_DESCRIPTOR: u16 = 1 << 3;
/// General purpose flag: names are UTF-8.
const FLAG_UTF8: u16 = 1 << 11;

const VERSION_DEFAULT: u16 = 20;
const VERSION_ZIP64: u16 = 45;
/// "Made by" host system: Unix, so that external attributes carry a mode.
const MADE_BY_UNIX: u16 = 3 << 8;

const COPY_BUFFER: usize = 128 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ZipError {
    #[error("member name is empty, too long or malformed: {0:?}")]
    InvalidName(String),
    #[error("member {name:?} ended after {actual} of {expected} bytes")]
    SourceTruncated {
        name: String,
        expected: u64,
        actual: u64,
    },
    #[error("member {0:?} was skipped but its checksum was never supplied")]
    MissingCrc(String),
    #[error("member {0:?} is not entirely before the resume position")]
    NotSkippable(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// What a resumed archive needs from the next file, see
/// [`ZipWriter::plan_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// The member lies entirely before the resume position. Only its CRC-32
    /// is needed (for the central directory): [`ZipWriter::skip_file`].
    Skip,
    /// The member's data is needed from this offset on. `0` means the whole
    /// file ([`ZipWriter::add_file`]); anything else
    /// [`ZipWriter::add_file_tail`] or [`ZipWriter::add_file_tail_hashed`].
    /// The offset equals the file size if only the trailing data descriptor
    /// is still needed.
    From(u64),
}

/// Where things are in an archive, see [`archive_layout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLayout {
    /// Total size of the archive in bytes.
    pub size: u64,
    /// Offset of the central directory, which follows the last member.
    /// Producing anything from here on requires the CRC-32 of every file.
    pub central_directory: u64,
}

/// Description of one archive member, used for size calculation.
#[derive(Debug, Clone, Copy)]
pub struct Member<'a> {
    /// Path inside the archive, components separated by `/`, without a
    /// leading or trailing slash.
    pub name: &'a str,
    pub is_dir: bool,
    /// Size in bytes; ignored for directories.
    pub size: u64,
}

fn validate_name(name: &str, is_dir: bool) -> Result<usize, ZipError> {
    let len = name.len() + usize::from(is_dir);
    let ok = !name.is_empty()
        && len <= U16_MAX as usize
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..");
    if ok {
        Ok(len)
    } else {
        Err(ZipError::InvalidName(name.chars().take(80).collect()))
    }
}

/// Extended timestamp extra field (UTC mtime), 9 bytes in the local header.
const EXTRA_TIME_LOCAL: u64 = 9;
/// The same field in the central directory, 9 bytes as well.
const EXTRA_TIME_CENTRAL: u64 = 9;

/// ZIP64 extra field in a local header: tag, length, two 64-bit sizes.
const ZIP64_EXTRA_LOCAL: u64 = 4 + 16;
/// ZIP64 extra field in a central record: additionally the header offset.
const ZIP64_EXTRA_CENTRAL: u64 = 4 + 24;

/// Tracks the layout of the archive. Used identically by the size
/// calculation and by the writer, so the two cannot disagree.
#[derive(Default, Clone)]
struct Layout {
    offset: u64,
    /// Where the data of the member added last starts.
    data_offset: u64,
    central_size: u64,
    entries: u64,
}

impl Layout {
    /// Accounts for one member and returns
    /// `(local header offset, member uses zip64)`.
    fn add(&mut self, name_len: usize, is_dir: bool, size: u64) -> (u64, bool) {
        let size = if is_dir { 0 } else { size };
        let header_offset = self.offset;
        let zip64 = size >= U32_MAX || header_offset >= U32_MAX;

        let mut local = 30 + name_len as u64 + EXTRA_TIME_LOCAL;
        if zip64 {
            local += ZIP64_EXTRA_LOCAL;
        }
        let descriptor = if is_dir {
            0
        } else if zip64 {
            4 + 4 + 8 + 8
        } else {
            4 + 4 + 4 + 4
        };
        self.data_offset = header_offset + local;
        self.offset += local + size + descriptor;

        let mut central = 46 + name_len as u64 + EXTRA_TIME_CENTRAL;
        if zip64 {
            central += ZIP64_EXTRA_CENTRAL;
        }
        self.central_size += central;
        self.entries += 1;
        (header_offset, zip64)
    }

    fn needs_zip64_end(&self) -> bool {
        self.entries >= U16_MAX || self.central_size >= U32_MAX || self.offset >= U32_MAX
    }

    fn total(&self) -> u64 {
        let end = if self.needs_zip64_end() {
            56 + 20 + 22
        } else {
            22
        };
        self.offset + self.central_size + end
    }
}

/// Computes the exact size in bytes of the archive [`ZipWriter`] produces
/// for the given members (in the given order).
pub fn archive_size<'a>(members: impl IntoIterator<Item = Member<'a>>) -> Result<u64, ZipError> {
    archive_layout(members).map(|layout| layout.size)
}

/// Computes the layout of the archive [`ZipWriter`] produces for the given
/// members (in the given order).
pub fn archive_layout<'a>(
    members: impl IntoIterator<Item = Member<'a>>,
) -> Result<ArchiveLayout, ZipError> {
    let mut layout = Layout::default();
    for m in members {
        let name_len = validate_name(m.name, m.is_dir)?;
        layout.add(name_len, m.is_dir, m.size);
    }
    Ok(ArchiveLayout {
        size: layout.total(),
        central_directory: layout.offset,
    })
}

struct CentralRecord {
    name: Vec<u8>,
    is_dir: bool,
    zip64: bool,
    /// `None` until known: after the data was copied, or when supplied for a
    /// skipped member.
    crc: Option<u32>,
    size: u64,
    offset: u64,
    dos_time: u16,
    dos_date: u16,
    unix_time: u32,
}

/// Writes a ZIP archive to `W` member by member.
///
/// # Resuming
///
/// [`ZipWriter::resume`] creates a writer that emits the archive from a byte
/// position on. Members are added in the same order and with the same
/// names, sizes and times as for the complete archive, but files that lie
/// before the position are not read: [`ZipWriter::plan_file`] tells for each
/// file whether to call [`skip_file`](ZipWriter::skip_file),
/// [`add_file_tail`](ZipWriter::add_file_tail) or
/// [`add_file`](ZipWriter::add_file). The output is byte for byte the tail
/// of the complete archive.
pub struct ZipWriter<W> {
    out: W,
    layout: Layout,
    /// Position in the complete archive, including bytes that were skipped.
    written: u64,
    /// Bytes before this position are not emitted.
    skip: u64,
    central: Vec<CentralRecord>,
    buf: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> ZipWriter<W> {
    pub fn new(out: W) -> Self {
        Self::resume(out, 0)
    }

    /// A writer that emits only the part of the archive from byte `start`
    /// on. See the type documentation.
    pub fn resume(out: W, start: u64) -> Self {
        ZipWriter {
            out,
            layout: Layout::default(),
            written: 0,
            skip: start,
            central: Vec::new(),
            buf: vec![0; COPY_BUFFER],
        }
    }

    /// Position in the complete archive reached so far, including the part
    /// before the resume position that was not emitted.
    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    /// Emits the part of `bytes` that lies at or after the resume position.
    async fn put(&mut self, bytes: &[u8]) -> io::Result<()> {
        let position = self.written;
        self.written += bytes.len() as u64;
        if self.written <= self.skip {
            return Ok(());
        }
        // Less than `bytes.len()`, so it fits.
        let from = self.skip.saturating_sub(position) as usize;
        self.out.write_all(&bytes[from..]).await
    }

    /// Tells what a resumed archive needs from the file added next.
    pub fn plan_file(&self, name: &str, size: u64) -> Result<Resume, ZipError> {
        let name_len = validate_name(name, false)?;
        let mut layout = self.layout.clone();
        layout.add(name_len, false, size);
        Ok(if layout.offset <= self.skip {
            Resume::Skip
        } else {
            Resume::From(self.skip.saturating_sub(layout.data_offset).min(size))
        })
    }

    /// Accounts for a file that lies entirely before the resume position
    /// without reading it, and returns its member index for
    /// [`set_crc`](ZipWriter::set_crc). The CRC-32 of every skipped file
    /// must be known before [`finish`](ZipWriter::finish).
    pub fn skip_file(
        &mut self,
        name: &str,
        size: u64,
        modified: Option<SystemTime>,
        crc: Option<u32>,
    ) -> Result<usize, ZipError> {
        if self.plan_file(name, size)? != Resume::Skip {
            return Err(ZipError::NotSkippable(name.to_owned()));
        }
        let (_, record) = self.member(name, false, size, modified)?;
        self.written = self.layout.offset;
        self.central.push(CentralRecord { crc, ..record });
        Ok(self.central.len() - 1)
    }

    /// Supplies the CRC-32 of a member added with
    /// [`skip_file`](ZipWriter::skip_file).
    pub fn set_crc(&mut self, member: usize, crc: u32) {
        if let Some(record) = self.central.get_mut(member) {
            record.crc = Some(crc);
        }
    }

    /// Adds an (empty) directory entry.
    pub async fn add_dir(
        &mut self,
        name: &str,
        modified: Option<SystemTime>,
    ) -> Result<(), ZipError> {
        self.start_member(name, true, 0, modified).await?;
        Ok(())
    }

    /// Adds a file of exactly `size` bytes read from `reader` and returns
    /// its CRC-32.
    ///
    /// If the reader yields more, the surplus is ignored; if it yields less,
    /// [`ZipError::SourceTruncated`] is returned and the archive must be
    /// abandoned.
    pub async fn add_file<R: AsyncRead + Unpin>(
        &mut self,
        name: &str,
        size: u64,
        modified: Option<SystemTime>,
        reader: R,
    ) -> Result<u32, ZipError> {
        let zip64 = self.start_member(name, false, size, modified).await?;
        let mut hasher = crc32fast::Hasher::new();
        self.copy(name, size, 0, reader, Some(&mut hasher)).await?;
        let crc = hasher.finalize();
        self.end_file(zip64, size, crc).await?;
        Ok(crc)
    }

    /// Adds the remainder of a file that the resume position falls into,
    /// given the CRC-32 of the whole file.
    ///
    /// `reader` must yield the file's data from `offset` (as given by
    /// [`plan_file`](ZipWriter::plan_file)) on.
    pub async fn add_file_tail<R: AsyncRead + Unpin>(
        &mut self,
        name: &str,
        size: u64,
        modified: Option<SystemTime>,
        offset: u64,
        reader: R,
        crc: u32,
    ) -> Result<(), ZipError> {
        let offset = offset.min(size);
        let zip64 = self.start_member(name, false, size, modified).await?;
        self.written += offset;
        self.copy(name, size, offset, reader, None).await?;
        self.end_file(zip64, size, crc).await
    }

    /// Like [`add_file_tail`](ZipWriter::add_file_tail) for a file whose
    /// CRC-32 is not known, and returns it.
    ///
    /// `prefix_crc` resolves to the CRC-32 of the first `offset` bytes of
    /// the file, the part that is not read here. It is awaited only after
    /// the remainder was copied, so it can be computed concurrently.
    pub async fn add_file_tail_hashed<R, F>(
        &mut self,
        name: &str,
        size: u64,
        modified: Option<SystemTime>,
        offset: u64,
        reader: R,
        prefix_crc: F,
    ) -> Result<u32, ZipError>
    where
        R: AsyncRead + Unpin,
        F: Future<Output = io::Result<u32>>,
    {
        let offset = offset.min(size);
        let zip64 = self.start_member(name, false, size, modified).await?;
        self.written += offset;
        let mut tail = crc32fast::Hasher::new();
        self.copy(name, size, offset, reader, Some(&mut tail))
            .await?;
        let mut whole = crc32fast::Hasher::new_with_initial_len(prefix_crc.await?, offset);
        whole.combine(&tail);
        let crc = whole.finalize();
        self.end_file(zip64, size, crc).await?;
        Ok(crc)
    }

    /// Copies the bytes `offset..size` of a member from `reader`.
    async fn copy<R: AsyncRead + Unpin>(
        &mut self,
        name: &str,
        size: u64,
        offset: u64,
        mut reader: R,
        mut hasher: Option<&mut crc32fast::Hasher>,
    ) -> Result<(), ZipError> {
        let mut remaining = size - offset;
        let mut buf = std::mem::take(&mut self.buf);
        let result = async {
            while remaining > 0 {
                let want = buf
                    .len()
                    .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                let n = reader.read(&mut buf[..want]).await?;
                if n == 0 {
                    return Err(ZipError::SourceTruncated {
                        name: name.to_owned(),
                        expected: size,
                        actual: size - remaining,
                    });
                }
                if let Some(hasher) = hasher.as_deref_mut() {
                    hasher.update(&buf[..n]);
                }
                self.put(&buf[..n]).await?;
                remaining -= n as u64;
            }
            Ok(())
        }
        .await;
        self.buf = buf;
        result
    }

    /// Writes the data descriptor that follows a file's data.
    async fn end_file(&mut self, zip64: bool, size: u64, crc: u32) -> Result<(), ZipError> {
        let mut d = Vec::with_capacity(24);
        put_u32(&mut d, SIG_DESCRIPTOR);
        put_u32(&mut d, crc);
        if zip64 {
            put_u64(&mut d, size);
            put_u64(&mut d, size);
        } else {
            put_u32(&mut d, size as u32);
            put_u32(&mut d, size as u32);
        }
        self.put(&d).await?;
        if let Some(record) = self.central.last_mut() {
            record.crc = Some(crc);
        }
        debug_assert_eq!(self.written, self.layout.offset);
        Ok(())
    }

    /// Writes the local header of a member and records it for the central
    /// directory. Returns whether the member uses ZIP64.
    async fn start_member(
        &mut self,
        name: &str,
        is_dir: bool,
        size: u64,
        modified: Option<SystemTime>,
    ) -> Result<bool, ZipError> {
        let (header, record) = self.member(name, is_dir, size, modified)?;
        let zip64 = record.zip64;
        self.put(&header).await?;
        self.central.push(record);
        Ok(zip64)
    }

    /// Accounts for a member in the layout and builds its local header and
    /// its central directory record.
    fn member(
        &mut self,
        name: &str,
        is_dir: bool,
        size: u64,
        modified: Option<SystemTime>,
    ) -> Result<(Vec<u8>, CentralRecord), ZipError> {
        let name_len = validate_name(name, is_dir)?;
        let mut name_bytes = Vec::with_capacity(name_len);
        name_bytes.extend_from_slice(name.as_bytes());
        if is_dir {
            name_bytes.push(b'/');
        }
        let (offset, zip64) = self.layout.add(name_len, is_dir, size);
        let (dos_time, dos_date, unix_time) = timestamps(modified);

        let mut h = Vec::with_capacity(64 + name_len);
        put_u32(&mut h, SIG_LOCAL);
        put_u16(
            &mut h,
            if zip64 {
                VERSION_ZIP64
            } else {
                VERSION_DEFAULT
            },
        );
        put_u16(&mut h, FLAG_UTF8 | if is_dir { 0 } else { FLAG_DESCRIPTOR });
        put_u16(&mut h, 0); // method: stored
        put_u16(&mut h, dos_time);
        put_u16(&mut h, dos_date);
        put_u32(&mut h, 0); // crc, in descriptor
        // The sizes are known up front, so they are written here even though
        // the CRC only follows in the descriptor. Streaming readers need them
        // to find the end of stored data.
        let size32 = if zip64 { U32_MAX as u32 } else { size as u32 };
        put_u32(&mut h, size32);
        put_u32(&mut h, size32);
        put_u16(&mut h, name_len as u16);
        put_u16(
            &mut h,
            (EXTRA_TIME_LOCAL + if zip64 { ZIP64_EXTRA_LOCAL } else { 0 }) as u16,
        );
        h.extend_from_slice(&name_bytes);
        if zip64 {
            put_u16(&mut h, 0x0001);
            put_u16(&mut h, 16);
            put_u64(&mut h, size);
            put_u64(&mut h, size);
        }
        put_extra_time(&mut h, unix_time);

        let record = CentralRecord {
            name: name_bytes,
            is_dir,
            zip64,
            crc: if is_dir { Some(0) } else { None },
            size: if is_dir { 0 } else { size },
            offset,
            dos_time,
            dos_date,
            unix_time,
        };
        Ok((h, record))
    }

    /// Writes the central directory and returns the underlying writer.
    pub async fn finish(mut self) -> Result<W, ZipError> {
        let central_offset = self.written;
        let records = std::mem::take(&mut self.central);
        let mut block = Vec::with_capacity(64 * 1024);
        for r in &records {
            let crc = r.crc.ok_or_else(|| {
                ZipError::MissingCrc(String::from_utf8_lossy(&r.name).into_owned())
            })?;
            let version = if r.zip64 {
                VERSION_ZIP64
            } else {
                VERSION_DEFAULT
            };

            put_u32(&mut block, SIG_CENTRAL);
            put_u16(&mut block, MADE_BY_UNIX | VERSION_ZIP64);
            put_u16(&mut block, version);
            put_u16(
                &mut block,
                FLAG_UTF8 | if r.is_dir { 0 } else { FLAG_DESCRIPTOR },
            );
            put_u16(&mut block, 0);
            put_u16(&mut block, r.dos_time);
            put_u16(&mut block, r.dos_date);
            put_u32(&mut block, crc);
            let size32 = if r.zip64 {
                U32_MAX as u32
            } else {
                r.size as u32
            };
            put_u32(&mut block, size32);
            put_u32(&mut block, size32);
            put_u16(&mut block, r.name.len() as u16);
            put_u16(
                &mut block,
                (EXTRA_TIME_CENTRAL + if r.zip64 { ZIP64_EXTRA_CENTRAL } else { 0 }) as u16,
            );
            put_u16(&mut block, 0); // comment length
            put_u16(&mut block, 0); // disk number
            put_u16(&mut block, 0); // internal attributes
            let attrs: u32 = if r.is_dir {
                (0o040755 << 16) | 0x10
            } else {
                0o100644 << 16
            };
            put_u32(&mut block, attrs);
            put_u32(
                &mut block,
                if r.zip64 {
                    U32_MAX as u32
                } else {
                    r.offset as u32
                },
            );
            block.extend_from_slice(&r.name);
            if r.zip64 {
                put_u16(&mut block, 0x0001);
                put_u16(&mut block, 24);
                put_u64(&mut block, r.size);
                put_u64(&mut block, r.size);
                put_u64(&mut block, r.offset);
            }
            put_extra_time(&mut block, r.unix_time);

            if block.len() >= 64 * 1024 {
                self.put(&block).await?;
                block.clear();
            }
        }
        self.put(&block).await?;
        block.clear();

        let central_size = self.written - central_offset;
        debug_assert_eq!(central_size, self.layout.central_size);
        let entries = records.len() as u64;

        if self.layout.needs_zip64_end() {
            let eocd64_offset = self.written;
            put_u32(&mut block, SIG_EOCD64);
            put_u64(&mut block, 44);
            put_u16(&mut block, MADE_BY_UNIX | VERSION_ZIP64);
            put_u16(&mut block, VERSION_ZIP64);
            put_u32(&mut block, 0);
            put_u32(&mut block, 0);
            put_u64(&mut block, entries);
            put_u64(&mut block, entries);
            put_u64(&mut block, central_size);
            put_u64(&mut block, central_offset);
            put_u32(&mut block, SIG_EOCD64_LOCATOR);
            put_u32(&mut block, 0);
            put_u64(&mut block, eocd64_offset);
            put_u32(&mut block, 1);
        }
        put_u32(&mut block, SIG_EOCD);
        put_u16(&mut block, 0);
        put_u16(&mut block, 0);
        let entries16 = entries.min(U16_MAX) as u16;
        put_u16(&mut block, entries16);
        put_u16(&mut block, entries16);
        put_u32(&mut block, central_size.min(U32_MAX) as u32);
        put_u32(&mut block, central_offset.min(U32_MAX) as u32);
        put_u16(&mut block, 0);
        self.put(&block).await?;
        self.out.flush().await?;
        debug_assert_eq!(self.written, self.layout.total());
        Ok(self.out)
    }
}

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Extended timestamp extra field (0x5455) with the modification time.
fn put_extra_time(v: &mut Vec<u8>, unix_time: u32) {
    put_u16(v, 0x5455);
    put_u16(v, 5);
    v.push(1); // flags: mtime present
    put_u32(v, unix_time);
}

/// Returns `(dos time, dos date, unix seconds)`. DOS timestamps are in UTC,
/// clamped to the representable range 1980–2107.
fn timestamps(modified: Option<SystemTime>) -> (u16, u16, u32) {
    let secs = modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(315_532_800); // 1980-01-01
    let unix = u32::try_from(secs).unwrap_or(u32::MAX);
    let secs = secs.clamp(315_532_800, 4_354_819_199); // .. 2107-12-31 23:59:59

    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let time =
        ((rem / 3600) as u16) << 11 | ((rem % 3600 / 60) as u16) << 5 | (rem % 60 / 2) as u16;
    let date = ((year - 1980) as u16) << 9 | (month as u16) << 5 | day as u16;
    (time, date, unix)
}

/// Days since 1970-01-01 to `(year, month, day)` (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_timestamps() {
        // 2026-12-27 13:37:42 UTC
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_798_378_662);
        let (time, date, unix) = timestamps(Some(t));
        assert_eq!(unix, 1_798_378_662);
        assert_eq!((date >> 9) + 1980, 2026);
        assert_eq!((date >> 5) & 0xf, 12);
        assert_eq!(date & 0x1f, 27);
        assert_eq!(time >> 11, 13);
        assert_eq!((time >> 5) & 0x3f, 37);
        assert_eq!((time & 0x1f) * 2, 42);
        // Out of range values are clamped instead of wrapping.
        let (_, date, _) = timestamps(Some(UNIX_EPOCH));
        assert_eq!(
            ((date >> 9) + 1980, (date >> 5) & 0xf, date & 0x1f),
            (1980, 1, 1)
        );
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn rejects_bad_names() {
        for bad in ["", "/a", "a/", "a//b", "../a", "a/./b", "a\\b", "a\0b"] {
            assert!(validate_name(bad, false).is_err(), "{bad:?}");
        }
        assert!(validate_name(&"a".repeat(70_000), false).is_err());
        assert_eq!(validate_name("a/b", true).unwrap(), 4);
    }
}
