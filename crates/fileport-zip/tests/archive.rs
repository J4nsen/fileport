//! End-to-end tests: archives are checked with an independent reader (the
//! `zip` crate) and, where installed, with common command line tools.

use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use fileport_zip::{Member, Resume, ZipError, ZipWriter, archive_layout, archive_size};
use tokio::io::{AsyncReadExt, AsyncWrite};

struct Item {
    name: &'static str,
    data: Option<Vec<u8>>,
}

fn file(name: &'static str, data: impl Into<Vec<u8>>) -> Item {
    Item {
        name,
        data: Some(data.into()),
    }
}

fn dir(name: &'static str) -> Item {
    Item { name, data: None }
}

fn members(items: &[Item]) -> Vec<Member<'_>> {
    items
        .iter()
        .map(|i| Member {
            name: i.name,
            is_dir: i.data.is_none(),
            size: i.data.as_ref().map_or(0, |d| d.len() as u64),
        })
        .collect()
}

async fn build(items: &[Item]) -> Vec<u8> {
    let mtime = Some(UNIX_EPOCH + Duration::from_secs(MTIME));
    let mut zip = ZipWriter::new(Vec::new());
    for item in items {
        match &item.data {
            None => zip.add_dir(item.name, mtime).await.unwrap(),
            Some(data) => {
                zip.add_file(item.name, data.len() as u64, mtime, data.as_slice())
                    .await
                    .unwrap();
            }
        }
    }
    zip.finish().await.unwrap()
}

const MTIME: u64 = 1_798_378_662;

fn crc32(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Builds the part of the archive from `start` on, reading only the file
/// data at or after that position.
async fn build_from(items: &[Item], start: u64) -> Vec<u8> {
    let mtime = Some(UNIX_EPOCH + Duration::from_secs(MTIME));
    let mut zip = ZipWriter::resume(Vec::new(), start);
    let mut late = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let Some(data) = &item.data else {
            zip.add_dir(item.name, mtime).await.unwrap();
            continue;
        };
        let size = data.len() as u64;
        match zip.plan_file(item.name, size).unwrap() {
            Resume::Skip => {
                // Checksums may be known right away or only before `finish`.
                if i.is_multiple_of(2) {
                    zip.skip_file(item.name, size, mtime, Some(crc32(data)))
                        .unwrap();
                } else {
                    let member = zip.skip_file(item.name, size, mtime, None).unwrap();
                    late.push((member, crc32(data)));
                }
            }
            Resume::From(0) => {
                let crc = zip
                    .add_file(item.name, size, mtime, data.as_slice())
                    .await
                    .unwrap();
                assert_eq!(crc, crc32(data));
            }
            Resume::From(offset) => {
                assert!(offset <= size);
                let (head, tail) = data.split_at(offset as usize);
                // Either the checksum of the whole file is known, or it is
                // derived from that of the part that is not read.
                if start.is_multiple_of(2) {
                    zip.add_file_tail(item.name, size, mtime, offset, tail, crc32(data))
                        .await
                        .unwrap();
                } else {
                    let prefix = crc32(head);
                    let crc = zip
                        .add_file_tail_hashed(item.name, size, mtime, offset, tail, async move {
                            Ok(prefix)
                        })
                        .await
                        .unwrap();
                    assert_eq!(crc, crc32(data));
                }
            }
        }
    }
    for (member, crc) in late {
        zip.set_crc(member, crc);
    }
    zip.finish().await.unwrap()
}

fn tmp_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Runs external archive testers on `path`; tools that are not installed are
/// skipped. Returns how many tools ran.
fn check_with_tools(path: &Path) -> usize {
    let tools: [(&str, &[&str]); 4] = [
        ("unzip", &["-tq"]),
        ("bsdtar", &["-tf"]),
        ("7z", &["t", "-bso0"]),
        ("python3", &["-m", "zipfile", "-t"]),
    ];
    let mut ran = 0;
    for (tool, args) in tools {
        match Command::new(tool).args(args).arg(path).output() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => panic!("{tool}: {e}"),
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "{tool} rejected the archive:\n{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                ran += 1;
            }
        }
    }
    ran
}

#[tokio::test]
async fn roundtrip_and_exact_size() {
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 255) as u8).collect();
    let items = [
        file("readme.txt", "hello"),
        dir("docs"),
        file("docs/empty", ""),
        file("docs/Übersicht – 2026 (final).pdf", big.clone()),
        dir("docs/leer"),
        file("docs/日本語/ファイル.txt", "こんにちは"),
        file("a b/c d.bin", vec![0u8; 70_000]),
    ];
    let bytes = build(&items).await;
    assert_eq!(bytes.len() as u64, archive_size(members(&items)).unwrap());

    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), items.len());
    for (i, item) in items.iter().enumerate() {
        let mut entry = archive.by_index(i).unwrap();
        match &item.data {
            None => {
                assert!(entry.is_dir());
                assert_eq!(entry.name().unwrap(), format!("{}/", item.name));
            }
            Some(data) => {
                assert_eq!(entry.name().unwrap(), item.name);
                assert_eq!(entry.size(), data.len() as u64);
                let mut got = Vec::new();
                // Reading to the end verifies the CRC.
                entry.read_to_end(&mut got).unwrap();
                assert_eq!(&got, data, "{}", item.name);
            }
        }
    }

    let path = tmp_path("roundtrip.zip");
    std::fs::write(&path, &bytes).unwrap();
    check_with_tools(&path);
}

#[tokio::test]
async fn empty_archive_is_valid() {
    let bytes = build(&[]).await;
    assert_eq!(bytes.len(), 22);
    assert_eq!(archive_size([]).unwrap(), 22);
    assert_eq!(zip::ZipArchive::new(Cursor::new(&bytes)).unwrap().len(), 0);
}

#[tokio::test]
async fn short_source_is_an_error_and_surplus_is_cut() {
    let mut zip = ZipWriter::new(Vec::new());
    let err = zip
        .add_file("short.bin", 10, None, &b"12345"[..])
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ZipError::SourceTruncated {
            expected: 10,
            actual: 5,
            ..
        }
    ));

    // A file that grew after it was measured is cut at the announced size.
    let mut zip = ZipWriter::new(Vec::new());
    zip.add_file("grown.bin", 4, None, &b"123456789"[..])
        .await
        .unwrap();
    let bytes = zip.finish().await.unwrap();
    let m = [Member {
        name: "grown.bin",
        is_dir: false,
        size: 4,
    }];
    assert_eq!(bytes.len() as u64, archive_size(m).unwrap());
    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    let mut got = String::new();
    archive
        .by_index(0)
        .unwrap()
        .read_to_string(&mut got)
        .unwrap();
    assert_eq!(got, "1234");
}

#[tokio::test]
async fn many_entries_need_zip64_end_record() {
    let names: Vec<String> = (0..70_000)
        .map(|i| format!("d{}/f{i}.txt", i % 100))
        .collect();
    let mut zip = ZipWriter::new(Vec::new());
    for name in &names {
        zip.add_file(name, 1, None, &b"x"[..]).await.unwrap();
    }
    let bytes = zip.finish().await.unwrap();
    let expected = archive_size(names.iter().map(|n| Member {
        name: n,
        is_dir: false,
        size: 1,
    }))
    .unwrap();
    assert_eq!(bytes.len() as u64, expected);

    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(archive.len(), 70_000);
    assert_eq!(
        archive.by_index(69_999).unwrap().name().unwrap(),
        names[69_999]
    );

    let path = tmp_path("many.zip");
    std::fs::write(&path, &bytes).unwrap();
    check_with_tools(&path);
}

/// Writes to a file but turns long runs of zeros into holes, so that
/// multi-gigabyte test archives do not occupy disk space.
struct SparseFile {
    file: File,
    len: u64,
}

impl AsyncWrite for SparseFile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = if buf.len() >= 4096 && buf.iter().all(|&b| b == 0) {
            self.file
                .seek(SeekFrom::Current(buf.len() as i64))
                .map(|_| ())
        } else {
            self.file.write_all(buf)
        };
        self.len += buf.len() as u64;
        Poll::Ready(result.map(|()| buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let len = self.len;
        Poll::Ready(self.file.set_len(len))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// A resumed archive is byte for byte the tail of the complete one, wherever
/// the cut falls: inside a header, inside file data, inside a descriptor or
/// inside the central directory.
#[tokio::test]
async fn resuming_yields_the_exact_tail() {
    let items = [
        file("a.txt", "hello world"),
        dir("docs"),
        file("docs/empty", ""),
        file("docs/Übersicht.pdf", (0..200u8).collect::<Vec<u8>>()),
        dir("docs/leer"),
        file("z/last.bin", vec![7u8; 33]),
    ];
    let full = build(&items).await;
    let layout = archive_layout(members(&items)).unwrap();
    assert_eq!(layout.size, full.len() as u64);
    // The central directory starts with the signature of its first record.
    let central = layout.central_directory as usize;
    assert_eq!(full[central..central + 4], [b'P', b'K', 1, 2]);
    assert!(!full[..central].windows(4).any(|w| w == [b'P', b'K', 1, 2]));
    for start in 0..=full.len() + 2 {
        let tail = build_from(&items, start as u64).await;
        let expected = &full[start.min(full.len())..];
        assert!(tail == expected, "resumed at {start} of {}", full.len());
    }

    // The same with data larger than the copy buffer.
    let big: Vec<u8> = (0..700_000u32).map(|i| (i * 31 + i / 251) as u8).collect();
    let items = [
        file("one.bin", big.clone()),
        file("two.bin", big[..300_001].to_vec()),
        file("three.txt", "end"),
    ];
    let full = build(&items).await;
    let len = full.len();
    for start in [
        1,
        37,
        131_072,
        131_073,
        699_999,
        700_038,
        700_100,
        900_000,
        len - 23,
        len - 1,
    ] {
        let tail = build_from(&items, start as u64).await;
        assert!(tail == full[start..], "resumed at {start} of {len}");
    }
}

#[tokio::test]
async fn resuming_needs_every_checksum() {
    let mtime = Some(UNIX_EPOCH + Duration::from_secs(MTIME));
    let full = build(&[file("a.txt", "hello"), file("b.txt", "world")]).await;

    // A skipped member without checksum cannot be finished.
    let mut zip = ZipWriter::resume(Vec::new(), full.len() as u64 - 10);
    zip.skip_file("a.txt", 5, mtime, None).unwrap();
    zip.skip_file("b.txt", 5, mtime, Some(crc32(b"world")))
        .unwrap();
    match zip.finish().await {
        Err(ZipError::MissingCrc(name)) => assert_eq!(name, "a.txt"),
        other => panic!("unexpected: {:?}", other.map(|v| v.len())),
    }

    // Members at or after the resume position cannot be skipped.
    let mut zip = ZipWriter::resume(Vec::new(), 40);
    assert_eq!(zip.plan_file("a.txt", 5).unwrap(), Resume::From(0));
    assert!(matches!(
        zip.skip_file("a.txt", 5, mtime, Some(0)),
        Err(ZipError::NotSkippable(_))
    ));

    // A source that ends early is an error for a resumed member, too.
    let mut zip = ZipWriter::resume(Vec::new(), 46);
    assert_eq!(zip.plan_file("a.txt", 5).unwrap(), Resume::From(2));
    let err = zip
        .add_file_tail("a.txt", 5, mtime, 2, &b"l"[..], 0)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ZipError::SourceTruncated {
            expected: 5,
            actual: 3,
            ..
        }
    ));
}

/// Members and offsets beyond 4 GiB. Slow in debug builds, run with
/// `cargo test --release -p fileport-zip -- --ignored`.
#[tokio::test]
#[ignore = "writes a 9 GiB (sparse) archive"]
async fn zip64_members_and_offsets() {
    const HUGE: u64 = (1 << 32) + 12_345;
    const NEARLY: u64 = (1 << 32) - 2;
    let items = [
        Member {
            name: "first.txt",
            is_dir: false,
            size: 5,
        },
        Member {
            name: "huge.bin",
            is_dir: false,
            size: HUGE,
        },
        Member {
            name: "after/huge.txt",
            is_dir: false,
            size: 5,
        },
        Member {
            name: "nearly.bin",
            is_dir: false,
            size: NEARLY,
        },
        Member {
            name: "tail",
            is_dir: true,
            size: 0,
        },
        Member {
            name: "tail/last.txt",
            is_dir: false,
            size: 5,
        },
    ];
    let path = tmp_path("zip64.zip");
    let out = SparseFile {
        file: File::create(&path).unwrap(),
        len: 0,
    };
    let mut zip = ZipWriter::new(out);
    // CRC-32 of every file and the archive position after each member.
    let mut crcs = Vec::new();
    let mut ends = Vec::new();
    for m in &items {
        let crc = if m.is_dir {
            zip.add_dir(m.name, None).await.unwrap();
            0
        } else if m.size == 5 {
            zip.add_file(m.name, 5, None, &b"hello"[..]).await.unwrap()
        } else {
            zip.add_file(m.name, m.size, None, tokio::io::repeat(0).take(m.size))
                .await
                .unwrap()
        };
        crcs.push(crc);
        ends.push(zip.bytes_written());
    }
    let written = zip.bytes_written();
    drop(zip.finish().await.unwrap());

    let expected = archive_size(items).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), expected);
    assert!(written < expected);

    let mut archive = zip::ZipArchive::new(File::open(&path).unwrap()).unwrap();
    assert_eq!(archive.len(), items.len());
    assert_eq!(archive.by_name("huge.bin").unwrap().size(), HUGE);
    assert_eq!(archive.by_name("nearly.bin").unwrap().size(), NEARLY);
    for name in ["first.txt", "after/huge.txt", "tail/last.txt"] {
        let mut got = String::new();
        archive
            .by_name(name)
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "hello", "{name}");
    }
    // Full CRC verification of everything by external tools.
    assert!(
        check_with_tools(&path) > 0,
        "no external zip tool installed"
    );

    // Resuming beyond 4 GiB: inside the data of "nearly.bin" (100 bytes
    // before its end, the descriptor being 24 bytes), inside its descriptor,
    // and inside the central directory.
    let nearly_end = ends[3];
    for start in [nearly_end - 24 - 100, nearly_end - 7, expected - 150] {
        let mut zip = ZipWriter::resume(Vec::new(), start);
        for (m, crc) in items.iter().zip(&crcs) {
            if m.is_dir {
                zip.add_dir(m.name, None).await.unwrap();
                continue;
            }
            match zip.plan_file(m.name, m.size).unwrap() {
                Resume::Skip => {
                    zip.skip_file(m.name, m.size, None, Some(*crc)).unwrap();
                }
                Resume::From(0) => {
                    assert_eq!(m.size, 5, "{}", m.name);
                    zip.add_file(m.name, 5, None, &b"hello"[..]).await.unwrap();
                }
                Resume::From(offset) => {
                    assert_eq!(m.name, "nearly.bin");
                    zip.add_file_tail(
                        m.name,
                        m.size,
                        None,
                        offset,
                        tokio::io::repeat(0).take(m.size - offset),
                        *crc,
                    )
                    .await
                    .unwrap();
                }
            }
        }
        let tail = zip.finish().await.unwrap();
        let mut file = File::open(&path).unwrap();
        file.seek(SeekFrom::Start(start)).unwrap();
        let mut on_disk = Vec::new();
        file.read_to_end(&mut on_disk).unwrap();
        assert!(tail == on_disk, "resumed at {start} of {expected}");
    }
    std::fs::remove_file(&path).unwrap();
}
