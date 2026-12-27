//! End-to-end tests: archives are checked with an independent reader (the
//! `zip` crate) and, where installed, with common command line tools.

use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use fileport_zip::{Member, ZipError, ZipWriter, archive_size};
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
    let mtime = Some(UNIX_EPOCH + Duration::from_secs(1_798_378_662));
    let mut zip = ZipWriter::new(Vec::new());
    for item in items {
        match &item.data {
            None => zip.add_dir(item.name, mtime).await.unwrap(),
            Some(data) => zip
                .add_file(item.name, data.len() as u64, mtime, data.as_slice())
                .await
                .unwrap(),
        }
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
    for m in &items {
        if m.is_dir {
            zip.add_dir(m.name, None).await.unwrap();
        } else if m.size == 5 {
            zip.add_file(m.name, 5, None, &b"hello"[..]).await.unwrap();
        } else {
            zip.add_file(m.name, m.size, None, tokio::io::repeat(0).take(m.size))
                .await
                .unwrap();
        }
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
    std::fs::remove_file(&path).unwrap();
}
