use std::fs;
use std::os::unix::fs::symlink;

use fileport_core::{WalkLimits, walk};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

/// Layout:
/// ```text
/// outside/secret.txt
/// root/a.txt
/// root/.hidden
/// root/sub/b.txt
/// root/sub/deep/c.txt
/// root/link-in      -> sub
/// root/link-out     -> ../outside
/// root/link-file    -> ../outside/secret.txt
/// root/link-abs     -> /etc
/// ```
fn fixture() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(root.join("sub/deep")).unwrap();
    fs::create_dir_all(tmp.path().join("outside")).unwrap();
    fs::write(tmp.path().join("outside/secret.txt"), "secret").unwrap();
    fs::write(root.join("a.txt"), "hello world").unwrap();
    fs::write(root.join(".hidden"), "x").unwrap();
    fs::write(root.join("sub/b.txt"), "bb").unwrap();
    fs::write(root.join("sub/deep/c.txt"), "ccc").unwrap();
    symlink("sub", root.join("link-in")).unwrap();
    symlink("../outside", root.join("link-out")).unwrap();
    symlink("../outside/secret.txt", root.join("link-file")).unwrap();
    symlink("/etc", root.join("link-abs")).unwrap();
    tmp
}

fn provider(
    tmp: &TempDir,
    follow_symlinks: bool,
    show_hidden: bool,
    writable: bool,
) -> LocalProvider {
    LocalProvider::open(
        LocalOptions {
            root: tmp.path().join("root"),
            follow_symlinks,
            show_hidden,
            max_list_entries: 1000,
        },
        writable,
    )
    .unwrap()
}

fn p(s: &str) -> VPath {
    VPath::parse(s).unwrap()
}

async fn names(provider: &LocalProvider, path: &str) -> Vec<String> {
    let mut names: Vec<_> = provider
        .list(&p(path))
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    names
}

async fn read_all(
    provider: &LocalProvider,
    path: &str,
    offset: u64,
) -> Result<String, StorageError> {
    let mut r = provider.open_read(&p(path), offset).await?;
    let mut s = String::new();
    r.reader.read_to_string(&mut s).await.unwrap();
    Ok(s)
}

#[tokio::test]
async fn lists_and_reads() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, false);
    assert_eq!(names(&fs, "").await, ["a.txt", "sub"]);
    assert_eq!(names(&fs, "sub").await, ["b.txt", "deep"]);
    let e = fs.stat(&p("a.txt")).await.unwrap();
    assert_eq!(
        (e.name.as_str(), e.kind, e.size),
        ("a.txt", EntryKind::File, 11)
    );
    assert!(fs.stat(&p("")).await.unwrap().is_dir());
    assert_eq!(read_all(&fs, "a.txt", 0).await.unwrap(), "hello world");
    assert_eq!(read_all(&fs, "a.txt", 6).await.unwrap(), "world");
    assert!(matches!(
        fs.stat(&p("nope")).await,
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        fs.list(&p("a.txt")).await,
        Err(StorageError::NotADirectory)
    ));
    assert!(matches!(
        fs.open_read(&p("sub"), 0).await,
        Err(StorageError::NotAFile)
    ));
}

#[tokio::test]
async fn hidden_files_follow_policy() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, false);
    assert!(matches!(
        fs.stat(&p(".hidden")).await,
        Err(StorageError::NotFound)
    ));
    assert!(read_all(&fs, ".hidden", 0).await.is_err());

    let fs = provider(&tmp, false, true, false);
    assert_eq!(names(&fs, "").await, [".hidden", "a.txt", "sub"]);
    assert_eq!(read_all(&fs, ".hidden", 0).await.unwrap(), "x");
}

#[tokio::test]
async fn symlinks_are_ignored_by_default() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, false);
    for path in [
        "link-in",
        "link-in/b.txt",
        "link-out",
        "link-out/secret.txt",
        "link-file",
        "link-abs",
        "link-abs/passwd",
    ] {
        assert!(
            matches!(fs.stat(&p(path)).await, Err(StorageError::NotFound)),
            "{path} must not resolve"
        );
        assert!(fs.open_read(&p(path), 0).await.is_err());
        assert!(fs.list(&p(path)).await.is_err());
    }
}

#[tokio::test]
async fn symlinks_never_escape_the_root() {
    let tmp = fixture();
    let fs = provider(&tmp, true, false, false);
    // Links staying inside the root work when following is enabled ...
    assert_eq!(names(&fs, "").await, ["a.txt", "link-in", "sub"]);
    assert_eq!(read_all(&fs, "link-in/b.txt", 0).await.unwrap(), "bb");
    // ... links leading outside never do.
    for path in [
        "link-out",
        "link-out/secret.txt",
        "link-file",
        "link-abs",
        "link-abs/passwd",
        "link-abs/hostname",
    ] {
        assert!(fs.stat(&p(path)).await.is_err(), "{path} must not resolve");
        assert!(
            fs.open_read(&p(path), 0).await.is_err(),
            "{path} must not open"
        );
        assert!(fs.list(&p(path)).await.is_err(), "{path} must not list");
    }
}

#[tokio::test]
async fn special_files_are_not_exposed() {
    let tmp = fixture();
    let fifo = tmp.path().join("root/fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let fs = provider(&tmp, true, true, false);
    assert!(!names(&fs, "").await.contains(&"fifo".to_owned()));
    assert!(fs.stat(&p("fifo")).await.is_err());
    // Must fail immediately instead of blocking on the FIFO.
    assert!(fs.open_read(&p("fifo"), 0).await.is_err());
}

#[tokio::test]
async fn walk_is_sorted_and_limited() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, false);
    let limits = WalkLimits {
        max_entries: 100,
        max_total_bytes: 1000,
        max_depth: 10,
    };
    let all: Vec<_> = walk(&fs, &VPath::root(), limits)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path.to_string())
        .collect();
    assert_eq!(
        all,
        ["a.txt", "sub", "sub/b.txt", "sub/deep", "sub/deep/c.txt"]
    );

    let sub: Vec<_> = walk(&fs, &p("sub"), limits)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path.to_string())
        .collect();
    assert_eq!(sub, ["b.txt", "deep", "deep/c.txt"]);

    for limits in [
        WalkLimits {
            max_entries: 3,
            ..limits
        },
        WalkLimits {
            max_total_bytes: 12,
            ..limits
        },
        WalkLimits {
            max_depth: 1,
            ..limits
        },
    ] {
        assert!(matches!(
            walk(&fs, &VPath::root(), limits).await,
            Err(StorageError::LimitExceeded(_))
        ));
    }
}

#[tokio::test]
async fn read_only_mounts_reject_uploads() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, false);
    let name = FileName::parse("new.txt").unwrap();
    assert!(matches!(
        fs.create(&p("sub"), &name).await,
        Err(StorageError::ReadOnly)
    ));
}

#[tokio::test]
async fn uploads_never_overwrite() {
    let tmp = fixture();
    let fs = provider(&tmp, false, false, true);
    let sub = tmp.path().join("root/sub");

    let mut w = fs
        .create(&p("sub"), &FileName::parse("b.txt").unwrap())
        .await
        .unwrap();
    w.write_all(b"new content").await.unwrap();
    // While in progress the upload is invisible.
    assert_eq!(names(&fs, "sub").await, ["b.txt", "deep"]);
    assert_eq!(w.commit().await.unwrap(), "b (1).txt");
    assert_eq!(fs::read_to_string(sub.join("b.txt")).unwrap(), "bb");
    assert_eq!(
        fs::read_to_string(sub.join("b (1).txt")).unwrap(),
        "new content"
    );

    let mut w = fs
        .create(&p("sub"), &FileName::parse("b.txt").unwrap())
        .await
        .unwrap();
    w.write_all(b"third").await.unwrap();
    assert_eq!(w.commit().await.unwrap(), "b (2).txt");

    let mut w = fs
        .create(&p("sub"), &FileName::parse("fresh.bin").unwrap())
        .await
        .unwrap();
    w.write_all(b"1234").await.unwrap();
    assert_eq!(w.commit().await.unwrap(), "fresh.bin");
    assert_eq!(
        names(&fs, "sub").await,
        ["b (1).txt", "b (2).txt", "b.txt", "deep", "fresh.bin"]
    );
}

#[tokio::test]
async fn aborted_uploads_leave_nothing_behind() {
    let tmp = fixture();
    let fs = provider(&tmp, false, true, true);
    let sub = tmp.path().join("root/sub");
    let count = || fs::read_dir(&sub).unwrap().count();
    let before = count();

    let mut w = fs
        .create(&p("sub"), &FileName::parse("x.txt").unwrap())
        .await
        .unwrap();
    w.write_all(b"data").await.unwrap();
    assert_eq!(count(), before + 1);
    w.abort().await;
    assert_eq!(count(), before);

    let mut w = fs
        .create(&p("sub"), &FileName::parse("y.txt").unwrap())
        .await
        .unwrap();
    w.write_all(b"data").await.unwrap();
    drop(w);
    assert_eq!(count(), before);

    // Uploads into symlinked or missing directories are refused.
    assert!(
        fs.create(&p("link-out"), &FileName::parse("z").unwrap())
            .await
            .is_err()
    );
    assert!(
        fs.create(&p("missing"), &FileName::parse("z").unwrap())
            .await
            .is_err()
    );
    assert!(fs::read_dir(tmp.path().join("outside")).unwrap().count() == 1);
}

#[test]
fn factory_validates_options() {
    let tmp = fixture();
    let spec = |options: &str| MountSpec {
        name: "m".into(),
        kind: "local".into(),
        writable: false,
        options: options.parse::<toml::Table>().unwrap(),
    };
    let root = tmp.path().join("root");
    assert!(
        LocalFactory
            .build(&spec(&format!("root = {:?}", root.to_str().unwrap())))
            .is_ok()
    );
    assert!(
        LocalFactory
            .build(&spec("root = \"relative/path\""))
            .is_err()
    );
    assert!(
        LocalFactory
            .build(&spec("root = \"/does/not/exist\""))
            .is_err()
    );
    assert!(LocalFactory.build(&spec("rooot = \"/tmp\"")).is_err());
    assert!(LocalFactory.build(&spec("")).is_err());
}
