use crate::path::VPath;
use crate::provider::{Entry, StorageError, StorageProvider};

/// Upper bounds for a recursive directory walk. A walk that exceeds any of
/// them fails with [`StorageError::LimitExceeded`] instead of returning a
/// partial result.
#[derive(Debug, Clone, Copy)]
pub struct WalkLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_depth: usize,
}

impl WalkLimits {
    /// The [`StorageError::LimitExceeded`] reason for a tree whose files
    /// are larger in total than `max_total_bytes`.
    pub const TOO_LARGE: &'static str = "total size too large";
}

/// An entry found by [`walk`]; `path` is relative to the walk root.
#[derive(Debug, Clone)]
pub struct WalkEntry {
    pub path: VPath,
    pub entry: Entry,
}

/// Recursively lists everything below `root` (which must be a directory).
///
/// The result is ordered so that every directory precedes its contents and
/// siblings are sorted by name, which makes archives reproducible.
pub async fn walk(
    provider: &dyn StorageProvider,
    root: &VPath,
    limits: WalkLimits,
) -> Result<Vec<WalkEntry>, StorageError> {
    let mut out = Vec::new();
    let mut total: u64 = 0;
    // Explicit stack of (relative path, depth); children are pushed in
    // reverse order so that popping yields them sorted.
    let mut stack: Vec<(VPath, usize)> = vec![(VPath::root(), 0)];

    while let Some((rel, depth)) = stack.pop() {
        let abs = root.join(&rel)?;
        let mut children = provider.list(&abs).await?;
        children.sort_by(|a, b| a.name.cmp(&b.name));

        let mut dirs = Vec::new();
        for child in children {
            let Ok(child_rel) = rel.join_name(&child.name) else {
                // Too long to be addressable; leave it out.
                continue;
            };
            if out.len() >= limits.max_entries {
                return Err(StorageError::LimitExceeded("too many entries"));
            }
            if child.is_dir() {
                if depth + 1 > limits.max_depth {
                    return Err(StorageError::LimitExceeded("directory tree too deep"));
                }
                dirs.push(child_rel.clone());
            } else {
                total = total.saturating_add(child.size);
                if total > limits.max_total_bytes {
                    return Err(StorageError::LimitExceeded(WalkLimits::TOO_LARGE));
                }
            }
            out.push(WalkEntry {
                path: child_rel,
                entry: child,
            });
        }
        for d in dirs.into_iter().rev() {
            stack.push((d, depth + 1));
        }
    }

    // Depth-first order with parents before children.
    out.sort_by(|a, b| a.path.components().cmp(b.path.components()));
    Ok(out)
}
