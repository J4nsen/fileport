use std::fmt;

/// Maximum length of a whole virtual path in bytes.
pub const MAX_PATH_LEN: usize = 4096;
/// Maximum length of a single path component in bytes.
pub const MAX_COMPONENT_LEN: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path is too long")]
    TooLong,
    #[error("path contains an empty component")]
    EmptyComponent,
    #[error("path contains a relative component ('.' or '..')")]
    RelativeComponent,
    #[error("path contains a forbidden character")]
    ForbiddenCharacter,
    #[error("file name is not allowed")]
    ForbiddenName,
}

fn check_component(c: &str) -> Result<(), PathError> {
    if c.is_empty() {
        return Err(PathError::EmptyComponent);
    }
    if c == "." || c == ".." {
        return Err(PathError::RelativeComponent);
    }
    if c.len() > MAX_COMPONENT_LEN {
        return Err(PathError::TooLong);
    }
    if c.chars()
        .any(|ch| ch == '/' || ch == '\0' || ch.is_control())
    {
        return Err(PathError::ForbiddenCharacter);
    }
    Ok(())
}

/// A validated, normalised path relative to the root of a mount.
///
/// Invariants: components are separated by a single `/`, there is no leading
/// or trailing slash, no component is empty, `.` or `..`, and no component
/// contains control characters. The empty string denotes the mount root.
///
/// A `VPath` can only be obtained through [`VPath::parse`] (or by joining
/// already validated parts), so storage providers never see raw user input.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct VPath(String);

impl VPath {
    /// The mount root.
    pub fn root() -> Self {
        VPath(String::new())
    }

    /// Parses user input. A single leading and a single trailing slash are
    /// tolerated; everything else has to be exact.
    pub fn parse(input: &str) -> Result<Self, PathError> {
        if input.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong);
        }
        let s = input.strip_prefix('/').unwrap_or(input);
        let s = s.strip_suffix('/').unwrap_or(s);
        if s.is_empty() {
            return Ok(VPath::root());
        }
        for c in s.split('/') {
            check_component(c)?;
        }
        Ok(VPath(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|c| !c.is_empty())
    }

    pub fn depth(&self) -> usize {
        self.components().count()
    }

    /// The last component, `None` for the root.
    pub fn file_name(&self) -> Option<&str> {
        self.0.rsplit('/').next().filter(|c| !c.is_empty())
    }

    /// The parent path, `None` for the root.
    pub fn parent(&self) -> Option<VPath> {
        if self.is_root() {
            return None;
        }
        Some(match self.0.rfind('/') {
            Some(i) => VPath(self.0[..i].to_owned()),
            None => VPath::root(),
        })
    }

    /// Appends a single component. Fails if the component is invalid or the
    /// result would be too long.
    pub fn join_name(&self, name: &str) -> Result<VPath, PathError> {
        check_component(name)?;
        let joined = if self.is_root() {
            name.to_owned()
        } else {
            format!("{}/{}", self.0, name)
        };
        if joined.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong);
        }
        Ok(VPath(joined))
    }

    /// Appends another validated path.
    pub fn join(&self, other: &VPath) -> Result<VPath, PathError> {
        if other.is_root() {
            return Ok(self.clone());
        }
        if self.is_root() {
            return Ok(other.clone());
        }
        let joined = format!("{}/{}", self.0, other.0);
        if joined.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong);
        }
        Ok(VPath(joined))
    }

    /// True if any component starts with a dot.
    pub fn has_hidden_component(&self) -> bool {
        self.components().any(|c| c.starts_with('.'))
    }
}

impl fmt::Display for VPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated single file name, as used for uploads.
///
/// Stricter than a [`VPath`] component: no path separators of any platform,
/// no leading dot, no leading/trailing whitespace, no characters that are
/// troublesome on common filesystems, and no reserved Windows device names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileName(String);

impl FileName {
    pub fn parse(input: &str) -> Result<Self, PathError> {
        check_component(input)?;
        if input.starts_with('.') || input.ends_with('.') {
            return Err(PathError::ForbiddenName);
        }
        if input != input.trim() {
            return Err(PathError::ForbiddenName);
        }
        if input
            .chars()
            .any(|ch| matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err(PathError::ForbiddenCharacter);
        }
        // Bidi overrides and similar format characters can disguise extensions.
        if input.chars().any(|ch| {
            matches!(ch, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        }) {
            return Err(PathError::ForbiddenCharacter);
        }
        let stem = input.split('.').next().unwrap_or("").to_ascii_uppercase();
        const RESERVED: &[&str] = &[
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ];
        if RESERVED.contains(&stem.as_str()) {
            return Err(PathError::ForbiddenName);
        }
        Ok(FileName(input.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Splits into `(stem, extension-with-dot)`; the extension is empty if
    /// there is none.
    pub fn split_extension(&self) -> (&str, &str) {
        match self.0.rfind('.') {
            Some(i) if i > 0 => (&self.0[..i], &self.0[i..]),
            _ => (&self.0, ""),
        }
    }

    /// Returns a variant `stem (n).ext`, used to resolve name collisions.
    pub fn with_counter(&self, n: u32) -> Result<FileName, PathError> {
        let (stem, ext) = self.split_extension();
        FileName::parse(&format!("{stem} ({n}){ext}"))
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_normal_paths() {
        assert!(VPath::parse("").unwrap().is_root());
        assert!(VPath::parse("/").unwrap().is_root());
        assert_eq!(VPath::parse("/a/b/").unwrap().as_str(), "a/b");
        assert_eq!(
            VPath::parse("a/ b c/ü.txt").unwrap().as_str(),
            "a/ b c/ü.txt"
        );
        assert_eq!(VPath::parse("a\\b").unwrap().depth(), 1);
    }

    #[test]
    fn rejects_traversal_and_garbage() {
        for bad in [
            "..",
            "../etc/passwd",
            "a/../b",
            "a/./b",
            "a//b",
            "//a",
            "a//",
            "a/\0/b",
            "a/b\n",
            "a/\u{7f}",
        ] {
            assert!(VPath::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        assert_eq!(VPath::parse(&"a/".repeat(3000)), Err(PathError::TooLong));
        assert_eq!(VPath::parse(&"a".repeat(256)), Err(PathError::TooLong));
    }

    #[test]
    fn parent_and_join() {
        let p = VPath::parse("a/b/c").unwrap();
        assert_eq!(p.file_name(), Some("c"));
        assert_eq!(p.parent().unwrap().as_str(), "a/b");
        assert_eq!(VPath::parse("a").unwrap().parent().unwrap(), VPath::root());
        assert_eq!(VPath::root().parent(), None);
        assert_eq!(VPath::root().join_name("x").unwrap().as_str(), "x");
        assert_eq!(p.join_name("x").unwrap().as_str(), "a/b/c/x");
        assert!(p.join_name("..").is_err());
        assert!(p.join_name("x/y").is_err());
        assert_eq!(
            p.join(&VPath::parse("d/e").unwrap()).unwrap().as_str(),
            "a/b/c/d/e"
        );
        assert!(VPath::parse(".git/config").unwrap().has_hidden_component());
    }

    #[test]
    fn file_names() {
        assert!(FileName::parse("report 2026.pdf").is_ok());
        assert!(FileName::parse("Übersicht.tar.gz").is_ok());
        for bad in [
            "",
            ".",
            "..",
            ".htaccess",
            "a/b",
            "a\\b",
            "a:b",
            " a",
            "a ",
            "a.",
            "con",
            "NUL.txt",
            "a\u{202e}gpj.exe",
            "a\tb",
        ] {
            assert!(FileName::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        let f = FileName::parse("a.tar.gz").unwrap();
        assert_eq!(f.split_extension(), ("a.tar", ".gz"));
        assert_eq!(f.with_counter(2).unwrap().as_str(), "a.tar (2).gz");
        assert_eq!(
            FileName::parse("README")
                .unwrap()
                .with_counter(1)
                .unwrap()
                .as_str(),
            "README (1)"
        );
    }
}
