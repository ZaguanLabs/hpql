//! Publish files from private staging files in their destination directory.
//! Only a locked database restore may replace an existing file.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use hpql_storage::ReplacementGuard;
use tempfile::NamedTempFile;

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(crate) struct Output<'a> {
    path: &'a Path,
    pub(crate) file: NamedTempFile,
    previous: Option<ReplacementGuard>,
}

impl<'a> Output<'a> {
    pub(crate) fn new(path: &'a Path) -> Result<Self> {
        Self::stage(path, false)
    }

    pub(crate) fn database(path: &'a Path, force: bool) -> Result<Self> {
        Self::stage(path, force)
    }

    fn stage(path: &'a Path, replace_database: bool) -> Result<Self> {
        let previous = match path.symlink_metadata() {
            Ok(_) if !replace_database => bail!("output `{}` already exists", path.display()),
            Ok(_) => Some(
                ReplacementGuard::acquire(path)
                    .with_context(|| format!("cannot replace database `{}`", path.display()))?,
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let dir = parent(path);
        fs::create_dir_all(dir)?;
        let file = tempfile::Builder::new().prefix(".hpql-").tempfile_in(dir)?;
        Ok(Self {
            path,
            file,
            previous,
        })
    }

    pub(crate) fn publish(self) -> Result<()> {
        #[cfg(unix)]
        if let Some(guard) = &self.previous {
            guard.preserve_owner(self.file.as_file())?;
        }
        self.file.as_file().sync_all()?;
        if let Some(guard) = &self.previous {
            guard.check()?;
            self.file.persist(self.path)?;
        } else {
            // A second process may have created the destination during staging.
            self.file.persist_noclobber(self.path)?;
        }
        #[cfg(unix)]
        fs::File::open(parent(self.path))
            .and_then(|dir| dir.sync_all())
            .with_context(|| {
                format!(
                    "published `{}` but failed to sync its directory",
                    self.path.display()
                )
            })?;
        Ok(())
    }
}

pub(crate) fn write_new(path: &Path, contents: &[u8]) -> Result<()> {
    let mut output = Output::new(path)?;
    output.file.write_all(contents)?;
    output.publish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_creation_wins_over_staged_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("archive");
        let mut output = Output::new(&path)?;
        output.file.write_all(b"first")?;
        write_new(&path, b"second")?;
        assert!(output.publish().is_err());
        assert_eq!(fs::read(path)?, b"second");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn private_outputs_reject_aliases_and_protect_keys() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("key");
        let alias = dir.path().join("link");
        crate::handle_keygen(&path)?;
        let bytes = fs::read(&path)?;
        assert_eq!(bytes.len(), 32);
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        symlink(&path, &alias)?;
        assert!(crate::handle_keygen(&path).is_err());
        assert!(crate::handle_keygen(&alias).is_err());
        assert!(Output::database(&path, true).is_err());
        assert!(Output::database(&alias, true).is_err());
        assert_eq!(fs::read(path)?, bytes);
        Ok(())
    }
}
