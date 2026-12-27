//! Verified, file-level copies. Never merge into a populated destination.
use crate::{
    Result, SdError,
    stage::{JOURNAL_FILE, checked_path, write_json_atomic},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::Path,
};
use walkdir::WalkDir;

type Index = BTreeMap<String, String>;
fn digest(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    File::open(path)
        .and_then(|mut f| io::copy(&mut f, &mut hash))
        .map_err(|e| SdError::io(path.display().to_string(), e))?;
    Ok(hex::encode(hash.finalize()))
}

fn inventory(root: &Path) -> Result<Index> {
    let mut index = Index::new();
    for item in WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .same_file_system(true)
    {
        let item = item.map_err(|e| SdError::Transaction(e.to_string()))?;
        let path = item.path();
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .ok_or_else(|| SdError::UnsafePath(path.display().to_string()))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        checked_path(root, &rel)?;
        let value = if item.file_type().is_dir() {
            String::new()
        } else if item.file_type().is_file() {
            digest(path)?
        } else {
            return Err(SdError::UnsafePath(rel));
        };
        index.insert(rel, value);
    }
    Ok(index)
}

fn separate(source: &Path, dest: &Path) -> Result<()> {
    let canonical = |p: &Path| {
        p.canonicalize()
            .map_err(|e| SdError::io(p.display().to_string(), e))
    };
    let a = canonical(source)?;
    let b = canonical(dest)?;
    if !a.is_dir() || !b.is_dir() || a.starts_with(&b) || b.starts_with(&a) {
        return Err(SdError::Transaction(
            "Choose separate source and destination folders".into(),
        ));
    }
    Ok(())
}

fn copy_tree(source: &Path, dest: &Path, index: &Index) -> Result<usize> {
    let mut count = 0;
    for (rel, hash) in index {
        let path = checked_path(dest, rel)?;
        let io = |e| SdError::io(rel, e);
        if hash.is_empty() {
            fs::create_dir(path).map_err(io)?;
            continue;
        }
        let mut input = File::open(checked_path(source, rel)?).map_err(io)?;
        let mut output = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(io)?;
        io::copy(&mut input, &mut output).map_err(io)?;
        output.flush().map_err(io)?;
        output.as_file().sync_all().map_err(io)?;
        if digest(output.path())? != *hash {
            return Err(SdError::Transaction(format!(
                "Copy verification failed for {rel}"
            )));
        }
        output.persist_noclobber(path).map_err(|e| io(e.error))?;
        count += 1;
    }
    Ok(count)
}

/// Save a new snapshot beneath an existing computer folder.
pub fn backup(root: &Path, parent: &Path) -> Result<std::path::PathBuf> {
    separate(root, parent)?;
    if root.join(JOURNAL_FILE).exists() {
        return Err(SdError::Transaction(
            "Finish interrupted setup before backing up".into(),
        ));
    }
    let index = inventory(root)?;
    let folder = tempfile::Builder::new()
        .prefix("OpenPak-SD-")
        .tempdir_in(parent)
        .map_err(|e| SdError::io("backup folder", e))?;
    let data = folder.path().join("files");
    fs::create_dir(&data).map_err(|e| SdError::io("backup files", e))?;
    copy_tree(root, &data, &index)?;
    if inventory(root)? != index {
        return Err(SdError::Transaction("Card changed during backup".into()));
    }
    write_json_atomic(&folder.path().join("index.json"), &index)?;
    Ok(folder.keep())
}

/// Check every source file before starting a restore to an empty destination.
pub fn restore(snapshot: &Path, dest: &Path) -> Result<usize> {
    separate(snapshot, dest)?;
    if fs::read_dir(dest)
        .map_err(|e| SdError::io("destination", e))?
        .next()
        .is_some()
    {
        return Err(SdError::Transaction(
            "Restore requires an empty destination".into(),
        ));
    }
    let source = checked_path(snapshot, "files")?;
    let index: Index = serde_json::from_reader(
        File::open(checked_path(snapshot, "index.json")?)
            .map_err(|e| SdError::io("index.json", e))?,
    )
    .map_err(|e| SdError::Recovery(e.to_string()))?;
    if !source.is_dir() || inventory(&source)? != index {
        return Err(SdError::Recovery("Backup is incomplete or changed".into()));
    }
    copy_tree(&source, dest, &index)
}
