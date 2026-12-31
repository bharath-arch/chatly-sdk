//! Encrypted records in files, for the key store on phones.
//!
//! The key comes from the iOS Keychain or is protected by Android Keystore. Each record
//! is encrypted with AES-256-GCM and a random nonce, and tied to its owner and name, so
//! that whoever can change the files cannot swap two of them.
//!
//! A write returns only once the record would survive a power cut, and never leaves half
//! of one: losing the latest state of a ratchet can reuse message keys.

use std::{
    fs::{self, File},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Generate, Payload},
};
use futures_channel::oneshot;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const FORMAT: u8 = 1;
const NONCE_LENGTH: usize = 12;
const DELETED: &str = "deleted-";
const TEMPORARY: &str = "tmp";

#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum StoreError {
    /// The key is wrong, or someone changed the file.
    #[error("could not decrypt the record")]
    Unreadable,
    #[error("could not use the storage: {0}")]
    Storage(String),
}

type Result<T> = std::result::Result<T, StoreError>;

// Without the path, which could end up in a log
impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error.kind().to_string())
    }
}

fn hash(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Makes a rename or removal in this directory durable.
fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Hashes as names: they have no characters that mean something in a path, and
/// differ also where the file system ignores case.
fn owner_folder(directory: &Path, owner: &str) -> PathBuf {
    directory.join(hash(owner))
}

/// All at once, so that no part of an owner is left if the app stops halfway.
fn remove_owner_folder(directory: &Path, owner: &str) -> Result<()> {
    let deleted = directory.join(format!("{DELETED}{}", hash(owner)));
    ignore_missing(fs::remove_dir_all(&deleted))?;
    match fs::rename(owner_folder(directory, owner), &deleted) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        other => other?,
    }
    sync_directory(directory)?;
    Ok(fs::remove_dir_all(&deleted)?)
}

struct Files {
    directory: PathBuf,
    cipher: Aes256Gcm,
}

impl Files {
    fn owner(&self, owner: &str) -> PathBuf {
        owner_folder(&self.directory, owner)
    }

    fn additional_data(owner: &str, name: &str) -> Vec<u8> {
        serde_json::json!(["chatly-record", FORMAT, owner, name])
            .to_string()
            .into_bytes()
    }

    /// Removes what an app that was stopped in the middle left behind.
    fn clean(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.directory)? {
            let path = entry?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with(DELETED) {
                fs::remove_dir_all(&path)?;
            } else if path.is_dir() {
                for file in fs::read_dir(&path)? {
                    let file = file?.path();
                    if file.extension().is_some_and(|end| end == TEMPORARY) {
                        fs::remove_file(file)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn write(&self, owner: &str, name: &str, plaintext: &[u8]) -> Result<()> {
        let nonce = Nonce::generate();
        let payload = Payload {
            msg: plaintext,
            aad: &Self::additional_data(owner, name),
        };
        let ciphertext = self
            .cipher
            .encrypt(&nonce, payload)
            .map_err(|_| StoreError::Storage("could not encrypt".into()))?;

        // Two stores can be open for one directory, so the name must not repeat
        static WRITES: AtomicU64 = AtomicU64::new(0);
        let folder = self.owner(owner);
        let created = !folder.exists();
        fs::create_dir_all(&folder)?;
        let target = folder.join(hash(name));
        let count = WRITES.fetch_add(1, Ordering::Relaxed);
        let temporary = target.with_extension(format!("{count}.{TEMPORARY}"));
        let written = (|| {
            let mut file = File::create(&temporary)?;
            file.write_all(&[FORMAT])?;
            file.write_all(&nonce)?;
            file.write_all(&ciphertext)?;
            file.sync_all()?;
            fs::rename(&temporary, &target)?;
            sync_directory(&folder)?;
            if created {
                sync_directory(&self.directory)?;
            }
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written.map_err(|error: io::Error| error.into())
    }

    fn read(&self, owner: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let bytes = match fs::read(self.owner(owner).join(hash(name))) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let Some((&FORMAT, rest)) = bytes.split_first() else {
            return Err(StoreError::Unreadable);
        };
        let Some((nonce, ciphertext)) = rest.split_first_chunk::<NONCE_LENGTH>() else {
            return Err(StoreError::Unreadable);
        };
        let payload = Payload {
            msg: ciphertext,
            aad: &Self::additional_data(owner, name),
        };
        self.cipher
            .decrypt(nonce.into(), payload)
            .map(Some)
            .map_err(|_| StoreError::Unreadable)
    }

    fn remove(&self, owner: &str, name: &str) -> Result<()> {
        let folder = self.owner(owner);
        ignore_missing(fs::remove_file(folder.join(hash(name))))?;
        Ok(ignore_missing(sync_directory(&folder))?)
    }
}

/// Whether anything is stored in a directory. If so, a missing key means that it was
/// lost, and a new one must not take its place.
#[uniffi::export]
pub fn has_records(directory: String) -> Result<bool> {
    let entries = match fs::read_dir(&directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    for entry in entries {
        let entry = entry?;
        let deleted = entry.file_name().to_string_lossy().starts_with(DELETED);
        if !deleted && entry.file_type()?.is_dir() && fs::read_dir(entry.path())?.next().is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Deletes the records of an owner without the key, for when it was lost.
#[uniffi::export]
pub fn remove_owner_without_key(directory: String, owner: String) -> Result<()> {
    remove_owner_folder(Path::new(&directory), &owner)
}

type Job = Box<dyn FnOnce(&Files) + Send>;

/// Works on a thread of its own, one job after the other in the order of the calls, so
/// that waiting for the disk does not stop the app.
#[derive(uniffi::Object)]
pub struct NativeRecordStore {
    jobs: mpsc::Sender<Job>,
}

impl NativeRecordStore {
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Files) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let stopped = || StoreError::Storage("the store has stopped".into());
        let (sender, receiver) = oneshot::channel();
        self.jobs
            .send(Box::new(move |files| {
                let _ = sender.send(work(files));
            }))
            .map_err(|_| stopped())?;
        receiver.await.map_err(|_| stopped())?
    }
}

#[uniffi::export]
impl NativeRecordStore {
    #[uniffi::constructor]
    pub fn open(directory: String, mut key: Vec<u8>) -> Result<Self> {
        let cipher = Aes256Gcm::new_from_slice(&key);
        key.zeroize();
        let files = Files {
            directory: directory.into(),
            cipher: cipher.map_err(|_| StoreError::Unreadable)?,
        };
        fs::create_dir_all(&files.directory)?;
        files.clean()?;
        let (jobs, work) = mpsc::channel::<Job>();
        // Ends once the store is dropped, after the jobs that are left
        thread::Builder::new()
            .name("chatly-store".into())
            .spawn(move || work.iter().for_each(|job| job(&files)))?;
        Ok(Self { jobs })
    }

    pub async fn write(&self, owner: String, name: String, plaintext: Vec<u8>) -> Result<()> {
        let plaintext = Zeroizing::new(plaintext);
        self.run(move |files| files.write(&owner, &name, &plaintext))
            .await
    }

    pub async fn read(&self, owner: String, name: String) -> Result<Option<Vec<u8>>> {
        self.run(move |files| files.read(&owner, &name)).await
    }

    pub async fn remove(&self, owner: String, name: String) -> Result<()> {
        self.run(move |files| files.remove(&owner, &name)).await
    }

    pub async fn remove_owner(&self, owner: String) -> Result<()> {
        self.run(move |files| remove_owner_folder(&files.directory, &owner))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static COUNT: AtomicU64 = AtomicU64::new(0);
            let count = COUNT.fetch_add(1, Ordering::Relaxed);
            let name = format!("chatly-store-{}-{count}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        fn open(&self, key: u8) -> Files {
            fs::create_dir_all(&self.0).unwrap();
            let files = Files {
                directory: self.0.clone(),
                cipher: Aes256Gcm::new_from_slice(&[key; 32]).unwrap(),
            };
            files.clean().unwrap();
            files
        }

        fn file(&self, owner: &str, name: &str) -> PathBuf {
            self.0.join(hash(owner)).join(hash(name))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn records_survive_a_restart() {
        let folder = Folder::new();
        folder.open(1).write("alice", "a", b"old").unwrap();
        folder.open(1).write("alice", "a", b"new").unwrap();
        folder.open(1).write("alice", "empty", b"").unwrap();
        let files = folder.open(1);
        assert_eq!(files.read("alice", "a").unwrap().unwrap(), b"new");
        assert_eq!(files.read("alice", "empty").unwrap().unwrap(), b"");
        assert_eq!(files.read("alice", "b").unwrap(), None);
        assert_eq!(files.read("bob", "a").unwrap(), None);
    }

    #[test]
    fn files_show_neither_content_nor_names_and_never_repeat() {
        let folder = Folder::new();
        let files = folder.open(1);
        files.write("alice", "secret-name", b"secret-text").unwrap();
        let path = folder.file("alice", "secret-name");
        let first = fs::read(&path).unwrap();
        files.write("alice", "secret-name", b"secret-text").unwrap();
        let second = fs::read(&path).unwrap();
        assert_ne!(first[1..13], second[1..13]);
        assert!(!first.windows(6).any(|part| part == b"secret"));
        assert!(!path.to_string_lossy().contains("alice"));
    }

    #[test]
    fn refuses_a_wrong_key_changed_files_and_swapped_files() {
        let folder = Folder::new();
        let files = folder.open(1);
        files.write("alice", "a", b"one").unwrap();
        files.write("alice", "b", b"two").unwrap();
        files.write("bob", "a", b"three").unwrap();
        let unreadable = |files: &Files, owner: &str, name: &str| {
            matches!(files.read(owner, name), Err(StoreError::Unreadable))
        };
        assert!(unreadable(&folder.open(2), "alice", "a"));

        let (a, b) = (folder.file("alice", "a"), folder.file("alice", "b"));
        fs::copy(&a, &b).unwrap();
        assert!(unreadable(&files, "alice", "b"));
        fs::copy(&a, folder.file("bob", "a")).unwrap();
        assert!(unreadable(&files, "bob", "a"));

        let original = fs::read(&a).unwrap();
        for position in 0..original.len() {
            let mut changed = original.clone();
            changed[position] ^= 1;
            fs::write(&a, changed).unwrap();
            assert!(unreadable(&files, "alice", "a"), "byte {position}");
        }
        for length in 0..original.len() {
            fs::write(&a, &original[..length]).unwrap();
            assert!(unreadable(&files, "alice", "a"), "{length} bytes");
        }
    }

    #[test]
    fn deletes_one_record_or_everything_of_one_owner() {
        let folder = Folder::new();
        let files = folder.open(1);
        for owner in ["alice", "Alice", "../alice", ""] {
            files.write(owner, "../x", owner.as_bytes()).unwrap();
        }
        files.write("alice", "y", b"y").unwrap();
        files.remove("alice", "y").unwrap();
        files.remove("alice", "y").unwrap();
        files.remove("nobody", "y").unwrap();
        assert_eq!(files.read("alice", "y").unwrap(), None);
        assert_eq!(files.read("alice", "../x").unwrap().unwrap(), b"alice");

        remove_owner_folder(&folder.0, "alice").unwrap();
        remove_owner_folder(&folder.0, "alice").unwrap();
        assert_eq!(files.read("alice", "../x").unwrap(), None);
        for owner in ["Alice", "../alice", ""] {
            let read = files.read(owner, "../x").unwrap();
            assert_eq!(read.unwrap(), owner.as_bytes());
        }
    }

    #[test]
    fn cleans_up_after_an_app_that_was_stopped() {
        let folder = Folder::new();
        let files = folder.open(1);
        files.write("alice", "a", b"kept").unwrap();
        let half = folder.file("alice", "a").with_extension("9.tmp");
        fs::write(&half, b"half").unwrap();
        let deleted = folder.0.join(format!("{DELETED}bob"));
        fs::create_dir(&deleted).unwrap();
        fs::write(deleted.join("x"), b"x").unwrap();

        let files = folder.open(1);
        assert!(!half.exists() && !deleted.exists());
        assert_eq!(files.read("alice", "a").unwrap().unwrap(), b"kept");
    }

    #[test]
    fn a_failed_write_keeps_the_old_record() {
        let folder = Folder::new();
        let files = folder.open(1);
        files.write("alice", "a", b"old").unwrap();
        // A folder where the record of "b" belongs cannot be replaced by a file
        fs::create_dir_all(folder.file("alice", "b").join("x")).unwrap();
        assert!(matches!(
            files.write("alice", "b", b"new"),
            Err(StoreError::Storage(_))
        ));
        assert_eq!(files.read("alice", "a").unwrap().unwrap(), b"old");
        let left = fs::read_dir(folder.0.join(hash("alice"))).unwrap();
        assert_eq!(left.count(), 2); // No temporary file
    }

    #[test]
    fn knows_whether_there_are_records() {
        let folder = Folder::new();
        let has = || has_records(folder.0.to_string_lossy().into()).unwrap();
        assert!(!has());
        let files = folder.open(1);
        assert!(!has());
        files.write("alice", "a", b"a").unwrap();
        assert!(has());
        remove_owner_folder(&folder.0, "alice").unwrap();
        assert!(!has());
    }

    #[test]
    fn errors_do_not_name_the_path() {
        let error = has_records("/dev/null/secret-path".into()).unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }
}
