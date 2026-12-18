use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const MAX_BYTES: u64 = 1 << 20;

fn read_input(dir: &Path) -> Option<Vec<u8>> {
    let path = dir.join("ready.json");
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_BYTES).then_some(bytes)
}

// Keep the OS lock across the network await. A crashed worker releases
// ownership without removing the signed request needed for exact replay.
pub(super) struct Delivery<'a> {
    _lock: File,
    dir: &'a Path,
    pub(super) bytes: Vec<u8>,
}

impl<'a> Delivery<'a> {
    pub(super) fn claim(dir: &'a Path) -> Option<Self> {
        if !dir.join("ready.json").is_file() {
            return None;
        }
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("forward.lock"))
            .ok()?;
        lock.try_lock().ok()?;
        if dir.join("result.json").try_exists().ok()? {
            return None;
        }
        Some(Self {
            _lock: lock,
            dir,
            bytes: read_input(dir)?,
        })
    }

    pub(super) fn publish(self, result: &[u8]) -> io::Result<()> {
        if read_input(self.dir).as_ref() != Some(&self.bytes) {
            return Err(io::Error::other("capture input changed during forwarding"));
        }
        let pending = self
            .dir
            .join(format!("result-{}.tmp", uuid::Uuid::new_v4()));
        let mut file = File::create_new(&pending)?;
        let written = file.write_all(result);
        drop(file);
        let published = written.and_then(|_| fs::rename(&pending, self.dir.join("result.json")));
        if published.is_err() {
            let _ = fs::remove_file(pending);
        }
        published
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_worker_and_replay_after_interruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        fs::write(path.join("ready.json"), b"signed").unwrap();
        let first = Delivery::claim(path).unwrap();
        assert!(Delivery::claim(path).is_none());
        drop(first);
        let replay = Delivery::claim(path).unwrap();
        assert_eq!(replay.bytes, b"signed");
        replay.publish(b"accepted").unwrap();
        assert!(Delivery::claim(path).is_none());
        assert_eq!(fs::read(path.join("result.json")).unwrap(), b"accepted");
    }

    #[test]
    fn refuses_oversize_and_replaced_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let input = path.join("ready.json");
        fs::write(&input, vec![0; MAX_BYTES as usize + 1]).unwrap();
        assert!(Delivery::claim(path).is_none());
        fs::write(&input, b"first").unwrap();
        let delivery = Delivery::claim(path).unwrap();
        fs::write(&input, b"next").unwrap();
        assert!(delivery.publish(b"old result").is_err());
        assert!(!path.join("result.json").exists());
        assert_eq!(Delivery::claim(path).unwrap().bytes, b"next");
    }
}
