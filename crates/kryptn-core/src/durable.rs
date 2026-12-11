//! Experimental single-host append journal. Local disk is trusted; rollback of the whole file
//! requires an external anchor. No network filesystem or multi-replica claim.
use crate::Reject;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub struct Journal {
    file: File,
    failed: bool,
    capacity: u64,
    #[cfg(test)]
    fail_prefix: Option<usize>,
}
impl Journal {
    pub fn open(path: &Path, create: bool) -> Result<(Self, Vec<Vec<u8>>), Reject> {
        Self::open_with_capacity(path, create, 16_777_216)
    }
    /// Capacity is a local bound, not a record encoded in the temporary file format.
    pub fn open_with_capacity(path: &Path, create: bool, capacity: u64) -> Result<(Self, Vec<Vec<u8>>), Reject> {
        if capacity > 16_777_216 || capacity < 8 { return Err(Reject::Malformed("journal capacity")); }
        let mut file = OpenOptions::new().read(true).append(true).create_new(create)
            .open(path).map_err(|_| Reject::StorageUnavailable)?;
        file.try_lock().map_err(|_| Reject::StorageUnavailable)?;
        let mut bytes = Vec::new();
        (&mut file).take(capacity + 1).read_to_end(&mut bytes).map_err(|_| Reject::StorageUnavailable)?;
        if bytes.len() as u64 > capacity { return Err(Reject::StorageUnavailable); }
        let mut records = Vec::new();
        let mut remaining = bytes.as_slice();
        while !remaining.is_empty() {
            if remaining.len() < 8 { return Err(Reject::StorageUnavailable); }
            let len = u64::from_be_bytes(remaining[..8].try_into().unwrap());
            remaining = &remaining[8..];
            if len > remaining.len() as u64 { return Err(Reject::StorageUnavailable); }
            records.push(remaining[..len as usize].to_vec());
            remaining = &remaining[len as usize..];
        }
        if create {
            file.sync_all().map_err(|_| Reject::StorageUnavailable)?;
            File::open(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))
                .and_then(|d| d.sync_all()).map_err(|_| Reject::StorageUnavailable)?;
        }
        Ok((Self { file, failed: false, capacity, #[cfg(test)] fail_prefix: None }, records))
    }
    // Unit-test-only handle replacement allows a real write error while retaining the original
    // locked handle in the test. No production fault switch or authority bypass is exposed.
    #[cfg(test)]
    pub(crate) fn replace_file_for_test(&mut self, file: File) -> File {
        std::mem::replace(&mut self.file, file)
    }
    #[cfg(test)]
    pub(crate) fn fail_after_prefix_for_test(&mut self, bytes: usize) { self.fail_prefix = Some(bytes); }
    pub fn usage(&self) -> Result<u64, Reject> {
        self.file.metadata().map(|m| m.len()).map_err(|_| Reject::StorageUnavailable)
    }
    pub fn capacity(&self) -> u64 { self.capacity }
    /// Export a new, exclusively created generation. Caller must retain both generations and
    /// independently verify/switch its external pointer; no in-place rename or deletion here.
    pub fn checkpoint_to(&self, path: &Path, records: &[Vec<u8>]) -> Result<Self, Reject> {
        if self.failed { return Err(Reject::StorageUnavailable); }
        let (mut next, _) = Self::open_with_capacity(path, true, self.capacity)?;
        for record in records { next.append(record)?; }
        Ok(next)
    }
    pub fn append(&mut self, record: &[u8]) -> Result<(), Reject> {
        self.append_leaving(record, 0)
    }
    /// Append only if at least `headroom` bytes of capacity remain free afterwards. Callers use
    /// this to keep a bounded margin for later restrictive records. `headroom` is a local policy,
    /// not a durable guarantee: a full margin still yields `JournalFull`.
    pub fn append_leaving(&mut self, record: &[u8], headroom: u64) -> Result<(), Reject> {
        if self.failed { return Err(Reject::StorageUnavailable); }
        // A capacity refusal performs no write and must not poison the file. An uncertain I/O
        // failure does poison the instance. Compaction never overwrites this locked inode.
        let needed = (record.len() as u64).checked_add(8).and_then(|n| n.checked_add(headroom)).ok_or(Reject::JournalFull)?;
        if self.usage()?.checked_add(needed).map_or(true, |n| n > self.capacity) { return Err(Reject::JournalFull); }
        self.failed = true;
        #[cfg(test)]
        if let Some(n) = self.fail_prefix {
            self.file.write_all(&(record.len() as u64).to_be_bytes()[..n.min(7)])
                .and_then(|_| self.file.sync_all()).map_err(|_| Reject::StorageUnavailable)?;
            return Err(Reject::StorageUnavailable);
        }
        self.file.write_all(&(record.len() as u64).to_be_bytes())
            .and_then(|_| self.file.write_all(record))
            .and_then(|_| self.file.sync_all()).map_err(|_| Reject::StorageUnavailable)?;
        self.failed = false;
        Ok(())
    }
}

// Journal fault regressions: write error, torn length prefix and capacity refusal.
#[cfg(test)]
mod fault_regressions {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    fn path() -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!("kryptn-journal-fault-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)))
    }
    #[test]
    fn write_error_poisons_the_instance_and_leaves_the_file_unchanged() {
        let p = path();
        let (mut j, _) = Journal::open(&p, true).unwrap();
        j.append(b"first").unwrap();
        let before = std::fs::read(&p).unwrap();
        let owner = j.replace_file_for_test(File::open(&p).unwrap()); // read-only handle: real write error
        assert_eq!(j.append(b"second"), Err(Reject::StorageUnavailable));
        assert_eq!(j.append(b"third"), Err(Reject::StorageUnavailable)); // poisoned, fail closed
        assert_eq!(std::fs::read(&p).unwrap(), before);
        drop(j); drop(owner);
        let (_, records) = Journal::open(&p, false).unwrap();
        assert_eq!(records, vec![b"first".to_vec()]);
        std::fs::remove_file(p).unwrap();
    }
    #[test]
    fn torn_length_prefix_is_refused_on_reopen_and_never_truncated() {
        let p = path();
        let (mut j, _) = Journal::open(&p, true).unwrap();
        j.append(b"first").unwrap();
        j.fail_after_prefix_for_test(3);
        assert_eq!(j.append(b"second"), Err(Reject::StorageUnavailable));
        assert_eq!(j.append(b"third"), Err(Reject::StorageUnavailable));
        drop(j);
        let torn = std::fs::read(&p).unwrap();
        assert!(Journal::open(&p, false).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), torn); // no automatic repair
        std::fs::remove_file(p).unwrap();
    }
    #[test]
    fn headroom_refuses_without_poisoning_and_plain_append_may_use_it() {
        let p = path();
        let (mut j, _) = Journal::open_with_capacity(&p, true, 2 * (8 + 4)).unwrap();
        assert_eq!(j.append_leaving(b"abcd", 8 + 4 + 1), Err(Reject::JournalFull));
        j.append_leaving(b"abcd", 8 + 4).unwrap();
        assert_eq!(j.append_leaving(b"efgh", 1), Err(Reject::JournalFull));
        j.append(b"efgh").unwrap();
        assert_eq!(j.append(b"i"), Err(Reject::JournalFull));
        drop(j);
        let (_, records) = Journal::open_with_capacity(&p, false, 2 * (8 + 4)).unwrap();
        assert_eq!(records, vec![b"abcd".to_vec(), b"efgh".to_vec()]);
    }
    #[test]
    fn capacity_refusal_does_not_poison() {
        let p = path();
        let (mut j, _) = Journal::open_with_capacity(&p, true, 8 + 5 + 8 + 3).unwrap();
        j.append(b"first").unwrap();
        assert_eq!(j.append(b"too long"), Err(Reject::JournalFull));
        j.append(b"fit").unwrap();
        drop(j);
        std::fs::remove_file(p).unwrap();
    }
}
