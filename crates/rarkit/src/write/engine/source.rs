//! A reader payload's source, and the temporary file a member that must
//! be read twice is spilled to (spec G 3.7.2).
//!
//! Every path of the run reads a payload through `std::io::Read`, which
//! [`Source`] dereferences to, so none of them knows which kind it holds.
//! The kind matters in one place: a STORED member whose checksum is not
//! known before its bytes pass, written where its header cannot be
//! patched (`Run::reads_twice`). There the writer takes the checksum
//! first and copies second, so the header goes down complete and nothing
//! is held: a source that can seek is read, sought back and read again;
//! any other is first copied to a [`Spill`] file, which can.
//!
//! A reader whose HEAD was pulled ahead of its turn, so that a solid run's
//! class could be weighed before the run's first byte (SPEC-H3 8.1, "A
//! SOLID RUN TAKES THE CLASS THAT MOST OF ITS BYTES TAKE"), becomes a
//! [`Held`] source: the pulled bytes first, then the rest of the caller's
//! reader, so every path still reads the member once and in order.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::error::{Error, ErrorKind};
use crate::write::ReadSeek;
use crate::Result;

/// Where a reader payload's bytes come from.
pub(crate) enum Source<'a> {
    /// A reader the caller gave (`write::Payload::Reader`).
    Read(&'a mut (dyn Read + Send)),
    /// A source the caller gave that can also seek
    /// (`write::Payload::Seekable`).
    Seek(&'a mut (dyn ReadSeek + Send)),
    /// The member, copied to a temporary file.
    Spill(Spill),
    /// A caller's reader whose head was pulled and is held ([`Held`]).
    Held(Box<Held<'a>>),
}

/// A reader's head, pulled ahead of the member's turn, and the reader the
/// rest of the member is still to come from. It reads as the member read
/// from its start: the held bytes, then the reader. An error the pull met
/// is kept and given back where the held bytes end, which is where a read
/// from the start would have met it.
pub(crate) struct Held<'a> {
    head: Vec<u8>,
    served: usize,
    error: Option<std::io::Error>,
    rest: &'a mut (dyn Read + Send),
}

impl<'a> Held<'a> {
    /// Pull up to `most` bytes of `reader` and hold them. A pull that ends
    /// short, at the reader's end or at an error, holds what it got.
    pub(crate) fn pull(rest: &'a mut (dyn Read + Send), most: usize) -> Held<'a> {
        let mut head = vec![0u8; most];
        let mut filled = 0;
        let mut error = None;
        while filled < most {
            match rest.read(&mut head[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    error = Some(e);
                    break;
                }
            }
        }
        head.truncate(filled);
        Held {
            head,
            served: 0,
            error,
            rest,
        }
    }

    /// The held bytes, from the member's start.
    pub(crate) fn head(&self) -> &[u8] {
        &self.head
    }

    /// How many held bytes have not been read back yet.
    pub(crate) fn unserved(&self) -> usize {
        self.head.len() - self.served
    }
}

impl Read for Held<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.served < self.head.len() {
            let n = buf.len().min(self.head.len() - self.served);
            buf[..n].copy_from_slice(&self.head[self.served..self.served + n]);
            self.served += n;
            if self.served == self.head.len() {
                // Given back: what is held is let go.
                self.head = Vec::new();
                self.served = 0;
            }
            return Ok(n);
        }
        if let Some(error) = self.error.take() {
            return Err(error);
        }
        self.rest.read(buf)
    }
}

impl<'a> std::ops::Deref for Source<'a> {
    type Target = dyn Read + Send + 'a;

    fn deref(&self) -> &Self::Target {
        match self {
            Source::Read(reader) => &**reader,
            Source::Seek(reader) => &**reader,
            Source::Spill(spill) => &spill.file,
            Source::Held(held) => &**held,
        }
    }
}

impl std::ops::DerefMut for Source<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Source::Read(reader) => &mut **reader,
            Source::Seek(reader) => &mut **reader,
            Source::Spill(spill) => &mut spill.file,
            Source::Held(held) => &mut **held,
        }
    }
}

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read(buf)
    }
}

impl Source<'_> {
    /// Whether [`Source::back`] can be asked of it.
    pub(crate) fn seeks(&self) -> bool {
        !matches!(self, Source::Read(_) | Source::Held(_))
    }

    /// Stand `by` bytes further back than it stands now.
    pub(crate) fn back(&mut self, by: u64) -> Result<()> {
        let by = i64::try_from(by).map_err(|_| Error::new(ErrorKind::Truncated))?;
        let seeker: &mut dyn Seek = match self {
            Source::Read(_) | Source::Held(_) => {
                unreachable!("only a source that seeks is sought back")
            }
            Source::Seek(reader) => &mut **reader,
            Source::Spill(spill) => &mut spill.file,
        };
        seeker.seek(SeekFrom::Current(-by)).map_err(Error::from)?;
        Ok(())
    }
}

/// A temporary file holding one member, removed when it is dropped.
///
/// It is made in `std::env::temp_dir()`. On a unix system its name is
/// removed as soon as it is open, so nothing is left behind even if the
/// process dies; elsewhere it is removed on drop.
pub(crate) struct Spill {
    file: std::fs::File,
    path: Option<std::path::PathBuf>,
}

impl Spill {
    /// A fresh, empty spill file, open for reading and writing.
    pub(crate) fn create() -> Result<Spill> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let mut tries = 0;
        loop {
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = dir.join(format!("rarkit-spill-{}-{serial}.tmp", std::process::id()));
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    let path = if cfg!(unix) && std::fs::remove_file(&path).is_ok() {
                        None
                    } else {
                        Some(path)
                    };
                    return Ok(Spill { file, path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && tries < 64 => {
                    tries += 1;
                }
                Err(error) => return Err(Error::from(error)),
            }
        }
    }

    /// Appends `bytes`.
    pub(crate) fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.file.write_all(bytes).map_err(Error::from)
    }

    /// Stands at the first byte again, to be read.
    pub(crate) fn rewind(&mut self) -> Result<()> {
        self.file.flush().map_err(Error::from)?;
        self.file.seek(SeekFrom::Start(0)).map_err(Error::from)?;
        Ok(())
    }
}

impl Drop for Spill {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}
