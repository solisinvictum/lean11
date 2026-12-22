//! Read-only ISO 9660 reader (Joliet names when present), for media without UDF such as the
//! virtio-win ISO (genisoimage). Gives the same [`Entry`] list as the UDF reader.

use std::fs::File;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::reader::{Data, Entry};

const SECTOR: u64 = 2048;
/// Upper bounds against crafted images.
const MAX_ENTRIES: usize = 200_000;
const MAX_DIR_BYTES: u64 = 16 << 20;
/// All directory extents together.
const MAX_ALL_DIR_BYTES: u64 = 256 << 20;
/// `read_file` keeps the file in memory.
const MAX_READ_FILE: u64 = 1 << 30;

pub struct Iso9660Reader {
    file: File,
    len: u64,
    root: (u32, u32),
    joliet: bool,
    label: String,
}

fn read_at(file: &File, buf: &mut [u8], pos: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        file.read_exact_at(buf, pos)
    }
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], pos + done as u64)?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn ucs2be(b: &[u8]) -> String {
    let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

impl Iso9660Reader {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::from_file(file).with_context(|| format!("{}", path.display()))
    }

    /// Reads from an opened file (so a check of its bytes and the parse see the same file).
    pub fn from_file(file: File) -> Result<Self> {
        let len = file.metadata()?.len();
        let mut primary = None;
        let mut joliet = None;
        for i in 16..64u64 {
            let mut d = [0u8; 2048];
            if read_at(&file, &mut d, i * SECTOR).is_err() {
                break;
            }
            if &d[1..6] != b"CD001" {
                break;
            }
            match d[0] {
                1 if primary.is_none() => primary = Some(d),
                // Joliet: supplementary descriptor with a UCS-2 escape sequence
                2 if d[88] == 0x25 && d[89] == 0x2f && matches!(d[90], 0x40 | 0x43 | 0x45) => joliet = Some(d),
                255 => break,
                _ => {}
            }
        }
        let (d, is_joliet) = match (joliet, primary) {
            (Some(j), _) => (j, true),
            (None, Some(p)) => (p, false),
            _ => bail!("no ISO 9660 volume descriptor"),
        };
        let rec = &d[156..190];
        let root = (le32(&rec[2..6]), le32(&rec[10..14]));
        let label = if is_joliet { ucs2be(&d[40..72]) } else { String::from_utf8_lossy(&d[40..72]).into_owned() };
        Ok(Self { file, len, root, joliet: is_joliet, label: label.trim_end_matches(['\0', ' ']).to_string() })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// Lists every file and directory (depth first, sorted by name within a directory).
    pub fn walk(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut budget = MAX_ALL_DIR_BYTES;
        self.walk_into(self.root, "", &mut out, 0, &mut seen, &mut budget)?;
        Ok(out)
    }

    fn dir_records(&self, (lba, size): (u32, u32)) -> Result<Vec<(String, u32, u32, bool)>> {
        let size = size as u64;
        if size > MAX_DIR_BYTES || lba as u64 * SECTOR + size > self.len {
            bail!("directory extent out of range");
        }
        let mut buf = vec![0u8; size as usize];
        read_at(&self.file, &mut buf, lba as u64 * SECTOR)?;
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < buf.len() {
            let l = buf[i] as usize;
            if l == 0 {
                // records do not cross sectors: continue in the next one
                i = (i / SECTOR as usize + 1) * SECTOR as usize;
                continue;
            }
            if l < 34 || i + l > buf.len() {
                bail!("damaged directory record");
            }
            let r = &buf[i..i + l];
            let nl = r[32] as usize;
            if 33 + nl > l {
                bail!("damaged directory record name");
            }
            let raw = &r[33..33 + nl];
            let flags = r[25];
            i += l;
            if nl == 1 && (raw[0] == 0 || raw[0] == 1) {
                continue; // . and ..
            }
            if flags & 0x80 != 0 {
                bail!("multi-extent files are not supported");
            }
            let mut name = if self.joliet { ucs2be(raw) } else { String::from_utf8_lossy(raw).into_owned() };
            if let Some(p) = name.rfind(';') {
                name.truncate(p);
            }
            if !self.joliet {
                name = name.trim_end_matches('.').to_lowercase();
            }
            out.push((name, le32(&r[2..6]), le32(&r[10..14]), flags & 0x02 != 0));
        }
        Ok(out)
    }

    fn walk_into(&self, dir: (u32, u32), prefix: &str, out: &mut Vec<Entry>, depth: u32, seen: &mut std::collections::HashSet<u32>, budget: &mut u64) -> Result<()> {
        if depth > 64 {
            bail!("directory tree too deep");
        }
        // every directory extent once (crafted images point records at the same extent)
        if !seen.insert(dir.0) {
            bail!("directory extent referenced twice");
        }
        *budget = budget.checked_sub(dir.1 as u64).ok_or_else(|| anyhow::anyhow!("directories too large"))?;
        let mut entries = self.dir_records(dir)?;
        entries.sort_by_key(|e| e.0.to_lowercase());
        for (name, lba, size, is_dir) in entries {
            if name.is_empty() || name.contains(['/', '\\', '\0']) || name == "." || name == ".." {
                bail!("unsafe file name {name:?} in image");
            }
            if out.len() >= MAX_ENTRIES {
                bail!("too many entries in image");
            }
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            if !is_dir && lba as u64 * SECTOR + size as u64 > self.len {
                bail!("{path}: file extent out of range");
            }
            out.push(Entry {
                path: path.clone(),
                is_dir,
                size: if is_dir { 0 } else { size as u64 },
                data: Data::Extents(vec![(lba as u64 * SECTOR, size as u64)]),
            });
            if is_dir {
                self.walk_into((lba, size), &path, out, depth + 1, seen, budget)?;
            }
        }
        Ok(())
    }

    /// The underlying file (to hash exactly the bytes that are parsed).
    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn copy_file(&self, e: &Entry, out: &mut dyn Write) -> Result<u64> {
        let Data::Extents(runs) = &e.data else { bail!("{}: no extents", e.path) };
        let mut buf = vec![0u8; 1 << 20];
        let mut total = 0;
        for &(pos, len) in runs {
            let mut done = 0;
            while done < len {
                let n = ((len - done) as usize).min(buf.len());
                read_at(&self.file, &mut buf[..n], pos + done)?;
                out.write_all(&buf[..n])?;
                done += n as u64;
            }
            total += len;
        }
        Ok(total)
    }

    pub fn read_file(&self, e: &Entry) -> Result<Vec<u8>> {
        if e.size > MAX_READ_FILE {
            bail!("{}: too large to read into memory", e.path);
        }
        let mut v = Vec::new();
        v.try_reserve_exact(e.size as usize)?;
        self.copy_file(e, &mut v)?;
        Ok(v)
    }
}
