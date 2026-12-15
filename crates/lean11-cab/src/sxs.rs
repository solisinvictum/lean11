//! Files as stored in the component store (WinSxS).
//!
//! Rarely used components keep their files compressed: `DCS\x01`, the number of blocks, the uncompressed
//! size, then per block its size (u32, counting the following u32 with the block's uncompressed size) and
//! LZMS data. Other files are stored as they are.

use anyhow::{Result, anyhow, bail};

/// The stored file in plain form (DCS decompressed, anything else unchanged).
pub fn plain(stored: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    if !stored.starts_with(b"DCS\x01") {
        return Ok(std::borrow::Cow::Borrowed(stored));
    }
    let u32_at = |o: usize| -> Result<u32> { Ok(u32::from_le_bytes(stored.get(o..o + 4).ok_or_else(|| anyhow!("truncated DCS file"))?.try_into()?)) };
    let blocks = u32_at(4)? as usize;
    let total = u32_at(8)? as usize;
    if blocks == 0 || blocks > 1 << 16 || total > 1 << 32 {
        bail!("implausible DCS header ({blocks} blocks, {total} bytes)");
    }
    let mut out = Vec::with_capacity(total);
    let mut pos = 12;
    let mut dec: Option<(usize, lean11_codecs::Decompressor)> = None;
    for _ in 0..blocks {
        let csize = u32_at(pos)? as usize;
        let usize_ = u32_at(pos + 4)? as usize;
        let data = stored.get(pos + 8..pos + 4 + csize).ok_or_else(|| anyhow!("truncated DCS block"))?;
        if dec.as_ref().is_none_or(|(m, _)| *m < usize_) {
            dec = Some((usize_, lean11_codecs::Decompressor::new(lean11_codecs::Kind::Lzms, usize_).ok_or_else(|| anyhow!("no LZMS decoder"))?));
        }
        let mut buf = vec![0u8; usize_];
        if !dec.as_mut().unwrap().1.decompress(data, &mut buf) {
            bail!("DCS block does not decompress");
        }
        out.extend_from_slice(&buf);
        pos += 4 + csize;
    }
    if out.len() != total {
        bail!("DCS file decompresses to {} bytes, its header says {total}", out.len());
    }
    Ok(std::borrow::Cow::Owned(out))
}
