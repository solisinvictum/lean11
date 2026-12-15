msdelta (github.com/jlevere/msdelta, MIT OR Apache-2.0, base: upstream commit d390042) with the changes
lean11 needs to service Windows images like DISM (lean11 issue #13). Vendored here so the public build
does not depend on a private repository. Only the library sources are included (`src/`, `crates/lzms`);
test fixtures, fuzz targets, the oracle crate and the lab notes of the fork are left out.

Changes against upstream:
- LCU apply fixes: PE pipeline (imports, i386/x64 disassembly transforms, rift mapping, unbind), bsdiff
  deltas against the preprocessed source, CLI4 and classic CLI metadata transforms of managed binaries,
  target size cap 1 GiB, no PE timestamp rewrite after decoding.
- Encoders byte-identical to Windows: XPRESS Huffman compressor (ntdll), reverse deltas
  (ReversePatchFormat, `apply_get_reverse`), DCM manifest compression (`dcm_encode`), XPRESS container
  for inputs over 64 MiB.
- Debug switches: `MSDELTA_STAGE_DIR` (stage dumps), `LZX_TRACE`.
