# Fuzzing

cargo-fuzz targets for the parsers that read untrusted input (#18 release gate):

| target | what |
|---|---|
| `inf` | INF parser, string substitution, section walk of the driver import |
| `sign` | DER, X.509, PKCS#7/CMS, catalogs, RFC 3161 timestamps, Authenticode |
| `archive` | driver input collection (ZIP, CAB, 7z, 7z SFX) with package scan and signature check |
| `iso9660` | ISO 9660 / Joliet reader (local virtio-win ISOs) |
| `cab` | cabinet reader |

Needs a nightly toolchain and `cargo install cargo-fuzz`. Seeds and a parallel run:

```sh
scripts/dev/fuzz-seed.sh <src> <driver test data> <work>/corpus
systemd-run --unit lean11-fuzz -E HOME=/root bash scripts/dev/fuzz-run.sh <src> <work> 3600 6
cargo +nightly fuzz run -O cab <work>/corpus/cab    # one target
```

## Release gate

A release that touches these parsers needs a run of every target without findings (crashes, timeouts, out of
memory); each finding is fixed and its input replayed against the fixed build first.

### v0.5.0 (32 vCPU build host, 6 forks per target)

| target | run 1 (60 min) | fix | run 2 (30 min, fixed build) |
|---|---|---|---|
| `inf` | 6 stack overflows: `Needs=` sections naming each other in a cycle | each section expanded once, depth limit 8 | 0 findings, coverage 1200 |
| `sign` | 0 findings, coverage 3264 | | |
| `archive` | 0 findings, coverage 9661 | | |
| `iso9660` | 0 findings, coverage 457 | | |
| `cab` | panics: file entries past the end of their folder, data blocks shorter than announced | `vendor/cab` returns `InvalidData` (see `vendor/cab/LEAN11-PATCH.md`) | 0 findings, coverage 1641 |

All inputs found in run 1 were replayed against the fixed build without a crash.
