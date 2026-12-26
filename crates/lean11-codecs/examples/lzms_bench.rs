//! Single-thread speed of the LZMS compressor on 64 MiB blocks of a file (HL-313; compare with
//! scripts/perf/wimlib_lzms_bench.c on the same file).
//! usage: lzms_bench <file> [blocks] [level]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let data = std::fs::read(&args[1]).expect("read input");
    let blocks: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(2);
    let level: u32 = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(lean11_codecs::DEFAULT_LEVEL);
    const BLOCK: usize = 1 << 26;
    let mut c = lean11_codecs::Compressor::new(lean11_codecs::Kind::Lzms, BLOCK, level).expect("compressor");
    let (mut inb, mut outb, mut sum) = (0usize, 0usize, 0xcbf29ce484222325u64);
    let mut secs = 0f64;
    for b in data.chunks(BLOCK).take(blocks) {
        inb += b.len();
        let t = std::time::Instant::now();
        let o = c.compress(b);
        secs += t.elapsed().as_secs_f64();
        outb += o.as_ref().map_or(b.len(), |o| o.len());
        for &x in o.as_deref().unwrap_or(b) {
            sum = (sum ^ u64::from(x)).wrapping_mul(0x100000001b3);
        }
    }
    let s = secs;
    println!("rust lzms level {level}: {inb} -> {outb} bytes (fnv {sum:016x}) in {s:.2} s = {:.2} MiB/s", inb as f64 / s / 1048576.0);
}
