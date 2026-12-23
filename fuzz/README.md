# fuzz/

Fuzzing harnesses.

| File | What it does | How to run |
|---|---|---|
| `fuzz_mutate.nim` | Mutation fuzzer without dependencies: generates valid blocks and frame streams, mutates them and checks that decoding either succeeds or raises `Lz4Error`, that `decompressBlock` and `decompressBlockInto` agree, that `FrameDecoder` and `decompressStream` agree with `decompressFrame` (`FrameDecoder` also with a dictionary, of up to more than 64 KiB), that `readFrameInfo` agrees with itself on every prefix and with the decoders, and that the safe and fast versions agree; also checks compression round trips with destinations of various sizes, and that one `FrameEncoder`, reused from frame to frame, writes the frames of new ones | `nimble fuzz` (runtime checks on), `nimble fuzzAsan` (`-d:danger` + ASan + UBSan); `FUZZ_SEED=<n>` picks the seed (otherwise the default of `fuzz_mutate.nim`) |
| `lf_block.nim` | libFuzzer: block decoder (bytes 0-1: output capacity, rest: block) | `nimble fuzzLibFuzzer`, then `mkdir -p corpus && fuzz/lf_block -max_total_time=60 corpus/` |
| `lf_diff_block.nim` | libFuzzer: block decoder against `LZ4_decompress_safe(_usingDict)`, without and with a dictionary: both must accept the same blocks with the same output, apart from the known differences (same input layout as `lf_block`) | as above |
| `lf_compress.nim` | libFuzzer: block compressor (bytes 0-11: end, capacity and level of four pieces; rest: data) | as above |
| `lf_frame.nim` | libFuzzer: frame decoder (the input is a stream of frames; also decoded with a dictionary, by `decompressFrame` and `FrameDecoder`, which must agree), and `readFrameInfo` on every prefix | as above |
| `lf_diff_frame.nim` | libFuzzer: frame decoder against `LZ4F_decompress` on the first frame: both must accept the same frames with the same output, apart from the known differences | as above |
| `lf_diff_frame_info.nim` | libFuzzer: `readFrameInfo` against `LZ4F_getFrameInfo` on every prefix of the input (the input is a frame header and more) | as above |
| `lf_stream.nim` | libFuzzer: `FrameDecoder` fed in pieces, and `decompressStream` reading pieces of the same size, against `decompressFrame` (byte 0: piece size) | as above |
| `lf_diff_safe_fast.nim` | libFuzzer: the safe and fast decoders and compressors against each other (bytes 0-1: capacity, byte 2: prefix length) | as above |

The ASan / UBSan builds use `-d:danger -d:useMalloc` with clang, so the
library runs without Nim's runtime checks and every seq is a separate
`malloc` block. The harnesses copy inputs into buffers of their exact size
so that an access one byte past the end is reported.

`lf_diff_*.nim` targets compare against liblz4 (through `tests/clz4.nim`) and
link with `-llz4` unless `CLZ4_LINK` / `-d:clz4Link=...` says otherwise. They
compare what each side accepts, not only the output; the known differences
are listed in `tests/libdiff.nim`.

The libFuzzer targets define their entry point with `fuzzTarget` from
`lfutil.nim`, which aborts on an exception that escapes (a failed
`doAssert` included) instead of returning to libFuzzer unnoticed.
