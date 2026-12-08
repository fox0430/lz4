## Benchmarks against liblz4.
##
##   nim c -r -d:danger bench/bench.nim [files...]
##
## Without arguments, it measures three inputs one by one: the corpus
## files it finds (the Nim standard library sources), concatenated, and
## 8 MB each of the generated text and mixed data from
## tests/datagen.nim. Files given on the command line (for example the
## Silesia corpus in tests/data/) are measured instead, one by one.
## Speeds are MB/s of uncompressed data, best of several runs; the ratio
## is compressed / original. Both sides decompress the same data, the
## blocks and frames made by this library. Frame decompression writes into
## a buffer made beforehand on both sides (FrameDecoder and LZ4F_decompress);
## decompressFrame, which grows its result, is compared with the same
## liblz4 speed. Level 12 is skipped for inputs above 16 MiB (it is
## slow), and linked frames for inputs of 64 KiB or less (compressFrame
## makes a frame of one block independent).
##
## benchy is not used, so that the benchmark needs nothing beyond the
## test dependencies.

import std/[monotimes, os, strformat, strutils, times]
import lz4
from lz4/private/xxhash32 import xxh32
from lz4/private/common import MaxInputSize
import clz4, datagen

const
  minTime = initDuration(milliseconds = 300)
  minRun = initDuration(microseconds = 100)

proc measure(bytes: int, body: proc()): float =
  ## MB/s of the fastest run of `body`, repeated for at least `minTime`. A
  ## run calls `body` as many times as it takes to last `minRun`, so that
  ## a small input is not timed below the clock's resolution (as 0 s).
  var reps = 1
  while true:
    let t0 = getMonoTime()
    for _ in 1 .. reps:
      body()
    if getMonoTime() - t0 >= minRun:
      break
    reps *= 2
  var best = high(float)
  let start = getMonoTime()
  var runs = 0
  while runs < 3 or getMonoTime() - start < minTime:
    let t0 = getMonoTime()
    for _ in 1 .. reps:
      body()
    let dt = (getMonoTime() - t0).inNanoseconds.float / 1e9 / float(reps)
    best = min(best, dt)
    inc runs
  float(bytes) / best / 1e6

iterator parts(len, size: int): Slice[int] =
  ## The ranges of `len` bytes cut into parts of `size` (the last one may
  ## be shorter).
  var p = 0
  while p < len:
    yield p ..< min(len, p + size)
    p += size

proc row(what: string, ours, lib: float) =
  let pct =
    if lib > 0:
      &"{100.0 * ours / lib:6.1f} %"
    else:
      "    -   "
  echo &"  {what:<34} {ours:9.1f} {lib:9.1f}   {pct}"

# Untimed checks that output decodes to the input: of liblz4's, so that a
# broken or mislinked liblz4 fails instead of printing ratios for output
# that does not decode, and of ours after the timed runs, which check only
# the length.

proc checkLibBlock(blk, expected: openArray[byte]) =
  let (ok, d) = libDecompress(blk, expected.len)
  doAssert ok and d == expected, "liblz4's block does not decode"

proc checkLibFrame(frame, expected: openArray[byte]) =
  let (ok, consumed, d) = libDecompressFrame(frame, maxOutput = expected.len)
  doAssert ok and consumed == frame.len and d == expected,
    "liblz4's frame does not decode"

proc frameRows(data: seq[byte], label: string, opts: FrameOptions) =
  ## Frame compression and decompression of `data` with `opts`.
  var f, lf: seq[byte]
  let cs = measure(
    data.len,
    proc() =
      f = compressFrame(data, opts),
  )
  let lcs = measure(
    data.len,
    proc() =
      lf = libCompressFrame(data, opts.level, not opts.blockIndependent),
  )
  row(&"frame compress ({label})", cs, lcs)
  checkLibFrame(lf, data)
  # Room for the content and one block: FrameDecoder makes room for a whole
  # block (64 KiB) before it decodes one.
  var o = newSeqOfCap[byte](data.len + 65536)
  let ds = measure(
    data.len,
    proc() =
      o.setLen(0)
      var d = initFrameDecoder(high(int64))
      var pos = 0
      while pos < f.len:
        pos += d.feed(f.toOpenArray(pos, f.high), o)
      d.finish()
      doAssert o.len == data.len
    ,
  )
  var lo = newSeqUninit[byte](data.len)
  let lds = measure(
    data.len,
    proc() =
      doAssert libDecompressFrameInto(f, lo) == data.len
    ,
  )
  row(&"frame decompress ({label})", ds, lds)
  let gs = measure(
    data.len,
    proc() =
      doAssert decompressFrame(f, high(int)).len == data.len
    ,
  )
  row(&"decompressFrame ({label})", gs, lds)

proc benchData(name: string, data: seq[byte]) =
  echo &"{name}: {data.len} bytes"
  if data.len == 0:
    echo "  (empty, skipped)"
    return
  echo &"  {\"\":<34} {\"ours\":>9} {\"liblz4\":>9}   ours/liblz4"
  # Whole input as one block (the 32-bit table, 5-byte hash).
  var c: seq[byte]
  var lc: seq[byte]
  let cs = measure(
    data.len,
    proc() =
      c = compressBlock(data),
  )
  let lcs = measure(
    data.len,
    proc() =
      lc = libCompress(data),
  )
  row("block compress (one block)", cs, lcs)
  var out1 = newSeq[byte](data.len)
  let ds = measure(
    data.len,
    proc() =
      doAssert decompressBlockInto(c, out1) == data.len
    ,
  )
  let lds = measure(
    data.len,
    proc() =
      let n = LZ4_decompress_safe(c[0].addr, out1[0].addr, c.len.cint, out1.len.cint)
      doAssert n == data.len
    ,
  )
  row("block decompress (one block)", ds, lds)
  doAssert decompressBlockInto(c, out1) == data.len and out1 == data
  checkLibBlock(lc, data)
  echo &"  {\"ratio (one block)\":<34} {c.len / data.len:9.4f} {lc.len / data.len:9.4f}"
  # 64 KiB blocks (the 16-bit table), as in the default frame.
  var cparts, lparts: seq[seq[byte]]
  let cs64 = measure(
    data.len,
    proc() =
      cparts.setLen(0)
      for s in parts(data.len, 65536):
        cparts.add compressBlock(data.toOpenArray(s.a, s.b))
    ,
  )
  let lcs64 = measure(
    data.len,
    proc() =
      lparts.setLen(0)
      for s in parts(data.len, 65536):
        lparts.add libCompress(data.toOpenArray(s.a, s.b))
    ,
  )
  row("block compress (64 KiB blocks)", cs64, lcs64)
  var buf = newSeq[byte](65536)
  let ds64 = measure(
    data.len,
    proc() =
      var n = 0
      for p in cparts:
        n += decompressBlockInto(p, buf)
      doAssert n == data.len
    ,
  )
  let lds64 = measure(
    data.len,
    proc() =
      var n = 0
      for p in cparts:
        n += LZ4_decompress_safe(p[0].unsafeAddr, buf[0].addr, p.len.cint, buf.len.cint)
      doAssert n == data.len
    ,
  )
  row("block decompress (64 KiB blocks)", ds64, lds64)
  var i = 0
  for s in parts(data.len, 65536):
    let n = decompressBlockInto(cparts[i], buf)
    doAssert buf.toOpenArray(0, n - 1) == data.toOpenArray(s.a, s.b)
    checkLibBlock(lparts[i], data.toOpenArray(s.a, s.b))
    inc i
  var csum, lsum = 0
  for p in cparts:
    csum += p.len
  for p in lparts:
    lsum += p.len
  echo &"  {\"ratio (64 KiB blocks)\":<34} {csum / data.len:9.4f} {lsum / data.len:9.4f}"
  # Frames, with the default options (content checksum on) and with linked
  # blocks.
  frameRows(data, "defaults", FrameOptions())
  if data.len > 65536:
    frameRows(data, "linked", FrameOptions(blockIndependent: false))
  let xs = measure(
    data.len,
    proc() =
      discard xxh32(data),
  )
  row("XXH32", xs, 0)
  # High compression, one block (decompression is as fast as above).
  for lv in [9, 12]:
    let level = lv # a copy the closures below can capture
    if level == 12 and data.len > 16 shl 20:
      continue
    var hcOurs, hcLib: seq[byte]
    let hs = measure(
      data.len,
      proc() =
        hcOurs = compressBlock(data, level),
    )
    let lhs = measure(
      data.len,
      proc() =
        hcLib = libCompressHC(data, level),
    )
    row(&"HC level {level} compress (one block)", hs, lhs)
    checkLibBlock(hcLib, data)
    let label = "ratio (HC level " & $level & ")"
    echo &"  {label:<34} {hcOurs.len / data.len:9.4f} {hcLib.len / data.len:9.4f}"
  echo ""

proc cpuName(): string =
  ## The CPU model from the "model name" line of /proc/cpuinfo (x86 Linux;
  ## many ARM kernels have no such line), or "unknown".
  try:
    for line in lines("/proc/cpuinfo"):
      if line.startsWith("model name"):
        let parts = line.split(':', 1)
        if parts.len == 2:
          return parts[1].strip
  except IOError, OSError:
    discard
  "unknown"

when defined(gcc) or defined(clang):
  # From the compiler that actually ran, whatever --cc said (Apple's gcc is
  # clang). gcc's __VERSION__ is only the version; clang's names clang.
  {.
    emit: """/*INCLUDESECTION*/
#ifdef __clang__
static const int benchIsClang = 1;
#else
static const int benchIsClang = 0;
#endif
"""
  .}
  var ccVersion {.importc: "__VERSION__", nodecl.}: cstring
  var benchIsClang {.importc, nodecl.}: cint

proc cCompiler(): string =
  ## The C (or C++, with nim cpp) compiler and its version.
  result = (when defined(cpp): "C++, " else: "C, ")
  when defined(gcc) or defined(clang):
    if benchIsClang == 0:
      result.add "gcc "
    result.add $ccVersion
  elif defined(vcc):
    result.add "vcc"
  else:
    result.add "unknown"

const memoryManager =
  when compileOption("mm", "orc"):
    "orc"
  elif compileOption("mm", "arc"):
    "arc"
  elif compileOption("mm", "atomicArc"):
    "atomicArc"
  elif compileOption("mm", "refc"):
    "refc"
  elif compileOption("mm", "markAndSweep"):
    "markAndSweep"
  elif compileOption("mm", "boehm"):
    "boehm"
  elif compileOption("mm", "go"):
    "go"
  elif compileOption("mm", "none"):
    "none"
  else:
    "other"

proc main() =
  # The conditions of the measurement, so that results can be compared.
  let v = LZ4_versionNumber()
  echo &"Nim {NimVersion}, liblz4 {v div 10000}.{v div 100 mod 100}.{v mod 100}, ",
    &"CPU {cpuName()}"
  echo "Compiler: ", cCompiler()
  echo "Build: ",
    (when defined(danger): "-d:danger" else: "no -d:danger"),
    ", opt ",
    (
      when compileOption("opt", "speed"): "speed"
      elif compileOption("opt", "size"): "size"
      else: "none"
    ),
    ", bound checks ",
    (when compileOption("boundChecks"): "on" else: "off"),
    ", range checks ",
    (when compileOption("rangeChecks"): "on" else: "off"),
    (when defined(lz4Safe): ", -d:lz4Safe" else: ""),
    ", mm ",
    memoryManager
  echo ""
  if paramCount() > 0:
    for i in 1 .. paramCount():
      let path = paramStr(i)
      let size = getFileSize(path)
      if size > MaxInputSize:
        # The block procs, ours and liblz4's, take no more.
        echo &"{path.extractFilename}: {size} bytes"
        echo &"  (above {MaxInputSize} bytes, skipped)"
        continue
      benchData(path.extractFilename, readBytes(path))
  else:
    var corpus: seq[byte]
    for f in corpusFiles(1000):
      corpus.add readBytes(f)
    benchData("corpus (Nim stdlib sources)", corpus)
    benchData("textLike 8 MB", textLike(8 shl 20))
    benchData("mixed 8 MB", mixed(8 shl 20))

main()
