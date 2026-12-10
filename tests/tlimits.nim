## The limit of one buffer (MaxOneBuffer), lowered to 32 MiB by
## tests/config.nims: with 32-bit ints it is just under 1 GiB, which the
## other tests cannot reach, and with 64-bit ones it cannot be reached at
## all. Here the paths for it run with 64-bit ints too: the growth of a
## buffer capped at the limit, the encoder's checks of its output, and the
## decoder that stops before a block that does not fit and goes on once
## the output is emptied.

import std/unittest
import lz4
from lz4/private/common import MaxOneBuffer, capsGrowth, setLenNoInit
import errorcheck

static:
  doAssert MaxOneBuffer == 32 shl 20, "build with tests/config.nims"
  doAssert capsGrowth

proc pattern(n: int, start = 0): seq[byte] =
  ## Compressible content: byte i is (start + i) mod 7.
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte((start + i) mod 7)

proc noise(n: int, seed: uint32): seq[byte] =
  ## Incompressible content (xorshift).
  result = newSeqUninit[byte](n)
  var x = seed
  for i in 0 ..< n:
    x = x xor (x shl 13)
    x = x xor (x shr 17)
    x = x xor (x shl 5)
    result[i] = byte(x and 0xFF)

proc frameOf(content: int): seq[byte] =
  ## A frame of `content` bytes in 4 MiB blocks without a content size, so
  ## that the decoder cannot know the frame's length.
  compressFrame(
    pattern(content), FrameOptions(blockSize: bs4MiB, writeContentSize: false)
  )

proc filled(len: int): seq[byte] =
  ## An output already holding `len` bytes.
  newSeqUninit[byte](len)

proc isPattern(s: openArray[byte], start: int): bool =
  for i in 0 ..< s.len:
    if s[i] != byte((start + i) mod 7):
      return false
  true

suite "buffer growth":
  test "growth stops at the limit":
    # Nim would grow by half, past MaxOneBuffer.
    var s = newSeqUninit[byte](MaxOneBuffer div 10 * 8)
    s.setLenNoInit(s.len + 1)
    check s.capacity == MaxOneBuffer
    var t = newString(MaxOneBuffer div 10 * 8)
    t.setLenNoInit(t.len + 1)
    check t.capacity == MaxOneBuffer

  test "a buffer past the limit cannot be made":
    expectKind ekLimitExceeded:
      discard compressFrame(noise(MaxOneBuffer, 1))
    expectKind ekLimitExceeded:
      discard compressBlock(noise(MaxOneBuffer, 2))

  test "the largest frame fits":
    # Incompressible input whose frame bound is MaxOneBuffer exactly: 8
    # blocks of 4 MiB, the header and the checksums.
    let opts =
      FrameOptions(blockSize: bs4MiB, blockChecksum: true, contentChecksum: true)
    let n = MaxOneBuffer - 19 - 8 * 8 - 8
    let src = noise(n, 3)
    let f = compressFrame(src, opts)
    check decompressFrame(f, high(int)) == src
    expectKind ekLimitExceeded:
      discard compressFrame(noise(n + 1, 3), opts)

  test "an HC block and its dictionary past the limit":
    let src = pattern(MaxOneBuffer - 1000)
    let dict = noise(64 * 1024, 4)
    var dst = newSeqUninit[byte](compressBound(src.len))
    expectError ekLimitExceeded, "the dictionary and the block do not fit":
      discard compressBlockInto(src, dict, dst, level = 9)

suite "FrameEncoder near the limit":
  test "write, flush and finish":
    var e = initFrameEncoder(FrameOptions(contentChecksum: true))
    var output = filled(MaxOneBuffer - 100)
    expectKind ekLimitExceeded:
      e.write(pattern(2000), output)
    check output.len == MaxOneBuffer - 100 # nothing appended
    e.write(pattern(5), output)
    output.setLen(MaxOneBuffer - 20)
    e.flush(output)
    output.setLen(MaxOneBuffer - 8)
    e.flush(output) # nothing pending
    e.finish(output)
    check output.len == MaxOneBuffer

  test "finish without room for the end":
    var e = initFrameEncoder(FrameOptions(contentChecksum: true))
    var output = filled(MaxOneBuffer - 100)
    e.write(pattern(5), output) # the header
    output.setLen(MaxOneBuffer - 7)
    expectKind ekLimitExceeded:
      e.finish(output)
    # The encoder can go on.
    output.setLen(0)
    e.finish(output)
    check output.len > 0

suite "FrameDecoder near the limit":
  test "stops before a block that does not fit, then goes on":
    let frame = frameOf(6 shl 20)
    var output = filled(MaxOneBuffer - (5 shl 20))
    let base = output.len
    var d = initFrameDecoder(high(int64))
    var pos = d.feed(frame, output) # the header
    let n = d.feed(frame.toOpenArray(pos, frame.high), output)
    # The first block fits; the second does not.
    check n > 0
    check pos + n < frame.len
    check output.len - base == 4 shl 20
    check output.toOpenArray(base, output.high).isPattern(0)
    pos += n
    expectKind ekLimitExceeded:
      discard d.feed(frame.toOpenArray(pos, frame.high), output)
    check output.len == base + (4 shl 20)
    output.setLen(0)
    while pos < frame.len:
      pos += d.feed(frame.toOpenArray(pos, frame.high), output)
    d.finish()
    check output.len == 2 shl 20
    check output.isPattern(4 shl 20)

  test "a block in pieces is given back when it does not fit":
    let frame = frameOf(6 shl 20)
    var output = filled(MaxOneBuffer - (5 shl 20))
    let base = output.len
    var d = initFrameDecoder(high(int64))
    var pos = 0
    var stalls = 0
    var content: seq[byte]
    while pos < frame.len:
      let last = min(pos + 1000, frame.len) - 1
      try:
        pos += d.feed(frame.toOpenArray(pos, last), output)
      except Lz4Error as e:
        check e.kind == ekLimitExceeded
        inc stalls
        content.add output.toOpenArray(base, output.high)
        output.setLen(base)
    d.finish()
    content.add output.toOpenArray(base, output.high)
    check stalls == 1
    check content.len == 6 shl 20
    check content.isPattern(0)

  test "linked blocks keep their history across a stall":
    let src = noise(1 shl 20, 5) & noise(1 shl 20, 5) & noise(1 shl 20, 5)
    let frame = compressFrame(
      src,
      FrameOptions(blockSize: bs1MiB, blockIndependent: false, writeContentSize: false),
    )
    var output = filled(MaxOneBuffer - (3 shl 19)) # 1.5 MiB of room
    let base = output.len
    var d = initFrameDecoder(high(int64))
    var pos = 0
    var content: seq[byte]
    while pos < frame.len:
      try:
        pos += d.feed(frame.toOpenArray(pos, frame.high), output)
      except Lz4Error as e:
        check e.kind == ekLimitExceeded
        content.add output.toOpenArray(base, output.high)
        output.setLen(base)
    d.finish()
    content.add output.toOpenArray(base, output.high)
    check content == src

  test "an uncompressed block that does not fit":
    let src = noise(3 shl 20, 6)
    let frame = compressFrame(src, FrameOptions(blockSize: bs4MiB, blockChecksum: true))
    var output = filled(MaxOneBuffer - (1 shl 20))
    var d = initFrameDecoder(high(int64))
    var pos = d.feed(frame, output) # the header
    # The block's header only: its data does not fit.
    check d.feed(frame.toOpenArray(pos, frame.high), output) == 4
    pos += 4
    check output.len == MaxOneBuffer - (1 shl 20)
    expectKind ekLimitExceeded:
      discard d.feed(frame.toOpenArray(pos, frame.high), output)
    output.setLen(0)
    check d.feed(frame.toOpenArray(pos, frame.high), output) == frame.len - pos
    d.finish()
    check output == src

  test "an empty block fits in an output past the limit":
    # An empty uncompressed block with its checksum (XXH32 of nothing),
    # before the end mark of an empty frame.
    var frame = compressFrame(
      newSeq[byte](), FrameOptions(blockChecksum: true, contentChecksum: false)
    )
    frame =
      frame[0 ..< frame.len - 4] & @[0'u8, 0, 0, 0x80, 0x05, 0x5D, 0xCC, 0x02] &
      frame[frame.len - 4 .. ^1]
    var output = filled(MaxOneBuffer + 10)
    var d = initFrameDecoder(high(int64))
    var pos = 0
    while pos < frame.len:
      pos += d.feed(frame.toOpenArray(pos, frame.high), output)
    d.finish()
    check output.len == MaxOneBuffer + 10

  test "an invalid block that does not fit is still invalid":
    var frame = frameOf(4 shl 20)
    let size = int(frame[7]) or int(frame[8]) shl 8 or int(frame[9]) shl 16
    for i in 11 + size - 40 ..< 11 + size - 5:
      frame[i] = 0xFF
    var output = filled(MaxOneBuffer - 100)
    var d = initFrameDecoder(high(int64))
    let pos = d.feed(frame, output)
    expectKind ekMalformed:
      discard d.feed(frame.toOpenArray(pos, frame.high), output)

  test "an offset of 0 after 3 MiB is invalid near the limit":
    # 3 MiB of valid sequences in a block, then an offset of 0.
    let hdr = frameOf(5 shl 20)[0 .. 6]
    var blk = @[0x1F'u8, ord('a').byte, 1, 0]
    for i in 0 ..< 12000:
      blk.add 0xFF
    blk.add 0
    blk.add [0x1F'u8, ord('b').byte, 0, 0, 0]
    blk.add [0x10'u8, ord('c').byte]
    var frame = hdr
    frame.add [
      byte(blk.len and 0xFF), byte(blk.len shr 8 and 0xFF), byte(blk.len shr 16), 0
    ]
    frame.add blk
    frame.add [0'u8, 0, 0, 0, 0, 0, 0, 0]
    expectKind ekMalformed:
      discard decompressFrame(frame, high(int))
    var output = filled(MaxOneBuffer - (1 shl 20))
    var d = initFrameDecoder(high(int64))
    let pos = d.feed(frame, output)
    expectKind ekMalformed:
      discard d.feed(frame.toOpenArray(pos, frame.high), output)
