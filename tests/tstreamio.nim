## The std/streams adapters.

import std/[streams, strutils, unittest]
import lz4, lz4/streamio
from lz4/private/common import readLE32
import datagen, errorcheck, blockutil

var
  flushes = 0
  readCalls = 0
  readGoodCalls = 1
  readReturnsTooMuch = false
  readSourceAddr: pointer
  readSourceLen: int
  readPos = 0

proc countFlush(
    s: Stream
) {.nimcall, raises: [IOError, OSError], tags: [WriteIOEffect], gcsafe.} =
  inc flushes

proc countingStream(): StringStream =
  ## A string stream that counts the calls to `flush` in `flushes`.
  result = newStringStream()
  result.flushImpl = countFlush

proc fakeRead(
    s: Stream, buffer: pointer, bufLen: int
): int {.nimcall, raises: [IOError, OSError], tags: [ReadIOEffect], gcsafe.} =
  ## Returns the next bytes from `readSourceAddr` on the first
  ## `readGoodCalls` reads (counted in `readCalls`) and -1 on the next ones.
  ## With `readReturnsTooMuch`, reports one byte more than the buffer
  ## instead.
  inc readCalls
  if readReturnsTooMuch:
    return bufLen + 1
  if readCalls > readGoodCalls:
    return -1
  let n = min(bufLen, readSourceLen - readPos)
  if n > 0:
    copyMem(buffer, cast[ptr UncheckedArray[byte]](readSourceAddr)[readPos].addr, n)
    readPos += n
  return n

proc startFakeRead(source: openArray[byte], goodCalls = 1) =
  ## Makes `fakeRead` return `source` over its first `goodCalls` reads.
  readCalls = 0
  readGoodCalls = goodCalls
  readPos = 0
  readSourceAddr =
    if source.len > 0:
      source[0].addr
    else:
      nil
  readSourceLen = source.len

proc resetFakeRead() =
  startFakeRead([])
  readGoodCalls = 1
  readReturnsTooMuch = false

suite "std/streams adapters":
  test "round trip through string streams":
    for data in [newSeq[byte](), textLike(100), mixed(1_000_000, 211)]:
      for opts in [FrameOptions(), FrameOptions(blockIndependent: false, level: 9)]:
        let input = newStringStream(toString(data))
        let packed = newStringStream()
        compressStream(input, packed, opts, bufferSize = 7777)
        check decompress(packed.data, high(int)) == toString(data)
        packed.setPosition(0)
        let output = newStringStream()
        decompressStream(packed, output, high(int64), bufferSize = 1000)
        check output.data == toString(data)

  test "content size and dictionaries":
    let data = textLike(50_000, 212)
    let packed = newStringStream()
    compressStream(
      newStringStream(toString(data)),
      packed,
      FrameOptions(writeContentSize: true),
      data.len,
    )
    check decompress(packed.data, high(int)) == toString(data)
    let dict = textLike(30_000, 213)
    let withDict = newStringStream()
    compressStream(
      newStringStream(toString(data)),
      withDict,
      dict,
      FrameOptions(blockIndependent: false),
    )
    check decompressFrame(toBytes(withDict.data), dict, high(int)) == data
    withDict.setPosition(0)
    let output = newStringStream()
    decompressStream(withDict, output, dict, high(int64))
    check output.data == toString(data)

  test "an error keeps the blocks decoded before it, whatever the buffer size":
    # 64 KiB blocks with checksums; the 40th is corrupted.
    let data = mixed(3_000_000, 214)
    var f = compressFrame(data, FrameOptions(blockChecksum: true))
    var info: FrameInfo
    var p = readFrameInfo(f, info)
    for _ in 0 ..< 39:
      p += 4 + int(readLE32(f, p) and 0x7FFF_FFFF'u32) + 4
    f[p + 4] = f[p + 4] xor 1
    let good = toString(data[0 ..< 39 * 65536])
    for bufferSize in [1000, 65536, 1 shl 20, f.len]:
      let output = newStringStream()
      expectKind ekChecksum:
        decompressStream(
          newStringStream(toString(f)), output, high(int64), bufferSize = bufferSize
        )
      let same = output.data == good
      if not same:
        checkpoint "bufferSize " & $bufferSize & ": " & $output.data.len & " bytes"
      check same

  test "an output stream that fails does not hide a decoding error":
    proc failWrite(
        s: Stream, buffer: pointer, bufLen: int
    ) {.nimcall, raises: [IOError, OSError], tags: [WriteIOEffect], gcsafe.} =
      raise newException(IOError, "the output is full")

    # The second block is corrupted. The first one is written when the
    # error is raised, and that write fails.
    let data = mixed(300_000, 215)
    var f = compressFrame(data, FrameOptions(blockChecksum: true))
    var info: FrameInfo
    var p = readFrameInfo(f, info)
    p += 4 + int(readLE32(f, p) and 0x7FFF_FFFF'u32) + 4
    f[p + 4] = f[p + 4] xor 1
    expectKind ekChecksum:
      decompressStream(
        newStringStream(toString(f)),
        Stream(writeDataImpl: failWrite),
        high(int64),
        bufferSize = f.len,
      )

  test "a wrong content size leaves the start of the frame":
    # Found only as the input is read: the blocks before it are written.
    let data = mixed(300_000, 216)
    for size in [100_000, 400_000]:
      let output = newStringStream()
      expectKind ekInvalidArgument:
        compressStream(
          newStringStream(toString(data)),
          output,
          FrameOptions(writeContentSize: true),
          size,
        )
      check output.data.len > 0
      expectKind ekMalformed:
        discard decompress(output.data, high(int))

  test "errors":
    let bad = newStringStream("not lz4 data")
    expectKind ekMalformed:
      decompressStream(bad, newStringStream(), high(int64))
    let f = compress("hello hello hello hello")
    expectKind ekMalformed:
      decompressStream(
        newStringStream(f[0 ..< f.len - 2]), newStringStream(), high(int64)
      )
    expectKind ekLimitExceeded:
      decompressStream(newStringStream(f), newStringStream(), maxOutputSize = 3)
    expectKind ekInvalidArgument:
      compressStream(newStringStream("x"), newStringStream(), bufferSize = 0)
    expectKind ekInvalidArgument:
      compressStream(
        newStringStream("x"), newStringStream(), FrameOptions(writeContentSize: true)
      )

  test "compressStream writes one frame, as FrameEncoder does":
    # FrameEncoder makes the same bytes however its input is cut, so the
    # result does not depend on bufferSize.
    for data in [newSeq[byte](), textLike(100, 217), mixed(500_000, 218)]:
      for opts in [
        FrameOptions(),
        FrameOptions(blockIndependent: false, blockChecksum: true, level: 9),
      ]:
        let want = toString(encodeFrame(data, opts))
        for bufferSize in [1, 4096, 1 shl 20]:
          if bufferSize == 1 and data.len > 1000:
            continue
          let packed = newStringStream()
          compressStream(
            newStringStream(toString(data)), packed, opts, bufferSize = bufferSize
          )
          check packed.data == want

  test "decompressStream reads every frame of the input":
    let a = textLike(3000, 219)
    let b = mixed(200_000, 220)
    var stream = compressFrame(a)
    stream.add le32(0x184D2A50'u32)
    stream.add le32(3)
    stream.add [7'u8, 7, 7]
    stream.add compressFrame(b, FrameOptions(blockIndependent: false))
    stream.add compressLegacyFrame(a)
    let want = toString(a & b & a)
    for bufferSize in [1, 777, 1 shl 20]:
      let output = newStringStream()
      decompressStream(
        newStringStream(toString(stream)), output, high(int64), bufferSize
      )
      check output.data == want

  test "an input stream that fails raises IOError":
    # A negative readData result is not the end of the input.
    let data = mixed(100_000, 222)
    let frame = compressFrame(data)
    let big = mixed(500_000, 223)
    let bigFrame = compressFrame(big)
    try:
      # The first read succeeds: an incomplete frame is left.
      startFakeRead(data)
      let packed = newStringStream()
      expect IOError:
        compressStream(Stream(readDataImpl: fakeRead), packed)
      check packed.data.len >= 4
      check readLE32(packed.data.toOpenArrayByte(0, 3), 0) == 0x184D2204'u32
      expectKind ekMalformed:
        decompressStream(newStringStream(packed.data), newStringStream(), high(int64))

      # The first read fails: nothing is written.
      startFakeRead(data, goodCalls = 0)
      let empty = newStringStream()
      expect IOError:
        compressStream(Stream(readDataImpl: fakeRead), empty)
      check readCalls == 1
      check empty.data == ""

      # The content decoded before the failing read is in the output: the
      # whole frame, or the blocks before a read that fails mid-frame. That
      # read comes after the end of the first block, before the last one.
      var info: FrameInfo
      let header = readFrameInfo(bigFrame, info)
      let firstBlockEnd =
        header + 4 + int(readLE32(bigFrame, header) and 0x7FFF_FFFF'u32)
      let midCalls = firstBlockEnd div 1000 + 1
      doAssert midCalls * 1000 < bigFrame.len - 4
      for (source, want, bufferSize, goodCalls, whole) in [
        (frame, data, frame.len, 1, true), (bigFrame, big, 1000, midCalls, false)
      ]:
        startFakeRead(source, goodCalls)
        let output = newStringStream()
        expect IOError:
          decompressStream(
            Stream(readDataImpl: fakeRead), output, high(int64), bufferSize
          )
        if whole:
          check output.data == toString(want)
        else:
          check output.data.len > 0
          check output.data.len < want.len
          check toString(want).startsWith(output.data)
    finally:
      resetFakeRead()

  when not compileOption("panics"):
    test "an input stream that overfills the buffer fails a doAssert":
      # The stream may already have written past the buffer: a Defect.
      readReturnsTooMuch = true
      try:
        expect AssertionDefect:
          compressStream(Stream(readDataImpl: fakeRead), newStringStream())
        expect AssertionDefect:
          decompressStream(
            Stream(readDataImpl: fakeRead), newStringStream(), high(int64)
          )
      finally:
        resetFakeRead()

  test "output is flushed once on success, not on an error":
    let data = mixed(300_000, 221)
    let packed = countingStream()
    flushes = 0
    compressStream(newStringStream(toString(data)), packed)
    check flushes == 1
    let output = countingStream()
    flushes = 0
    decompressStream(newStringStream(packed.data), output, high(int64))
    check flushes == 1
    check output.data == toString(data)

    flushes = 0
    expectKind ekInvalidArgument:
      compressStream(
        newStringStream(toString(data)),
        countingStream(),
        FrameOptions(writeContentSize: true),
        100,
      )
    check flushes == 0
    flushes = 0
    expectKind ekMalformed:
      decompressStream(
        newStringStream(packed.data[0 ..< packed.data.len - 10]),
        countingStream(),
        high(int64),
      )
    check flushes == 0
    flushes = 0
    expectKind ekLimitExceeded:
      decompressStream(newStringStream(packed.data), countingStream(), 1000)
    check flushes == 0
