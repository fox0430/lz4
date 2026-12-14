import std/unittest
import lz4/private/[common, frameimpl]
from lz4/blocks import compressBound
import errorcheck

suite "common":
  test "little-endian helpers":
    var b = @[0xEF'u8, 0xBE, 0, 0, 0, 0, 0, 0]
    check readLE16(b, 0) == 0xBEEF'u16
    writeLE32(b, 0, 0x184D2204'u32)
    check b[0 .. 3] == @[0x04'u8, 0x22, 0x4D, 0x18]
    check readLE32(b, 0) == FrameMagic
    writeLE64(b, 0, 0x0102030405060708'u64)
    check b == @[8'u8, 7, 6, 5, 4, 3, 2, 1]
    check readLE64(b, 0) == 0x0102030405060708'u64
    var s: seq[byte]
    s.addLE32(0xDEADBEEF'u32)
    check s == @[0xEF'u8, 0xBE, 0xAD, 0xDE]

  test "raiseLz4 carries the kind":
    var raised = false
    try:
      raiseLz4(ekChecksum, "bad")
    except Lz4Error as e:
      raised = true
      check e.kind == ekChecksum
      check e.msg == "bad"
    check raised

  test "object field defaults (Nim >= 2.0)":
    type O = object
      a: int = 7

    check O().a == 7

  test "setLenNoInit grows within the capacity and beyond it":
    # With refc, Nim's string setLenUninit did not grow within the capacity.
    var s = newStringOfCap(100)
    s.add "abc"
    s.setLenNoInit(50)
    check s.len == 50 and s[0 .. 2] == "abc"
    s.setLenNoInit(2)
    check s == "ab"
    s.setLenNoInit(1000)
    check s.len == 1000 and s[0 .. 1] == "ab"
    var b = newSeqOfCap[byte](100)
    b.add [1'u8, 2, 3]
    b.setLenNoInit(50)
    check b.len == 50 and b[0 .. 2] == @[1'u8, 2, 3]
    # Neither shortening nor growing within the capacity fills the bytes:
    # with refc, Nim before 2.2.8 zero-filled both.
    b.setLenNoInit(1)
    check b == @[1'u8]
    b.setLenNoInit(3)
    check b == @[1'u8, 2, 3]
    b.setLenNoInit(1000)
    check b.len == 1000 and b[0 .. 2] == @[1'u8, 2, 3]
    var e: seq[byte]
    e.setLenNoInit(0)
    check e.len == 0
    e.setLenNoInit(5)
    check e.len == 5
    var o = "xy"
    o.addBytes([1'u8, 2])
    check o == "xy\1\2"

  test "grownCapacity grows by half but not past one buffer":
    check grownCapacity(0, 10) == 10
    check grownCapacity(100, 101) == 150
    check grownCapacity(100, 1000) == 1000
    # Where Nim would grow past MaxOneBuffer: to it, or to what is asked.
    let large = MaxOneBuffer div 3 * 2 + 3
    check grownCapacity(large, large + 1) == MaxOneBuffer
    check grownCapacity(MaxOneBuffer - 1, MaxOneBuffer) == MaxOneBuffer
    check grownCapacity(MaxOneBuffer, MaxOneBuffer + 1) == MaxOneBuffer + 1
    check grownCapacity(high(int), high(int)) == high(int)

  test "reserveExact keeps the bytes and grows to just the capacity":
    var b = @[1'u8, 2, 3]
    b.reserveExact(2)
    check b == @[1'u8, 2, 3]
    b.reserveExact(1000)
    check b == @[1'u8, 2, 3] and b.capacity == 1000
    var s = "abc"
    s.reserveExact(1000)
    check s == "abc" and s.capacity == 1000
    var e: seq[byte]
    e.reserveExact(10)
    check e.len == 0 and e.capacity == 10

  test "trimCapacity: more than a quarter unused, exactly a quarter, less":
    # Capacity 1000: 750 bytes leave exactly a quarter unused (kept), 749
    # leave more (moved to a buffer of 749).
    for (n, moved) in [
      (0, true), (3, true), (749, true), (750, false), (751, false), (1000, false)
    ]:
      var b = newSeqOfCap[byte](1000)
      for i in 0 ..< n:
        b.add byte(i)
      let cap = b.capacity
      doAssert cap == 1000
      b.trimCapacity()
      check b.len == n
      for i in 0 ..< n:
        if b[i] != byte(i):
          checkpoint "byte " & $i & " of " & $n
          fail()
          break
      if moved:
        check b.capacity == n
      else:
        check b.capacity == cap
      var s = newStringOfCap(1000)
      for i in 0 ..< n:
        s.add char(i and 0xFF)
      s.trimCapacity()
      check s.len == n
      if moved:
        # Strings may get a few bytes more (7 at least with refc).
        check s.capacity < max(n + 8, 16)
      else:
        check s.capacity >= 1000

  test "trimCapacity moves only a mostly unused buffer":
    var b = newSeqOfCap[byte](1000)
    b.add [1'u8, 2, 3]
    b.trimCapacity()
    check b == @[1'u8, 2, 3] and b.capacity < 1000
    var s = newStringOfCap(1000)
    s.add "abc"
    s.trimCapacity()
    check s == "abc" and s.capacity < 1000
    var full = newSeqOfCap[byte](1000)
    full.setLen(800)
    let cap = full.capacity
    full.trimCapacity()
    check full.len == 800 and full.capacity == cap
    var e = newSeqOfCap[byte](10)
    e.trimCapacity()
    check e.len == 0

proc refCount(virt: openArray[byte], pIn, pMatch, pInLimit: int): int =
  ## The equal bytes at pIn and pMatch, one at a time.
  while pIn + result < pInLimit and virt[pIn + result] == virt[pMatch + result]:
    inc result

proc countOne(src: openArray[byte], a, b, lim: int, fast: static bool): int =
  readers(src, [], sgOne, fast)
  countMatch(a, b, lim, sgOne)

proc countTwo(src, dict: openArray[byte], a, b, lim: int, fast: static bool): int =
  readers(src, dict, sgTwo, fast)
  countMatch(a, b, lim, sgTwo)

when sizeof(int) == 8:
  proc countAbsolute(src: openArray[byte], a, b, lim: int): int =
    readers(src, [], sgOne, true, absolute = true)
    let base = cast[int](bytesOf(src))
    countMatch(base + a, base + b, base + lim, sgOne)

# In procs: the templates emit an asm statement, which C does not allow at
# the top level, where the test bodies are.

proc lengthBytes(n0: int): seq[byte] =
  ## What writeLengthBytes writes for `n0`.
  result = newSeq[byte](n0 div 255 + 1)
  var op = 0
  template wb(i: int, v: byte) =
    result[i] = v

  writeLengthBytes(wb, op, n0)
  doAssert op == result.len

proc lastLiterals(
    src: openArray[byte], lastRun, olimit, room: int
): (bool, int, seq[byte]) =
  ## writeLastLiterals of src[0 ..< lastRun] into `room` bytes of 0xEE:
  ## whether it fit, the end position and the bytes.
  var o = newSeq[byte](room)
  for i in 0 ..< o.len:
    o[i] = 0xEE
  var op = 0
  template wb(i: int, v: byte) =
    o[i] = v

  template dstAddr(i: int): pointer =
    o[i].addr

  template srcAddr(i: int): pointer =
    src[i].unsafeAddr

  let ok = writeLastLiterals(wb, dstAddr, srcAddr, op, 0, lastRun, olimit)
  (ok, op, o)

suite "common: format helpers":
  test "checkOneBuffer and dictTail":
    checkOneBuffer(0)
    check MaxOneBuffer == high(int) div 2
    checkOneBuffer(MaxOneBuffer)
    expectKind ekLimitExceeded:
      checkOneBuffer(MaxOneBuffer + 1)
    checkBufferLen(0)
    checkBufferLen(MaxOneBuffer)
    expectKind ekLimitExceeded:
      checkBufferLen(MaxOneBuffer + 1)
    when sizeof(int) == 4:
      check MaxOneBuffer == (1 shl 30) - 1
    check dictTail(0) == 0
    check dictTail(WindowSize) == 0
    check dictTail(WindowSize + 1) == 1
    check dictTail(200_000) == 200_000 - WindowSize

  test "unaligned loads and stores":
    var b = newSeq[byte](11)
    for i in 0 ..< b.len:
      b[i] = byte(i + 1)
    let p = bytesOf(b)
    for i in 0 .. 3: # every alignment
      check loadLE16(p, i) == readLE16(b, i)
      check loadLE32(p, i) == readLE32(b, i)
      check loadLE64(p, i) == readLE64(b, i)
    storeLE16(p, 3, 0xBEEF'u16)
    check b[2 .. 5] == @[3'u8, 0xEF, 0xBE, 6]

  test "writeLengthBytes around multiples of 255":
    for n0 in 0 .. 1100:
      var want: seq[byte]
      for _ in 0 ..< n0 div 255:
        want.add 255
      want.add byte(n0 mod 255)
      if lengthBytes(n0) != want:
        checkpoint "n0 = " & $n0
        fail()
        break

  test "extraLengthBytes counts what writeLengthBytes writes":
    var ns: seq[int]
    for n in 0 .. 1100:
      ns.add n
    for k in [1_000, 100_000, 8_000_000]:
      for d in -1 .. 1:
        ns.add 255 * k + RunMask + d
    ns.add MaxInputSize
    for n in ns:
      let want =
        if n >= RunMask:
          lengthBytes(n - RunMask).len
        else:
          0
      if extraLengthBytes(n) != want:
        checkpoint "n = " & $n
        fail()
        break

  test "blockBound is compressBound in range":
    for n in [0, 1, 254, 255, 256, 65536, LegacyBlockSize, MaxInputSize]:
      check blockBound(n) == compressBound(n)
    check LegacyMaxStored == compressBound(LegacyBlockSize)

  test "legacyBound is the sum over the blocks, at most the old bound":
    proc perBlock(n: int): int =
      result = 4
      var left = n
      while left > 0:
        let b = min(left, LegacyBlockSize)
        result += 4 + compressBound(b)
        left -= b

    proc oldBound(n: int): int =
      let nblocks = (n + LegacyBlockSize - 1) div LegacyBlockSize
      4 + nblocks * (4 + 16) + n + n div 255

    var ns = @[0, 1, 255, 65536]
    for k in 1 .. 4:
      for d in -1 .. 1:
        ns.add k * LegacyBlockSize + d
    for n in ns:
      check legacyBound(n) == perBlock(n)
      check legacyBound(n) <= oldBound(n)
    check legacyBound(MaxOneBuffer) > MaxOneBuffer # no overflow

  test "writeLastLiterals with exactly the room it needs, and one byte less":
    var src = newSeq[byte](600)
    for i in 0 ..< src.len:
      src[i] = byte(i * 7)
    for lastRun in 0 .. 600:
      let ext =
        if lastRun >= RunMask:
          1 + (lastRun - RunMask) div 255
        else:
          0
      let need = 1 + ext + lastRun
      for olimit in [need, need - 1]:
        let (ok, op, o) = lastLiterals(src, lastRun, olimit, need + 8)
        var good = ok == (olimit == need)
        if ok:
          good =
            good and op == need and int(o[0] shr 4) == min(lastRun, RunMask) and
            o[need - lastRun ..< need] == src[0 ..< lastRun] and o[need] == 0xEE
        else:
          good = good and op == 0 and o[0] == 0xEE
        if not good:
          checkpoint "lastRun " & $lastRun & ", olimit " & $olimit
          fail()

  test "countMatch: one buffer, every start, match and limit":
    # Period 5: runs of equal bytes of every length up to the limit.
    var src = newSeq[byte](72)
    for i in 0 ..< src.len:
      src[i] = byte(i mod 5)
    src[50] = 9 # a mismatch inside a long run
    for a in 1 ..< 48:
      for b in 0 ..< a:
        for lim in a .. min(src.len, a + 24):
          let want = refCount(src, a, b, lim)
          var got = @[countOne(src, a, b, lim, false), countOne(src, a, b, lim, true)]
          when sizeof(int) == 8:
            got.add countAbsolute(src, a, b, lim)
          for g in got:
            if g != want:
              checkpoint "a " & $a & ", b " & $b & ", lim " & $lim & ": " & $g &
                " instead of " & $want
              fail()

  test "countMatch: a match that starts in the dictionary and goes on in src":
    # Positions below dict.len are in `dict`; the match crosses its end.
    var dict = newSeq[byte](20)
    for i in 0 ..< dict.len:
      dict[i] = byte(i mod 4)
    var src = newSeq[byte](48)
    for i in 0 ..< src.len:
      src[i] = byte((i + dict.len) mod 4)
    src[30] = 9
    let virt = dict & src
    for a in dict.len ..< dict.len + 36:
      for b in 0 ..< a:
        for lim in a .. min(virt.len, a + 24):
          let want = refCount(virt, a, b, lim)
          for g in [
            countTwo(src, dict, a, b, lim, false), countTwo(src, dict, a, b, lim, true)
          ]:
            if g != want:
              checkpoint "a " & $a & ", b " & $b & ", lim " & $lim & ": " & $g &
                " instead of " & $want
              fail()

suite "common: FrameCompressor":
  test "a fast linked frame with a dictionary needs it before its first block":
    # init leaves the table for the dictionary to set: what the frame
    # before left in it must not reach a block.
    var src = newSeq[byte](3000)
    for i, b in src.mpairs:
      b = byte((i * 7 + i div 13) mod 61)
    let dictLen = 1000
    var dst = newSeq[byte](src.len + 8)
    var used: FrameCompressor
    used.init(0, linked = true, withDict = false)
    discard writeBlock(dst, 0, src, 0, src.len, used, false)
    used.init(0, linked = true, withDict = true)
    expect AssertionDefect:
      discard writeBlock(dst, 0, src, dictLen, src.len, used, false)
    used.init(0, linked = true, withDict = true)
    used.setDictionary(src, dictLen)
    let n = writeBlock(dst, 0, src, dictLen, src.len, used, false)
    var fresh: FrameCompressor
    fresh.init(0, linked = true, withDict = true)
    fresh.setDictionary(src, dictLen)
    var want = newSeq[byte](src.len + 8)
    check writeBlock(want, 0, src, dictLen, src.len, fresh, false) == n
    check dst[0 ..< n] == want[0 ..< n]
