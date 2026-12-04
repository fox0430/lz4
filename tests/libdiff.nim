## Differential checks against liblz4 that compare what each side accepts,
## not only the output when both accept. Shared by the lf_diff_* fuzz
## targets and tests/tinterop_lib.nim.
##
## The decoders accept a little more than liblz4, by design: they do not
## enforce end rules 2 and 3 of the block format (see `breaksEndRules`), and
## they read legacy frames, which LZ4F does not. liblz4 accepts offset 0,
## which the decoders reject. Every other difference fails.
##
## liblz4 checks the end rules only on some code paths, which change from
## version to version. With 1.10.0 (the version CI links), `liblz4Verdict`
## replays them, and liblz4 must accept exactly the blocks it says. With
## another version, a block that liblz4 rejects and we accept only has to
## break an end rule.

import std/strutils
import lz4
import clz4, fuzzutil

let exactModel* = LZ4_versionNumber() == 11000
  ## Whether liblz4 is 1.10.0, whose checks `liblz4Verdict` replays. The
  ## model holds whether or not liblz4 was built with its fast decode loop
  ## (LZ4_FAST_DEC_LOOP, on only for some targets): the loop skips the end
  ## checks for the same literals as the shortcut of the safe loop (those
  ## shorter than 15 that start 17 bytes or more before the end of the
  ## input), and it runs only while the output is far enough from the end
  ## of the buffer for its matches to keep the end rules anyway.

const
  MfLimit = 12 ## MFLIMIT
  LastLiterals = 5 ## LASTLITERALS
  FastLoopSafeDistance = 64 ## FASTLOOP_SAFE_DISTANCE

proc breaksEndRules*(blk: openArray[byte], cap: int): bool =
  ## Whether `blk`, a block that the decoders accept with room for `cap`
  ## bytes, breaks one of the end rules that some version of liblz4 checks
  ## against the end of its buffer (of `cap` bytes) and of the input: a
  ## sequence other than the last ends its literals less than MFLIMIT (12)
  ## bytes before the end of the buffer or 8 bytes before the end of the
  ## input, the extension bytes of its match length less than 6 bytes
  ## before the end of the input, or its match less than LASTLITERALS (5)
  ## bytes before the end of the buffer. With no room, only `[0]` keeps
  ## them.
  let n = blk.len
  if cap == 0:
    return n != 1 or blk[0] != 0
  var ip, op = 0
  while ip < n:
    let token = int(blk[ip])
    inc ip
    var lit = token shr 4
    if lit == 15:
      while ip < n:
        let b = int(blk[ip])
        inc ip
        lit += b
        if b != 255:
          break
    ip += lit
    op += lit
    if ip >= n:
      return false
    if op > cap - MfLimit or ip > n - 8:
      return true
    ip += 2
    var m = token and 15
    if m == 15:
      while ip < n:
        let b = int(blk[ip])
        inc ip
        m += b
        if b != 255:
          break
      if ip > n - 6:
        return true
    op += m + 4
    if op > cap - LastLiterals:
      return true
  true

type
  History* = enum
    ## What a match that reaches before the start of the block refers to,
    ## for LZ4_decompress_generic.
    hiNone ## nothing (LZ4_decompress_safe): such a match is invalid
    hiExtDict ## a dictionary in a buffer of its own (_usingDict)
    hiUnknown
      ## the previous blocks of a linked LZ4F frame: right before the block
      ## (a prefix) or not (an external dictionary), depending on where
      ## LZ4F decodes the block

  LibVerdict* = enum
    lvReject
    lvAccept
    lvEither ## depends on where the history is (hiUnknown)

  Agreement* = enum
    ## How the two sides judged an input, once checked.
    agBothReject
    agOnlyLib ## liblz4 accepts offset 0, which we reject
    agOnlyOurs ## liblz4 checks an end rule (or a legacy frame)
    agBoth ## with the same output

proc liblz4Verdict*(blk: openArray[byte], cap: int, history: History): LibVerdict =
  ## Whether LZ4_decompress_safe(_usingDict), with room for `cap` bytes,
  ## accepts `blk`, a block that the decoders of this library accept with
  ## the same room. It replays the checks of LZ4_decompress_generic (lz4.c
  ## 1.10.0) that the decoders do not make: the end rules of the format,
  ## which liblz4 checks against the end of the buffer and of the input,
  ## and only on some code paths.
  ##
  ## When checked, a sequence other than the last must end its literals at
  ## least MFLIMIT (12) bytes before the end of the buffer and 8 bytes
  ## before the end of the input, and its match LASTLITERALS (5) bytes
  ## before the end of the buffer. The extension bytes of a match length
  ## must end at least 4 bytes before the end of the input. Not checked:
  ##
  ## - In the fast loop, which runs first while the output stays 64 bytes
  ##   away from the end of the buffer: literals shorter than 15 that start
  ##   at least 17 bytes before the end of the input, longer ones that end
  ##   32 bytes before both ends, and matches.
  ## - In the shortcut of the safe loop, while the output is 32 bytes away
  ##   from the end of the buffer: literals shorter than 15 that start more
  ##   than 16 bytes before the end of the input, then a match shorter than
  ##   19 bytes at offset 8 or more within the buffer (or the prefix).
  ##
  ## With no room, only the block `[0]` is accepted; an empty block never
  ## is.
  let n = blk.len
  if cap == 0:
    return if n == 1 and blk[0] == 0: lvAccept else: lvReject
  if n == 0:
    return lvReject
  var ip, op = 0
  var either = false
  var fast = cap >= FastLoopSafeDistance
  while ip < n:
    let token = int(blk[ip])
    inc ip
    var lit = token shr 4
    var checkLits = true
    var shortcut = false
    if not fast and lit != 15 and ip < n - 16 and op <= cap - 32:
      shortcut = true
      checkLits = false
    if lit == 15:
      # read_variable_length(&ip, iend - RUN_MASK, 1)
      if ip >= n - 15:
        return lvReject
      while true:
        let b = int(blk[ip])
        inc ip
        lit += b
        if ip > n - 15:
          return lvReject
        if b != 255:
          break
    if fast:
      if token shr 4 == 15:
        if op + lit <= cap - 32 and ip + lit <= n - 32:
          checkLits = false
        else:
          fast = false
      elif ip <= n - 17:
        checkLits = false
      else:
        fast = false
    if checkLits and (op + lit > cap - MfLimit or ip + lit > n - 8):
      # The last sequence, or an error.
      if ip + lit != n or op + lit > cap:
        return lvReject
      return if either: lvEither else: lvAccept
    ip += lit
    op += lit
    if ip + 2 > n:
      return lvReject
    let offset = int(blk[ip]) or (int(blk[ip + 1]) shl 8)
    ip += 2
    var m = token and 15
    if shortcut and m != 15 and offset >= 8:
      # The second stage of the shortcut copies the match without a check
      # when it is in the buffer (or the prefix).
      let unchecked =
        if offset <= op:
          true
        else:
          case history
          of hiNone, hiExtDict:
            false
          of hiUnknown:
            if op + m + 4 > cap - LastLiterals:
              either = true
            true
      if unchecked:
        op += m + 4
        continue
    if m == 15:
      # read_variable_length(&ip, iend - LASTLITERALS + 1, 0)
      while true:
        if ip >= n:
          return lvReject
        let b = int(blk[ip])
        inc ip
        m += b
        if ip > n - 4:
          return lvReject
        if b != 255:
          break
    m += 4
    if fast and op + m >= cap - FastLoopSafeDistance:
      fast = false
    if not fast and op + m > cap - LastLiterals:
      return lvReject
    op += m
  lvReject

proc checkBlockAgainstLib*(
    src: openArray[byte], cap: int, dict: openArray[byte] = [], useDict = false
): Agreement {.discardable.} =
  ## Decodes `src` with decompressBlockInto and with LZ4_decompress_safe
  ## (or the _usingDict versions with `dict`, when `useDict`), into buffers
  ## of `cap` bytes. When we reject, liblz4 must reject too, unless the
  ## block has offset 0. When we accept, liblz4 must accept exactly when
  ## `liblz4Verdict` says so (with 1.10.0; with another version, it may
  ## reject only a block that `breaksEndRules`), with the same output.
  let input = exactCopy(src)
  let (ok, expected) =
    if useDict:
      libDecompressDict(input, dict, cap)
    else:
      libDecompress(input, cap)
  # Pre-filled, so that a read of unwritten output cannot match by luck.
  var dst = newSeq[byte](cap)
  for i in 0 ..< cap:
    dst[i] = byte((i * 131 + input.len) and 0xFF)
  var n: int
  try:
    n =
      if useDict:
        decompressBlockInto(input, dict, dst)
      else:
        decompressBlockInto(input, dst)
  except Lz4Error as e:
    doAssert not ok or "offset 0" in e.msg,
      "liblz4 accepted a block we rejected: " & e.msg
    return if ok: agOnlyLib else: agBothReject
  let breaks = breaksEndRules(input, cap)
  if exactModel:
    case liblz4Verdict(input, cap, if useDict: hiExtDict else: hiNone)
    of lvAccept, lvEither:
      doAssert ok, "liblz4 rejected a block we accepted that it should accept"
    of lvReject:
      doAssert breaks, "liblz4Verdict rejects a block that keeps the end rules"
      doAssert not ok, "liblz4 accepted a block it should reject"
  else:
    doAssert ok or breaks,
      "liblz4 rejected a block we accepted that keeps the end rules"
  if ok:
    doAssert n == expected.len and dst[0 ..< n] == expected,
      "output differs from liblz4"
    agBoth
  else:
    agOnlyOurs

proc readLE32(s: openArray[byte], p: int): uint32 =
  uint32(s[p]) or (uint32(s[p + 1]) shl 8) or (uint32(s[p + 2]) shl 16) or
    (uint32(s[p + 3]) shl 24)

type
  FrameWalk = enum
    fwComplete ## the first frame ends within the input
    fwIncomplete ## the input ends inside the first frame
    fwInvalid ## its header or a block size is invalid

  WalkedFrame = object
    state: FrameWalk
    kind: FrameKind
    len: int ## the length of the frame, when complete
    blockMax: int
    blockIndependent: bool
    blocks: seq[Slice[int]] ## the compressed blocks

proc walkFrame(src: openArray[byte]): WalkedFrame =
  ## Finds the end of the first frame of `src` and its compressed blocks
  ## without decoding them. The length of a legacy frame is not looked for.
  var info: FrameInfo
  var h: int
  try:
    h = readFrameInfo(src, info)
  except Lz4Error:
    return WalkedFrame(state: fwInvalid)
  if h == 0:
    return WalkedFrame(state: fwIncomplete)
  result.kind = info.kind
  result.blockMax = blockMaxSize(info)
  result.blockIndependent = info.blockIndependent
  case info.kind
  of fkLegacy:
    result.state = fwComplete
    return
  of fkSkippable:
    # In int64: on 32-bit targets, 8 + a size of 2^31 or more overflows int.
    let e = 8'i64 + int64(info.skippableSize)
    if e > int64(src.len):
      result.state = fwIncomplete
    else:
      result.state = fwComplete
      result.len = int(e)
    return
  of fkNormal:
    discard
  var p = h
  while true:
    if p + 4 > src.len:
      result.state = fwIncomplete
      return
    let word = readLE32(src, p)
    p += 4
    if word == 0:
      break
    let size = int(word and 0x7FFF_FFFF'u32)
    if size > result.blockMax:
      result.state = fwInvalid
      return
    if p + size > src.len:
      result.state = fwIncomplete
      return
    if (word and 0x8000_0000'u32) == 0:
      result.blocks.add p ..< p + size
    p += size
    if info.blockChecksum:
      p += 4
  if info.contentChecksum:
    p += 4
  if p > src.len:
    result.state = fwIncomplete
  else:
    result.state = fwComplete
    result.len = p

proc checkFrameAgainstLib*(
    src: openArray[byte], maxOutput = 1 shl 24
): Agreement {.discardable.} =
  ## Decodes the first frame of `src` with decompressFrame and with
  ## LZ4F_decompress (up to `maxOutput` bytes of output), and checks them as
  ## `checkBlockAgainstLib` does, each compressed block with the block
  ## maximum size as room; the frame lengths must match too. LZ4F rejects
  ## legacy frames. An empty input, which holds no frame, is skipped
  ## (agBothReject).
  if src.len == 0:
    return agBothReject
  let input = exactCopy(src)
  let (ok, consumed, expected) = libDecompressFrame(input, maxOutput = maxOutput)
  # Our side stops just past liblz4's limit too (ekLimitExceeded): an
  # unbounded decode of a large input could run out of memory.
  let limit = maxOutput + 1
  let f = walkFrame(input)
  if f.state != fwComplete:
    doAssert not ok, "LZ4F accepted a frame that is " & $f.state
    var raised = false
    try:
      discard decompressFrame(input, limit)
    except Lz4Error:
      raised = true
    doAssert raised, "we accepted a stream whose first frame is " & $f.state
    return agBothReject
  if f.kind == fkLegacy:
    doAssert not ok, "LZ4F accepted a legacy frame"
    try:
      discard decompressFrame(input, limit)
      return agOnlyOurs
    except Lz4Error as e:
      return if e.kind == ekLimitExceeded: agOnlyOurs else: agBothReject
  if ok:
    doAssert consumed == f.len,
      "LZ4F read " & $consumed & " bytes of a frame of " & $f.len
  var d: seq[byte]
  var tooLong = false
  try:
    d = decompressFrame(input.toOpenArray(0, f.len - 1), limit)
    tooLong = d.len > maxOutput
  except Lz4Error as e:
    if e.kind != ekLimitExceeded:
      doAssert not ok or "offset 0" in e.msg,
        "LZ4F_decompress accepted a frame we rejected: " & e.msg
      return if ok: agOnlyLib else: agBothReject
    tooLong = true
  var breaks = false
  var verdict = if tooLong: lvReject else: lvAccept
  let history = if f.blockIndependent: hiNone else: hiUnknown
  for b in f.blocks:
    template blk(): untyped =
      input.toOpenArray(b.a, b.b)

    if breaksEndRules(blk, f.blockMax):
      breaks = true
    if exactModel:
      let v = liblz4Verdict(blk, f.blockMax, history)
      if v == lvReject or verdict == lvReject:
        verdict = lvReject
      elif v == lvEither:
        verdict = lvEither
  if exactModel:
    case verdict
    of lvAccept:
      doAssert ok, "LZ4F rejected a frame we accepted that it should accept"
    of lvReject:
      doAssert tooLong or breaks,
        "liblz4Verdict rejects a frame whose blocks keep the end rules"
      doAssert not ok, "LZ4F accepted a frame it should reject"
    of lvEither:
      discard
  else:
    doAssert ok or tooLong or breaks,
      "LZ4F rejected a frame we accepted whose blocks keep the end rules"
  if ok:
    doAssert d == expected, "output differs from LZ4F_decompress"
    agBoth
  else:
    agOnlyOurs

proc checkFrameInfoAgainstLib*(src: openArray[byte]) =
  ## readFrameInfo and LZ4F_getFrameInfo on every prefix of `src` up to one
  ## byte past the longest header, and on the whole: the same verdict and
  ## the same header. They differ where `src` ends inside a header:
  ## readFrameInfo checks the fields it has, LZ4F_getFrameInfo needs the
  ## whole header first (and 5 bytes for its length), so we may reject
  ## where LZ4F still waits, but never accept or wait where it rejects. LZ4F
  ## does not read legacy frames, nor the size of a skippable frame.
  checkFrameInfo(src)
  var oursRaised = false
  for k in 0 .. src.len:
    if k > MaxHeaderSize + 1 and k < src.len:
      continue
    let s = exactCopy(src.toOpenArray(0, k - 1))
    let lib = libFrameInfo(s)
    var info: FrameInfo
    var n = -1
    var err: ref Lz4Error
    try:
      n = readFrameInfo(s, info)
    except Lz4Error as e:
      err = e
    let at = " (" & $k & " bytes; LZ4F: " & $lib.status & " " & lib.error & ")"
    if err != nil:
      oursRaised = true
      doAssert lib.status != lhOk, "LZ4F read a header we rejected: " & err.msg & at
      if lib.status == lhError:
        doAssert (err.kind == ekChecksum) == ("headerChecksum" in lib.error),
          "the error kinds differ: " & $err.kind & at
    elif n == 0:
      doAssert lib.status == lhIncomplete, "we wait for more of a header" & at
    else:
      doAssert not oursRaised
      case info.kind
      of fkLegacy:
        doAssert lib.status != lhOk, "LZ4F read a legacy frame" & at
      of fkSkippable:
        doAssert lib.status == lhOk and lib.info.frameType == 1 and lib.len == 4,
          "LZ4F did not read a skippable frame" & at
      of fkNormal:
        doAssert lib.status == lhOk, "LZ4F rejected a header we read" & at
        let li = lib.info
        doAssert li.frameType == 0 and lib.len == n and
          li.blockSizeID == cint(ord(info.blockSize) + 4) and
          (li.blockMode == 1) == info.blockIndependent and
          (li.blockChecksumFlag == 1) == info.blockChecksum and
          (li.contentChecksumFlag == 1) == info.contentChecksum and
          li.contentSize == (if info.hasContentSize: info.contentSize else: 0) and
          li.dictID == (if info.hasDictId: info.dictId else: 0),
          "the headers differ: " & $info & " / " & $li & at
