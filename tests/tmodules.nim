## Each public module can be imported on its own: the types of `lz4/types`
## come with it.

import std/[os, osproc, tempfiles, unittest]

const root = currentSourcePath().parentDir.parentDir

const usesTypes = """
var o = FrameOptions(blockSize: bs256KiB)
var i: FrameInfo
var k: Lz4ErrorKind = ekMalformed
try:
  discard (o, i, k)
except Lz4Error:
  discard
"""

suite "public modules":
  test "each one exports lz4/types":
    let dir = createTempDir("nim-lz4-modules-", "")
    defer:
      removeDir(dir)
    let flags = "--hints:off --path:" & quoteShell(root / "src")
    for module in [
      "lz4", "lz4/types", "lz4/blocks", "lz4/frames", "lz4/streaming", "lz4/streamio"
    ]:
      let file = dir / "probe.nim"
      writeFile(file, "import " & module & "\n" & usesTypes)
      let (output, status) = execCmdEx(
        quoteShell(getCurrentCompilerExe()) & " check " & flags & " " & quoteShell(file)
      )
      if status != 0:
        checkpoint module & ":\n" & output
      check status == 0
