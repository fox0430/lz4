## Assertions shared by the unit tests.

import std/[strutils, unittest]
import lz4

template expectKind*(k: Lz4ErrorKind, body: untyped) =
  ## Checks that `body` raises an `Lz4Error` of kind `k`.
  try:
    body
    checkpoint "no error raised"
    fail()
  except Lz4Error as e:
    if e.kind != k:
      checkpoint "got " & $e.kind & ": " & e.msg
    check e.kind == k

template expectError*(k: Lz4ErrorKind, msgPart: string, body: untyped) =
  ## Checks that `body` raises an `Lz4Error` of kind `k` whose message
  ## contains `msgPart`.
  try:
    body
    checkpoint "no error raised"
    fail()
  except Lz4Error as e:
    if e.kind != k or not strutils.contains(e.msg, msgPart):
      checkpoint "got " & $e.kind & ": " & e.msg
    check e.kind == k
    check strutils.contains(e.msg, msgPart)
