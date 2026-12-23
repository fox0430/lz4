# Package

version = "0.1.0"
author = "fox0430"
description = "LZ4 implementation in pure Nim"
license = "MIT AND BSD-2-Clause"
srcDir = "src"

# Dependencies

requires "nim >= 2.2.4"

# Tasks

import std/[os, strutils]

const interopTests = ["tinterop_lib.nim", "tinterop_cli.nim"]

proc testFiles(): seq[string] =
  for f in listFiles("tests"):
    let name = f.extractFilename
    if name.startsWith("t") and name.endsWith(".nim"):
      result.add f

# .github/workflows/readme-bench.yml runs tests/treadme.nim with the build
# options of the tasks testPure to testRefc: keep its list in step with them.

task testPure, "Run the tests that need neither liblz4 nor the lz4 CLI":
  for f in testFiles():
    if f.extractFilename notin interopTests:
      exec "nim c -r --hints:off " & quoteShell(f)

task testDanger, "Run all tests built with -d:danger (no runtime checks)":
  # The library must stay memory safe without Nim's runtime checks, so the
  # explicit checks are what these runs exercise.
  for f in testFiles():
    exec "nim c -r --hints:off -d:danger " & quoteShell(f)

task testSafe, "Run all tests with the safe versions in the public API (-d:lz4Safe)":
  for f in testFiles():
    exec "nim c -r --hints:off -d:lz4Safe " & quoteShell(f)

task testRefc, "Run all tests with the refc memory manager (--mm:refc)":
  for f in testFiles():
    exec "nim c -r --hints:off --mm:refc " & quoteShell(f)

task testHuge, "Run the tests with inputs above 1 GiB (about 4 GiB of memory, minutes)":
  # Not in testFiles (tests/huge.nim does not start with "t"): too heavy for
  # every run. Fast and safe code paths, both with runtime checks.
  exec "nim c -r --hints:off tests/huge.nim"
  exec "nim c -r --hints:off -d:lz4Safe tests/huge.nim"

task docs, "Build the API documentation into htmldocs/ (runs the examples)":
  # The public modules only, not src/lz4/private (no --project), all with
  # the same docRoot, so that their pages land in one tree
  # (htmldocs/lz4/...) and link to each other; then one index.
  # Any warning (a broken link, or a deprecated call in an example) fails
  # the build: nim doc only reports them, and --warningAsError:all is not
  # supported.
  proc nimDoc(args: string) =
    let cmd = "nim " & args
    echo "Executing ", cmd
    let (output, exitCode) = gorgeEx(cmd)
    if output.len > 0:
      echo output
    if exitCode != 0:
      quit "FAILED: " & cmd
    if "Warning: " in output:
      quit "FAILED: " & cmd & " (warnings)"

  rmDir("htmldocs")
  let flags =
    "--hints:off --index:on --outdir:htmldocs" & " --docRoot:" &
    quoteShell(thisDir() / "src")
  nimDoc "doc " & flags & " src/lz4.nim"
  for f in listFiles("src/lz4"):
    if f.endsWith(".nim"):
      nimDoc "doc " & flags & " " & quoteShell(f)
  nimDoc "buildIndex --hints:off -o:htmldocs/theindex.html htmldocs"

task bench, "Run the benchmarks against liblz4":
  exec "nim c -r --hints:off -d:danger bench/bench.nim"

const sanitizers = "-fsanitize=address,signed-integer-overflow,shift"
const asanFlags =
  "-d:danger -d:useMalloc --cc:clang --debugger:native" & " --passC:" & sanitizers &
  " --passC:-fno-sanitize-recover=all" & " --passL:" & sanitizers

task testAsan, "Run the block tests built with -d:danger, ASan and UBSan (needs clang)":
  # Some reads past the input do not change the output: only ASan sees them.
  exec "nim c -r --hints:off " & asanFlags & " tests/tblocks.nim"

# FUZZ_SEED picks the seed (fuzz_mutate's default when unset or empty).
proc fuzzMutate(flags: string) =
  let seed = getEnv("FUZZ_SEED")
  exec "nim c -r --hints:off " & flags & " fuzz/fuzz_mutate.nim 100000" &
    (if seed.len > 0: " " & quoteShell(seed) else: "")

task fuzz, "Run the mutation fuzzer for a short time":
  fuzzMutate("-d:release")

task fuzzAsan, "Run the mutation fuzzer built with -d:danger, ASan and UBSan":
  fuzzMutate(asanFlags)

task fuzzLibFuzzer, "Build the libFuzzer targets in fuzz/ (needs clang)":
  const lf = "-fsanitize=fuzzer,address,signed-integer-overflow,shift"
  for f in listFiles("fuzz"):
    let name = f.extractFilename
    if name.startsWith("lf_") and name.endsWith(".nim"):
      # noSignalHandler: Nim's handlers would replace libFuzzer's, which
      # save the input that crashes.
      exec "nim c --hints:off --noMain -d:danger -d:useMalloc -d:noSignalHandler" &
        " --cc:clang" & " --debugger:native --passC:" & lf &
        " --passC:-fno-sanitize-recover=all --passL:" & lf & " " & quoteShell(f)
