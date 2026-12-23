# Package

version = "0.1.0"
author = "fox0430"
description = "LZ4 implementation in pure Nim"
license = "MIT AND BSD-2-Clause"
srcDir = "src"

# Dependencies

requires "nim >= 2.2.4"

# Tasks

import std/[os, strutils, uri]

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

proc docPages(): seq[string] =
  for dir in ["htmldocs", "htmldocs/lz4"]:
    for f in listFiles(dir):
      if f.endsWith(".html"):
        result.add f

proc addEnumAnchors() =
  # The index links to each enum value, but nim doc gives an anchor only to
  # the enum. An .idx line is: kind, name, page#anchor, Enum.value, ...
  for idx in listFiles("htmldocs/lz4"):
    if not idx.endsWith(".idx"):
      continue
    let page = idx.changeFileExt("html")
    var html = readFile(page)
    for line in readFile(idx).splitLines:
      let fields = line.split('\t')
      if fields.len < 4 or not fields[3].endsWith("." & fields[1]):
        continue
      let
        name = fields[1]
        enumName = fields[3][0 ..^ name.len + 2]
        span = "<span class=\"Identifier\">" & name & "</span>"
        decl = html.find("<div id=\"" & enumName & "\">")
        pos =
          if decl < 0:
            -1
          else:
            html.find(span, decl)
      if pos >= 0:
        html.insert(" id=\"" & name & "\"", pos + "<span".len)
    writeFile(page, html)

proc removeRepeatedExports() =
  # src/lz4.nim exports lz4/types directly and through the other modules:
  # nim doc lists its symbols each time, with links to anchors (Name_2, ...)
  # that do not exist.
  const sep = "</a>, <a href=\""
  var lines = readFile("htmldocs/lz4.html").split('\n')
  for line in lines.mitems:
    if sep notin line:
      continue
    var kept, seen: seq[string]
    for entry in line.split(sep):
      let
        target = entry.replace("    <a href=\"", "").split('"')[0]
        cut = target.rfind('_')
      if cut >= 0 and target[cut + 1 .. ^1].allCharsInSet(Digits) and
          target[0 ..< cut] in seen:
        continue
      seen.add target
      kept.add entry
    # The end of the last entry goes with it when that one is removed.
    line = kept.join(sep)
    if not line.strip.endsWith("</a>"):
      line.add "</a>"
  writeFile("htmldocs/lz4.html", lines.join("\n"))

proc checkLinks() =
  # nim doc does not check the links written as URLs, nor its own.
  const attr = "href=\""
  var broken = 0
  for page in docPages():
    let html = readFile(page)
    var pos = html.find(attr)
    while pos >= 0:
      let
        start = pos + attr.len
        stop = html.find('"', start)
        link = html[start ..< stop]
      pos = html.find(attr, stop)
      if link.startsWith("data:") or link.startsWith("mailto:") or "://" in link:
        continue
      let
        parts = link.split('#', 1)
        file = parts[0].split('?')[0]
        target =
          if file.len == 0:
            page
          else:
            normalizedPath(page.parentDir / file)
        anchor =
          if parts.len > 1:
            parts[1]
          else:
            ""
      var ok = fileExists(target)
      if ok and anchor.len > 0:
        let targetHtml = readFile(target)
        ok = false
        for name in [anchor, decodeUrl(anchor, decodePlus = false)]:
          # theindex.html has <a name="...">.
          if " id=\"" & name & "\"" in targetHtml or
              " name=\"" & name & "\"" in targetHtml:
            ok = true
      if not ok:
        echo page, ": broken link: ", link
        inc broken
  if broken > 0:
    quit "FAILED: " & $broken & " broken links in htmldocs"

task docs, "Build the API documentation into htmldocs/ (runs the examples)":
  # The public modules only, not src/lz4/private (no --project), all with
  # the same docRoot, so that their pages land in one tree
  # (htmldocs/lz4/...) and link to each other; then one index.
  # Any warning (an unresolved reference, or a deprecated call in an
  # example) fails the build: nim doc only reports them, and
  # --warningAsError:all is not supported. checkLinks finds the other
  # broken links.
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
  # src in the path: else nim doc names the modules src/lz4..., in the titles
  # and in the import lines of the examples.
  let src = quoteShell(thisDir() / "src")
  let flags =
    "--hints:off --index:on --outdir:htmldocs" & " --docRoot:" & src & " --path:" & src
  nimDoc "doc " & flags & " src/lz4.nim"
  for f in listFiles("src/lz4"):
    if f.endsWith(".nim"):
      nimDoc "doc " & flags & " " & quoteShell(f)
  nimDoc "buildIndex --hints:off -o:htmldocs/theindex.html htmldocs"
  # The Imports sections link to the private modules, which have no pages:
  # keep only the names.
  for page in docPages():
    var html = readFile(page)
    for f in listFiles("src/lz4/private"):
      for dir in ["private/", "lz4/private/"]:
        let name = dir & f.splitFile.name
        html = html.replace(
          "<a class=\"reference external\" href=\"" & name & ".html\">" & name & "</a>",
          name,
        )
    writeFile(page, html)
  addEnumAnchors()
  removeRepeatedExports()
  # nim doc makes no index.html, which GitHub Pages serves at the root
  # (.github/workflows/docs.yml).
  writeFile(
    "htmldocs/index.html",
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>lz4</title>
<meta http-equiv="refresh" content="0; url=lz4.html">
</head>
<body><a href="lz4.html">lz4 API documentation</a></body>
</html>
""",
  )
  checkLinks()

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
