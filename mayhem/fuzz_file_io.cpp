// parlay::chars_from_file / file_map / chars_to_file (parlay/io.h, internal/file_map.h) on a file
// holding the fuzz bytes, then parlay::tokens on what was read. Checks every reader returns exactly
// the bytes written, including the [start, end) window of chars_from_file.
#include <cstdlib>
#include <string>
#include <unistd.h>
#include "common.h"
#include "parlay/io.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

static std::string scratch_file() {
  const char* dir = getenv("TMPDIR");
  std::string tmpl = std::string(dir && *dir ? dir : "/tmp") + "/parlay_fuzz_XXXXXX";
  int fd = mkstemp(&tmpl[0]);
  if (fd < 0) abort();
  close(fd);
  return tmpl;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return -1;
  // data[0..1] pick the [start, end) window; the whole input is the file's content.
  std::string want(reinterpret_cast<const char*>(data), size);
  parlay::chars content(want.begin(), want.end());
  std::string path = scratch_file();
  parlay::chars_to_file(content, path);

  auto all = parlay::chars_from_file(path);
  if (std::string(all.begin(), all.end()) != want) abort();

  auto nt = parlay::chars_from_file(path, true);
  if (nt.size() != size + 1 || nt[size] != 0 || std::string(nt.begin(), nt.begin() + size) != want) abort();

  // A window [start, end) with start <= end, as the reader documents it; end == 0 means "to EOF".
  std::streamoff a = data[0] % (size + 2), b = data[1] % (size + 2);
  std::streamoff start = std::min(a, b), end = std::max(a, b);
  if (data[1] & 0x80) end = 0;
  auto win = parlay::chars_from_file(path, false, start, end);
  size_t s = std::min<size_t>(start, size);
  size_t e = end == 0 ? size : std::min<size_t>(end, size);
  std::string wexp = e > s ? want.substr(s, e - s) : std::string();
  if (std::string(win.begin(), win.end()) != wexp) abort();

  {
    parlay::file_map fm(path);
    if (fm.size() != size || std::string(fm.begin(), fm.end()) != want) abort();
    auto toks = parlay::tokens(fm);
    auto toks2 = parlay::tokens(all);
    if (toks.size() != toks2.size()) abort();
    for (size_t i = 0; i < toks.size(); i++)
      if (!parlay::equal(toks[i], toks2[i])) abort();
  }
  unlink(path.c_str());
  return 0;
}
