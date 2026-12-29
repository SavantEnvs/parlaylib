// parlay::tokens / split / chars_to_* / to_chars on raw bytes, against a serial reference.
#include <cstdlib>
#include <string>
#include <vector>
#include "common.h"
#include "parlay/io.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return -1;
  // Scale the input up so the blocked (non-"small") tokenizer path (>= 2000 chars) is reached.
  size_t reps = 1 + data[0] % 64;
  parlay::chars s;
  for (size_t r = 0; r < reps; r++)
    for (size_t i = 1; i < size; i++) s.push_back((char)data[i]);

  std::vector<std::string> ref;
  std::string cur;
  for (char c : s) {
    if (parlay::is_whitespace(c)) { if (!cur.empty()) ref.push_back(cur), cur.clear(); }
    else cur.push_back(c);
  }
  if (!cur.empty()) ref.push_back(cur);

  auto toks = parlay::tokens(s);
  if (toks.size() != ref.size()) abort();
  for (size_t i = 0; i < ref.size(); i++)
    if (std::string(toks[i].begin(), toks[i].end()) != ref[i]) abort();

  // split on an arbitrary delimiter byte
  char delim = (char)data[1];
  auto isd = [&](char c) { return c == delim; };
  auto flags = parlay::tabulate(s.size(), [&](size_t i) { return isd(s[i]); });
  auto parts = parlay::split_at(s, flags);
  size_t nd = 0; for (char c : s) nd += isd(c);
  if (parts.size() != nd + 1) abort();

  // number formatting / parsing round trip
  long v = 0;
  for (size_t i = 0; i < size && i < 8; i++) v = (v << 8) | data[i];
  if (parlay::chars_to_long(parlay::to_chars(v)) != v) abort();
  int iv = (int)v;
  if (parlay::chars_to_int(parlay::to_chars(iv)) != iv) abort();
  return 0;
}
