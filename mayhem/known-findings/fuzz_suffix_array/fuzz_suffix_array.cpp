// NOT A TARGET (kept as a known finding, docs/rules/common.md): suffix_array (examples/suffix_array.h)
// loops forever on any text containing a repeat of 13+ characters, e.g. "a" x 13 (hang-a13.bin), so
// nearly every fuzz input hangs. Suffixes running past the end get rank 0 (suffix_array.h, the
// `(k + offset >= n) ? 0 : ranks[k + offset]` key), which is also the rank of the first segment, so
// a segment can stop splitting. Build like the other harnesses, with -I examples.
#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>
#include "common.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"
// The example headers have no include guards: this one pulls in suffix_array.h and longest_common_prefix.h.
#include "longest_repeated_substring.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::string text(reinterpret_cast<const char*>(data), size);
  parlay::chars T(text.begin(), text.end());
  long n = T.size();
  // suffix_array's documented contract (examples/suffix_array.h): the null character is not allowed.
  if (text.find('\0') != std::string::npos) return 0;
  auto sa = suffix_array(T);
  if ((long)sa.size() != n) abort();
  std::vector<bool> seen(n);
  for (long i = 0; i < n; i++) { if ((long)sa[i] >= n || seen[sa[i]]) abort(); seen[sa[i]] = true; }
  // The brute-force suffix comparisons below are quadratic on periodic text, so bound them.
  bool brute = n <= 4096;
  for (long i = 1; brute && i < n; i++)
    if (!(text.compare(sa[i - 1], std::string::npos, text, sa[i], std::string::npos) < 0)) abort();
  if (n >= 2) {  // lcp compares adjacent suffixes, so it needs at least two
    auto L = lcp(T, sa);
    if ((long)L.size() != n - 1) abort();
    for (long i = 0; brute && i + 1 < n; i++) {
      long a = sa[i], b = sa[i + 1], k = 0;
      while (a + k < n && b + k < n && text[a + k] == text[b + k]) k++;
      if (L[i] != (unsigned)k) abort();
    }
    auto [len, p1, p2] = longest_repeated_substring(T);
    long best = *std::max_element(L.begin(), L.end());
    if ((long)len != best || text.compare(p1, len, text, p2, len) != 0) abort();
  }
  return 0;
}
