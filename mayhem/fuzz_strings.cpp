// parlaylib's example string algorithms (examples/*.h, built on the library's scans, packs and
// flatten): knuth_morris_pratt, rabin_karp and minimum_edit_distance, each checked against a serial
// reference. suffix_array / lcp / longest_repeated_substring are not fuzzed here: suffix_array never
// terminates on any text with a repeat of 13+ chars (mayhem/known-findings/fuzz_suffix_array/).
#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>
#include "common.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"
#include "knuth_morris_pratt.h"
#include "rabin_karp.h"
#include "minimum_edit_distance.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

// minimum_edit_distance counts insertions and deletions only (no substitution), so the reference does too.
static long edit_ref(const std::string& a, const std::string& b) {
  std::vector<long> prev(b.size() + 1), cur(b.size() + 1);
  for (size_t j = 0; j <= b.size(); j++) prev[j] = j;
  for (size_t i = 1; i <= a.size(); i++) {
    cur[0] = i;
    for (size_t j = 1; j <= b.size(); j++)
      cur[j] = a[i - 1] == b[j - 1] ? prev[j - 1] : 1 + std::min(prev[j], cur[j - 1]);
    std::swap(prev, cur);
  }
  return prev[b.size()];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // data[0]: repeat count for the text; data[1]: where the pattern starts; rest: text then pattern.
  if (size < 4) return -1;
  size_t body = size - 2;
  size_t split = 2 + (data[1] % body);
  if (split == 2) split = 3;
  std::string base(reinterpret_cast<const char*>(data + 2), split - 2);
  std::string pat(reinterpret_cast<const char*>(data + split), size - split);
  size_t reps = 1 + data[0] % 32;
  std::string text;
  for (size_t r = 0; r < reps; r++) text += base;
  parlay::chars T(text.begin(), text.end()), P(pat.begin(), pat.end());
  long n = T.size(), m = P.size();

  // Pattern search: KMP and Rabin-Karp against std::string::find.
  std::vector<long> ref;
  if (m > 0 && m <= n)
    for (size_t p = text.find(pat); p != std::string::npos; p = text.find(pat, p + 1)) ref.push_back(p);
  // knuth_morris_pratt<chars> takes any one container type for text and pattern and accepts every
  // input (it returns no matches for an empty pattern, an empty text or a pattern longer than the text).
  // Exact-size std::vector<char> buffers let ASan see the read of pattern[n] that it does after a full match.
  std::vector<char> Tv(text.begin(), text.end()), Pv(pat.begin(), pat.end());
  auto kmp = knuth_morris_pratt(Tv, Pv);
  if (std::vector<long>(kmp.begin(), kmp.end()) != ref) abort();
  // rabin_karp requires 0 < m <= n (its range is n-m+1 positions). Its documented contract is that every
  // reported position is a match (it re-checks each hash hit with parlay::equal), so check soundness:
  // reported positions are strictly increasing and a subset of the true matches.
  if (m > 0 && m <= n) {
    auto rk = rabin_karp(T, P);
    size_t j = 0;
    for (size_t i = 0; i < rk.size(); i++) {
      if (i > 0 && rk[i] <= rk[i - 1]) abort();
      while (j < ref.size() && ref[j] < rk[i]) j++;
      if (j == ref.size() || ref[j] != rk[i]) abort();
    }
  }

  // Edit distance against the serial DP (bounded so the reference stays cheap).
  if ((size_t)n * (size_t)m <= 200000) {
    if (minimum_edit_distance(T, P) != edit_ref(text, pat)) abort();
  }

  return 0;
}
