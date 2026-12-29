// parlay::sort / stable_sort (sample_sort, merge_sort, quicksort, transpose_buckets) against std::.
#include <algorithm>
#include <cstdlib>
#include <utility>
#include <vector>
#include "common.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Decoded d;
  if (!decode(data, size, 20000, d)) return -1;
  size_t n = d.v.size();

  // Plain integers: sort and stable_sort must equal std::sort.
  parlay::sequence<uint32_t> a(d.v.begin(), d.v.end());
  std::vector<uint32_t> ref(d.v);
  std::sort(ref.begin(), ref.end());
  auto s1 = parlay::sort(a);
  auto s2 = parlay::stable_sort(a);
  if (s1.size() != n || !std::equal(ref.begin(), ref.end(), s1.begin())) abort();
  if (s2.size() != n || !std::equal(ref.begin(), ref.end(), s2.begin())) abort();

  // Pairs compared on the key only: stable_sort must match std::stable_sort exactly.
  parlay::sequence<std::pair<uint32_t, uint32_t>> p(n);
  std::vector<std::pair<uint32_t, uint32_t>> pr(n);
  for (size_t i = 0; i < n; i++) p[i] = pr[i] = {d.v[i] & 0xff, (uint32_t)i};
  auto cmp = [](const auto& x, const auto& y) { return x.first < y.first; };
  std::stable_sort(pr.begin(), pr.end(), cmp);
  auto ps = parlay::stable_sort(p, cmp);
  if (!std::equal(pr.begin(), pr.end(), ps.begin())) abort();

  // In-place variant.
  parlay::sort_inplace(a);
  if (!std::equal(ref.begin(), ref.end(), a.begin())) abort();
  return 0;
}
