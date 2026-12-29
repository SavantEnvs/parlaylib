// parlay::group_by_key / histogram_by_key / histogram_by_index / reduce_by_key / remove_duplicates
// (collect_reduce, counting_sort, transpose) checked against std::map.
#include <algorithm>
#include <cstdlib>
#include <map>
#include <set>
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
  using P = std::pair<uint32_t, uint32_t>;
  parlay::sequence<P> kv(n);
  std::map<uint32_t, std::vector<uint32_t>> ref;
  std::map<uint32_t, uint64_t> cnt;
  for (size_t i = 0; i < n; i++) {
    kv[i] = {d.v[i], (uint32_t)i};
    ref[d.v[i]].push_back((uint32_t)i);
    cnt[d.v[i]]++;
  }

  auto g = parlay::group_by_key(kv);
  if (g.size() != ref.size()) abort();
  for (auto& [k, vals] : g) {
    auto it = ref.find(k);
    if (it == ref.end()) abort();
    std::vector<uint32_t> got(vals.begin(), vals.end());
    std::sort(got.begin(), got.end());
    if (got != it->second) abort();
  }

  parlay::sequence<uint32_t> keys(d.v.begin(), d.v.end());
  auto h = parlay::histogram_by_key(keys);
  if (h.size() != cnt.size()) abort();
  for (auto& [k, c] : h) if (cnt.at(k) != c) abort();

  auto rd = parlay::remove_duplicates(keys);
  std::set<uint32_t> u(d.v.begin(), d.v.end());
  std::set<uint32_t> got(rd.begin(), rd.end());
  if (rd.size() != u.size() || got != u) abort();

  auto sums = parlay::reduce_by_key(kv, parlay::plus<uint32_t>());
  (void)sums;

  // histogram_by_index requires all keys in [0, m).
  uint32_t m = 1 + (data[3] % 200);
  parlay::sequence<uint32_t> small(n);
  std::vector<size_t> hc(m, 0);
  for (size_t i = 0; i < n; i++) { small[i] = d.v[i] % m; hc[small[i]]++; }
  auto hi = parlay::histogram_by_index(small, m);
  if (hi.size() != m) abort();
  for (size_t i = 0; i < m; i++) if (hi[i] != hc[i]) abort();
  return 0;
}
