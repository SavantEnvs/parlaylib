// parlay::integer_sort / integer_sort_inplace / stable_integer_sort (radix sort, counting_sort, transpose).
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
  using P = std::pair<uint32_t, uint32_t>;
  parlay::sequence<P> p(n);
  std::vector<P> pr(n);
  for (size_t i = 0; i < n; i++) p[i] = pr[i] = {d.v[i], (uint32_t)i};
  auto key = [](const P& x) { return x.first; };
  std::stable_sort(pr.begin(), pr.end(), [](const P& x, const P& y) { return x.first < y.first; });

  auto out = parlay::integer_sort(p, key);  // stable by contract
  if (!std::equal(pr.begin(), pr.end(), out.begin())) abort();
  auto out2 = parlay::stable_integer_sort(p, key);
  if (!std::equal(pr.begin(), pr.end(), out2.begin())) abort();
  parlay::integer_sort_inplace(p, key);
  if (!std::equal(pr.begin(), pr.end(), p.begin())) abort();

  parlay::sequence<uint32_t> a(d.v.begin(), d.v.end());
  std::vector<uint32_t> ref(d.v);
  std::sort(ref.begin(), ref.end());
  auto s = parlay::integer_sort(a);
  if (!std::equal(ref.begin(), ref.end(), s.begin())) abort();
  return 0;
}
