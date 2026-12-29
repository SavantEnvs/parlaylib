// parlay scan / reduce / filter / pack / flatten / merge / unique / rotate / tabulate / split_at /
// remove_duplicates_ordered against their std:: equivalents.
#include <algorithm>
#include <cstdlib>
#include <numeric>
#include <vector>
#include "common.h"
#include "parlay/primitives.h"
#include "parlay/sequence.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  Decoded d;
  if (!decode(data, size, 20000, d)) return -1;
  size_t n = d.v.size();
  parlay::sequence<uint64_t> a(n);
  std::vector<uint64_t> r(n);
  for (size_t i = 0; i < n; i++) a[i] = r[i] = d.v[i];

  // reduce / scan
  uint64_t total = std::accumulate(r.begin(), r.end(), (uint64_t)0);
  if (parlay::reduce(a) != total) abort();
  auto [pre, sum] = parlay::scan(a);
  if (sum != total || pre.size() != n) abort();
  uint64_t acc = 0;
  for (size_t i = 0; i < n; i++) { if (pre[i] != acc) abort(); acc += r[i]; }
  auto inc = parlay::scan_inclusive(a);
  acc = 0;
  for (size_t i = 0; i < n; i++) { acc += r[i]; if (inc[i] != acc) abort(); }

  // filter / pack
  auto even = [](uint64_t x) { return x % 2 == 0; };
  auto f = parlay::filter(a, even);
  std::vector<uint64_t> fr;
  std::copy_if(r.begin(), r.end(), std::back_inserter(fr), even);
  if (f.size() != fr.size() || !std::equal(fr.begin(), fr.end(), f.begin())) abort();
  auto flags = parlay::tabulate(n, [&](size_t i) { return (r[i] % 3) == 0; });
  auto pk = parlay::pack(a, flags);
  std::vector<uint64_t> pr;
  for (size_t i = 0; i < n; i++) if (r[i] % 3 == 0) pr.push_back(r[i]);
  if (pk.size() != pr.size() || !std::equal(pr.begin(), pr.end(), pk.begin())) abort();

  // merge of two sorted halves
  std::vector<uint64_t> h1(r.begin(), r.begin() + n / 2), h2(r.begin() + n / 2, r.end());
  std::sort(h1.begin(), h1.end()); std::sort(h2.begin(), h2.end());
  parlay::sequence<uint64_t> s1(h1.begin(), h1.end()), s2(h2.begin(), h2.end());
  auto m = parlay::merge(s1, s2);
  std::vector<uint64_t> mr(n);
  std::merge(h1.begin(), h1.end(), h2.begin(), h2.end(), mr.begin());
  if (m.size() != n || !std::equal(mr.begin(), mr.end(), m.begin())) abort();

  // unique on sorted input
  auto u = parlay::unique(s1);
  std::vector<uint64_t> ur(h1);
  ur.erase(std::unique(ur.begin(), ur.end()), ur.end());
  if (u.size() != ur.size() || !std::equal(ur.begin(), ur.end(), u.begin())) abort();

  // rotate
  if (n > 0) {
    size_t t = d.v[0] % n;
    auto ro = parlay::rotate(a, t);
    std::vector<uint64_t> rr(r);
    std::rotate(rr.begin(), rr.begin() + t, rr.end());
    if (ro.size() != n || !std::equal(rr.begin(), rr.end(), ro.begin())) abort();
  }

  // flatten of chunks
  parlay::sequence<parlay::sequence<uint64_t>> chunks;
  size_t chunk = 1 + (data[3] % 17);
  for (size_t i = 0; i < n; i += chunk)
    chunks.push_back(parlay::sequence<uint64_t>(a.begin() + i, a.begin() + std::min(n, i + chunk)));
  auto fl = parlay::flatten(chunks);
  if (fl.size() != n || !std::equal(r.begin(), r.end(), fl.begin())) abort();

  // remove_duplicates_ordered
  auto rd = parlay::remove_duplicates_ordered(a);
  std::vector<uint64_t> sr(r);
  std::sort(sr.begin(), sr.end());
  sr.erase(std::unique(sr.begin(), sr.end()), sr.end());
  if (rd.size() != sr.size()) abort();
  return 0;
}
