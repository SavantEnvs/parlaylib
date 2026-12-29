// parlay::sequence<T> (small-buffer optimisation, push_back/insert/erase/append/resize) driven by an
// opcode stream and compared with std::vector after every operation.
#include <cstdlib>
#include <string>
#include <vector>
#include "common.h"
#include "parlay/sequence.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

template <typename T>
static void same(const parlay::sequence<T>& a, const std::vector<T>& b) {
  if (a.size() != b.size()) abort();
  for (size_t i = 0; i < b.size(); i++) if (!(a[i] == b[i])) abort();
}

template <typename T, typename Mk>
static void run(const uint8_t* data, size_t size, Mk mk) {
  parlay::sequence<T> a;
  std::vector<T> b;
  for (size_t i = 0; i + 1 < size; i += 2) {
    uint8_t op = data[i] % 9, arg = data[i + 1];
    switch (op) {
      case 0: a.push_back(mk(arg)); b.push_back(mk(arg)); break;
      case 1: if (!b.empty()) { a.pop_back(); b.pop_back(); } break;
      case 2: { size_t pos = b.empty() ? 0 : arg % (b.size() + 1);
                a.insert(a.begin() + pos, mk(arg)); b.insert(b.begin() + pos, mk(arg)); break; }
      case 3: if (!b.empty()) { size_t pos = arg % b.size(); a.erase(a.begin() + pos); b.erase(b.begin() + pos); } break;
      case 4: { size_t k = arg % 40; a.resize(k, mk(arg)); b.resize(k, mk(arg)); break; }
      case 5: { size_t k = arg % 20; std::vector<T> x; for (size_t j = 0; j < k; j++) x.push_back(mk((uint8_t)(arg + j)));
                a.append(x); b.insert(b.end(), x.begin(), x.end()); break; }
      case 6: { auto c = a; a = std::move(c); break; }
      case 7: { parlay::sequence<T> c(b.begin(), b.end()); a.swap(c); same(c, b); break; }
      case 8: a.reserve(arg % 100); break;
    }
    same(a, b);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return -1;
  uint8_t t = data[0] % 3;
  data++; size--;
  if (t == 0) run<char>(data, size, [](uint8_t x) { return (char)x; });
  else if (t == 1) run<int>(data, size, [](uint8_t x) { return (int)x * 1000003; });
  else run<std::string>(data, size, [](uint8_t x) { return std::string(x % 40, (char)('a' + x % 26)); });
  return 0;
}
