// parlay::hashtable (hash_table.h, prioritized linear probing) driven by an opcode stream, compared
// with std::unordered_set. Operations are applied one phase at a time, as the class documents.
#include <cstdlib>
#include <unordered_set>
#include "common.h"
#include "parlay/hash_table.h"

extern "C" int LLVMFuzzerInitialize(int*, char***) { parlay_fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return -1;
  size_t ops = size / 2;
  // The constructor's contract: size is the maximum number of values the table will hold.
  parlay::hashtable<parlay::hash_numeric<long>> t(ops, parlay::hash_numeric<long>());
  std::unordered_set<long> ref;
  for (size_t i = 0; i < ops; i++) {
    uint8_t op = data[2 * i] % 3;
    long key = data[2 * i + 1];  // keys are non-negative: -1 is the table's empty marker
    switch (op) {
      case 0: { bool ins = t.insert(key); bool rins = ref.insert(key).second; (void)rins; (void)ins; break; }
      case 1: { long got = t.find(key); bool in = ref.count(key) != 0; if ((got == key) != in) abort(); break; }
      case 2: t.deleteVal(key); ref.erase(key); break;
    }
  }
  auto el = t.entries();
  if (el.size() != ref.size()) abort();
  for (auto e : el) if (!ref.count(e)) abort();
  return 0;
}
