// Fuzz Index<float>::LoadIndex for one nmslib method (NMS_METHOD / NMS_SPACE set at compile
// time), then run a KNN query over the loaded index — the same calls the Python binding's
// loadIndex() makes on a saved index file.
//
// Input layout: byte 0 selects how many fixed data objects the index is loaded against
// (0..8; 0 is a valid state: an index saved over an empty dataset, nmslib #452), the rest is
// the index file.
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "index.h"
#include "knnquery.h"
#include "methodfactory.h"
#include "object.h"
#include "params.h"
#include "space.h"
#include "spacefactory.h"

#ifndef NMS_METHOD
#error NMS_METHOD must be defined
#endif
#ifndef NMS_SPACE
#define NMS_SPACE "l2"
#endif

using namespace similarity;

// A fixed dataset in the space's own text form.
static std::string ObjStr(unsigned i) {
  std::string s;
#ifdef NMS_SPARSE
  for (unsigned d = 0; d < 4; ++d) {
    if (!s.empty()) s += " ";
    s += std::to_string(i * 3 + d * 2 + 1) + ":" + std::to_string(0.25f * (d + 1) + 0.1f * i);
  }
#else
  for (unsigned d = 0; d < 4; ++d) {
    if (!s.empty()) s += " ";
    s += std::to_string(0.5f * i + 0.25f * d);
  }
#endif
  return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  nmsfuzz::InitOnce();
  unsigned nobj = data[0] % 9;
  nmsfuzz::TempFile f(data + 1, size - 1);

  std::unique_ptr<Space<float>> space(
      SpaceFactoryRegistry<float>::Instance().CreateSpace(NMS_SPACE, AnyParams()));
  ObjectVector objs;
  for (unsigned i = 0; i < nobj; ++i)
    objs.push_back(space->CreateObjFromStr(i, -1, ObjStr(i), nullptr).release());
  std::unique_ptr<Object> query(space->CreateObjFromStr(100, -1, ObjStr(3), nullptr));

  try {
    std::unique_ptr<Index<float>> index(MethodFactoryRegistry<float>::Instance().CreateMethod(
        false, NMS_METHOD, NMS_SPACE, *space, objs));
    index->LoadIndex(f.path);
    index->SetQueryTimeParams(AnyParams());
    KNNQuery<float> knn(*space, query.get(), 3);
    index->Search(&knn, -1);
  } catch (const std::exception&) {
    // Malformed index files are reported by nmslib as exceptions.
  }
  for (auto* o : objs) delete o;
  return 0;
}
