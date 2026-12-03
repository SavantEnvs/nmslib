// Fuzz nmslib's parameter strings, as the experiment CLI and the Python binding take them:
// line 1 = space spec ("lp:p=3", parsed by ParseSpaceArg), line 2 = method name, line 3 = index
// parameters ("M=4,efConstruction=10", parsed by ParseArg), line 4 = query-time parameters.
// The space and method are built from their factories, an index is created over a small fixed
// dataset, and one KNN query is run.
#include <memory>
#include <sstream>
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

using namespace similarity;

// A small dense dataset in text form (small positive integers, so the dense, bit-vector and
// divergence spaces all accept it; spaces with another text format reject it with an exception).
static std::string ObjStr(unsigned i) {
  std::string s;
  for (unsigned d = 0; d < 4; ++d) {
    if (!s.empty()) s += " ";
    s += std::to_string(((i * 7 + d * 3) % 5) + 1);
  }
  return s;
}

template <typename dist_t>
static void Run(const std::string& spaceType, const std::vector<std::string>& spaceDesc,
                const std::string& method, const std::vector<std::string>& indexDesc,
                const std::vector<std::string>& queryDesc) {
  std::unique_ptr<Space<dist_t>> space(
      SpaceFactoryRegistry<dist_t>::Instance().CreateSpace(spaceType, AnyParams(spaceDesc)));
  ObjectVector objs;
  try {
    for (unsigned i = 0; i < 16; ++i)
      objs.push_back(space->CreateObjFromStr(i, -1, ObjStr(i), nullptr).release());
    std::unique_ptr<Object> query(space->CreateObjFromStr(100, -1, ObjStr(5), nullptr));
    std::unique_ptr<Index<dist_t>> index(MethodFactoryRegistry<dist_t>::Instance().CreateMethod(
        false, method, spaceType, *space, objs));
    index->CreateIndex(AnyParams(indexDesc));
    index->SetQueryTimeParams(AnyParams(queryDesc));
    KNNQuery<dist_t> knn(*space, query.get(), 3);
    index->Search(&knn, -1);
  } catch (const std::exception&) {
    // Bad parameter strings are reported as exceptions.
  }
  for (auto* o : objs) delete o;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  nmsfuzz::InitOnce();
  std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
  std::string spaceLine, method, indexLine, queryLine;
  std::getline(in, spaceLine);
  std::getline(in, method);
  std::getline(in, indexLine);
  std::getline(in, queryLine);
  try {
    std::string spaceType;
    std::vector<std::string> spaceDesc, indexDesc, queryDesc;
    ParseSpaceArg(spaceLine, spaceType, spaceDesc);
    ParseArg(indexLine, indexDesc);
    ParseArg(queryLine, queryDesc);
    // Each registry only knows its own spaces (CreateSpace throws on an unknown name):
    // try the float-distance registry first, then the int one (leven, bit_hamming, ...).
    try {
      Run<float>(spaceType, spaceDesc, method, indexDesc, queryDesc);
    } catch (const std::exception&) {
      Run<int>(spaceType, spaceDesc, method, indexDesc, queryDesc);
    }
  } catch (const std::exception&) {
  }
  return 0;
}
