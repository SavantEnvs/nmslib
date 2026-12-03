// Fuzz nmslib's data-file readers: Space<dist_t>::ReadDataset (the text/binary parser each space
// implements; NMS_GROUP picks the family at compile time) or, with NMS_BINDATA,
// Space::ReadObjectVectorFromBinData (the binary data file saved next to an index). The objects
// read are then consumed: serialized back to text and compared pairwise with the space distance.
//
// Input layout: byte 0 selects the space within the family, the rest is the data file.
// NMS_GROUP_FUSION (space `sparse_dense_fusion`, which needs a weight file as well): byte 0 is
// the length L of the weight file, the next L bytes are the weight file (text) and the rest is
// the binary multi-component data file. This is the call sequence ExperimentConfig::ReadDataset
// (src/experimentconf.cc) makes: CreateSpace with weightfilename=, ReadDataset, then
// UpdateParamsFromFile with the returned input state, then distances between the objects.
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "object.h"
#include "params.h"
#include "space.h"
#include "spacefactory.h"

using namespace similarity;

struct SpaceSpec {
  const char* name;
  bool intDist;
  std::vector<std::string> params;
};

#if defined(NMS_GROUP_SPARSE)
static const SpaceSpec kSpaces[] = {
    {"cosinesimil_sparse", false, {}},     {"cosinesimil_sparse_fast", false, {}},
    {"jaccard_sparse", false, {}},         {"negdotprod_sparse_fast", false, {}},
    {"angulardist_sparse_fast", false, {}}, {"l2_sparse", false, {}},
    {"lp_sparse", false, {"p=3"}},
};
#elif defined(NMS_GROUP_DENSE)
static const SpaceSpec kSpaces[] = {
    {"l2", false, {}},          {"lp", false, {"p=3"}},     {"cosinesimil", false, {}},
    {"kldivgenfast", false, {}}, {"jsdivfast", false, {}},   {"bit_hamming", true, {}},
    {"bit_jaccard", false, {}},  {"l1", false, {}},          {"linf", false, {}},
};
#elif defined(NMS_GROUP_STRING)
static const SpaceSpec kSpaces[] = {{"leven", true, {}}, {"normleven", false, {}}};
#elif defined(NMS_GROUP_SPARSE_BIN)
static const SpaceSpec kSpaces[] = {{"cosinesimil_sparse_bin_fast", false, {}},
                                    {"negdotprod_sparse_bin_fast", false, {}}};
#elif defined(NMS_GROUP_BINDATA)
static const SpaceSpec kSpaces[] = {
    {"l2", false, {}}, {"cosinesimil_sparse_fast", false, {}}, {"leven", true, {}},
    {"cosinesimil_sparse_bin_fast", false, {}}, {"bit_hamming", true, {}},
};
#elif defined(NMS_GROUP_FUSION)
#else
#error define one NMS_GROUP_*
#endif

static const unsigned kMaxObjs = 64;

#ifdef NMS_GROUP_FUSION
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  nmsfuzz::InitOnce();
  size_t wlen = data[0];
  if (wlen > size - 1) wlen = size - 1;
  nmsfuzz::TempFile weights(data + 1, wlen);
  nmsfuzz::TempFile datafile(data + 1 + wlen, size - 1 - wlen);
  ObjectVector objs;
  std::vector<std::string> ids;
  try {
    std::unique_ptr<Space<float>> space(SpaceFactoryRegistry<float>::Instance().CreateSpace(
        "sparse_dense_fusion", AnyParams({"weightfilename=" + weights.path})));
    std::unique_ptr<DataFileInputState> st(space->ReadDataset(objs, ids, datafile.path, kMaxObjs));
    space->UpdateParamsFromFile(*st);
    for (size_t i = 0; i + 1 < objs.size(); ++i) {
      volatile float d = space->IndexTimeDistance(objs[i], objs[i + 1]);
      volatile float q = space->ProxyDistance(objs[i + 1], objs[i]);
      (void)d;
      (void)q;
    }
  } catch (const std::exception&) {
    // Malformed weight or data files are reported as exceptions.
  }
  for (auto* o : objs) delete o;
  return 0;
}
#else

template <typename dist_t>
static void Run(const SpaceSpec& spec, const std::string& path) {
  std::unique_ptr<Space<dist_t>> space(
      SpaceFactoryRegistry<dist_t>::Instance().CreateSpace(spec.name, AnyParams(spec.params)));
  ObjectVector objs;
  std::vector<std::string> ids;
  try {
#ifdef NMS_GROUP_BINDATA
    space->ReadObjectVectorFromBinData(objs, ids, path, kMaxObjs);
#else
    space->ReadDataset(objs, ids, path, kMaxObjs);
#endif
    for (size_t i = 0; i < objs.size(); ++i) {
      (void)space->CreateStrFromObj(objs[i], i < ids.size() ? ids[i] : std::string());
      if (i + 1 < objs.size()) {
        volatile dist_t d = space->IndexTimeDistance(objs[i], objs[i + 1]);
        (void)d;
      }
    }
  } catch (const std::exception&) {
    // Malformed data files are reported as exceptions.
  }
  for (auto* o : objs) delete o;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  nmsfuzz::InitOnce();
  const size_t n = sizeof(kSpaces) / sizeof(kSpaces[0]);
  const SpaceSpec& spec = kSpaces[data[0] % n];
  nmsfuzz::TempFile f(data + 1, size - 1);
  if (spec.intDist)
    Run<int>(spec, f.path);
  else
    Run<float>(spec, f.path);
  return 0;
}
#endif  // NMS_GROUP_FUSION
