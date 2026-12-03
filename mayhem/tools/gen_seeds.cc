// Seed generator for the nmslib fuzz targets (mayhem/ layer, not upstream code; not built by
// mayhem/build.sh and not part of any target). It writes the seed files in each target's input
// layout (see the comment at the top of each harness in mayhem/harnesses/):
//   - index files written by the library's own Index::SaveIndex over the same fixed dataset the
//     load-index harnesses build (byte 0 = object count),
//   - binary data files written by Space::WriteObjectVectorBinData (byte 0 = space index in the
//     NMS_GROUP_BINDATA table of fuzz_read_dataset.cc),
//   - the *_sparse_bin_fast and sparse_dense_fusion binary formats, which nmslib can read but not
//     write, encoded by hand from their readers (include/space/space_sparse_bin_common.h,
//     src/space/space_sparse_dense_fusion.cc).
//
// Build and run it inside the commit image, against the release library build.sh leaves in
// mayhem/build/test (the seeds are then copied into mayhem/<target>/testsuite/ by hand):
//   SS=/mayhem/similarity_search
//   clang++ -std=c++11 -pthread -DHAVE_CXX0X -msse4.2 -I$SS/include -I$SS/include/space \
//     mayhem/tools/gen_seeds.cc mayhem/build/test/libnmslib.a -lm -o /tmp/gen_seeds
//   /tmp/gen_seeds /tmp/seeds     # writes /tmp/seeds/<target>/<seed>
// The read-sparse-dense-fusion seeds are its output as committed. The other targets' committed
// seeds came from an earlier throwaway version over a slightly different fixed dataset, so the
// files this writes for them are the same formats and layouts but not byte-identical.
#include <sys/stat.h>

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "index.h"
#include "init.h"
#include "methodfactory.h"
#include "object.h"
#include "params.h"
#include "space.h"
#include "spacefactory.h"

using namespace similarity;

static std::string gOut;

static std::string Slurp(const std::string& p) {
  std::ifstream f(p, std::ios::binary);
  std::stringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

static void Emit(const std::string& target, const std::string& name, const std::string& bytes) {
  std::string dir = gOut + "/" + target;
  mkdir(dir.c_str(), 0755);
  std::ofstream f(dir + "/" + name, std::ios::binary);
  f.write(bytes.data(), bytes.size());
  std::cout << target << "/" << name << " (" << bytes.size() << " bytes)\n";
}

// Same fixed dataset as ObjStr() in mayhem/harnesses/fuzz_load_index.cc.
static std::string ObjStr(unsigned i, bool sparse) {
  std::string s;
  for (unsigned d = 0; d < 4; ++d) {
    if (!s.empty()) s += " ";
    if (sparse)
      s += std::to_string(i * 3 + d * 2 + 1) + ":" + std::to_string(0.25f * (d + 1) + 0.1f * i);
    else
      s += std::to_string(0.5f * i + 0.25f * d);
  }
  return s;
}

static void IndexSeed(const std::string& target, const std::string& method, const std::string& spaceName,
                      bool sparse, unsigned n, const std::vector<std::string>& params,
                      const std::string& name) {
  std::unique_ptr<Space<float>> space(
      SpaceFactoryRegistry<float>::Instance().CreateSpace(spaceName, AnyParams()));
  ObjectVector objs;
  for (unsigned i = 0; i < n; ++i)
    objs.push_back(space->CreateObjFromStr(i, -1, ObjStr(i, sparse), nullptr).release());
  std::unique_ptr<Index<float>> index(
      MethodFactoryRegistry<float>::Instance().CreateMethod(false, method, spaceName, *space, objs));
  index->CreateIndex(AnyParams(params));
  std::string tmp = gOut + "/.index.tmp";
  index->SaveIndex(tmp);
  Emit(target, name, std::string(1, char(n)) + Slurp(tmp));
  remove(tmp.c_str());
  index.reset();
  for (auto* o : objs) delete o;
}

template <typename dist_t>
static void BinDataSeed(unsigned selector, const std::string& spaceName, const std::vector<std::string>& lines,
                        const std::string& name) {
  std::unique_ptr<Space<dist_t>> space(
      SpaceFactoryRegistry<dist_t>::Instance().CreateSpace(spaceName, AnyParams()));
  ObjectVector objs;
  std::vector<std::string> ids;
  for (unsigned i = 0; i < lines.size(); ++i) {
    objs.push_back(space->CreateObjFromStr(i, -1, lines[i], nullptr).release());
    ids.push_back("o" + std::to_string(i));
  }
  std::string tmp = gOut + "/.bin.tmp";
  space->WriteObjectVectorBinData(objs, ids, tmp);
  Emit("read-bin-data", name, std::string(1, char(selector)) + Slurp(tmp));
  remove(tmp.c_str());
  for (auto* o : objs) delete o;
}

// Little-endian POD writer for the hand-encoded formats.
struct Bytes {
  std::string b;
  Bytes& u32(uint32_t v) { b.append(reinterpret_cast<const char*>(&v), 4); return *this; }
  Bytes& f32(float v) { b.append(reinterpret_cast<const char*>(&v), 4); return *this; }
  Bytes& id(const std::string& s) { u32(s.size()); b += s; return *this; }
  Bytes& sparse(const std::vector<std::pair<uint32_t, float>>& e) {
    u32(e.size());
    for (auto& p : e) u32(p.first).f32(p.second);
    return *this;
  }
  Bytes& dense(const std::vector<float>& v) {
    u32(v.size());
    for (float x : v) f32(x);
    return *this;
  }
};

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: " << argv[0] << " <out-dir>\n";
    return 2;
  }
  gOut = argv[1];
  mkdir(gOut.c_str(), 0755);
  initLibrary(0, LIB_LOGNONE, nullptr);

  // Index loaders.
  for (unsigned n : {0u, 1u, 8u}) {
    IndexSeed("hnsw-load-index", "hnsw", "l2", false, n, {"efConstruction=10"},
              "hnsw-n" + std::to_string(n) + "-efConstruction=10");
    IndexSeed("hnsw-load-index", "hnsw", "l2", false, n, {"skip_optimized_index=1"},
              "hnsw-n" + std::to_string(n) + "-skip_optimized_index=1");
  }
  IndexSeed("sw-graph-load-index", "sw-graph", "l2", false, 8, {"NN=3"}, "sw-graph-n8-NN=3");
  IndexSeed("napp-load-index", "napp", "l2", false, 8, {"numPivot=4", "numPivotIndex=2"},
            "napp-n8-numPivotIndex=2");
  IndexSeed("vptree-load-index", "vptree", "l2", false, 8, {}, "vptree-n8");
  IndexSeed("simple-invindx-load-index", "simple_invindx", "negdotprod_sparse_fast", true, 8, {},
            "simple_invindx-n8");

  // ReadObjectVectorFromBinData; selector = index in the NMS_GROUP_BINDATA table.
  BinDataSeed<float>(0, "l2", {"1 2 3 4", "0.5 0.25 2 1", "3 1 4 1"}, "l2-bin");
  BinDataSeed<float>(1, "cosinesimil_sparse_fast", {"1 0.5 3 1", "2 0.25 3 0.75 10 1", "1 1 100 2"},
                     "cosinesimil_sparse_fast-bin");
  BinDataSeed<int>(2, "leven", {"ACGTACGT", "ACGGTT", "TTGACA"}, "leven-bin");
  BinDataSeed<int>(4, "bit_hamming", {"1 0 1 1", "0 0 1 0", "1 1 1 1"}, "bit_hamming-bin");

  // *_sparse_bin_fast: u32 qty, then per record u32 idlen + id, u32 n, n x (u32 dim id, f32 val).
  Bytes sb;
  sb.u32(3);
  sb.id("a").sparse({{1, 0.5f}, {3, 1.0f}});
  sb.id("bb").sparse({{2, 0.25f}, {3, 0.75f}, {10, 1.0f}});
  sb.id("c").sparse({{1, 1.0f}, {100, 2.0f}});
  Emit("read-sparse-bin", "cosinesimil_sparse_bin_fast", std::string(1, '\0') + sb.b);
  Emit("read-sparse-bin", "negdotprod_sparse_bin_fast", std::string(1, '\1') + sb.b);

  // sparse_dense_fusion: byte 0 = weight-file length, the weight file, then the data file:
  // u32 qty, u32 compQty, compQty x (u32 isSparse, u32 dim), then per record u32 idlen + id and
  // per component a sparse vector (as above) or u32 dim + dim x f32.
  auto fusion = [](const std::string& w, const std::string& d) {
    return std::string(1, char(w.size())) + w + d;
  };
  Bytes f2;  // one sparse + one 4-dim dense component
  f2.u32(3).u32(2).u32(1).u32(0).u32(0).u32(4);
  f2.id("r0").sparse({{1, 0.5f}, {3, 1.0f}}).dense({1, 2, 3, 4});
  f2.id("r1").sparse({{2, 0.25f}, {3, 0.75f}, {10, 1.0f}}).dense({0.5f, 0.25f, 2, 1});
  f2.id("r2").sparse({{1, 1.0f}}).dense({3, 1, 4, 1});
  Emit("read-sparse-dense-fusion", "sparse-dense",
       fusion("queryWeights:1 0.5\nindexWeights:0.75 0.25\n", f2.b));
  Bytes f1;  // a single dense component
  f1.u32(2).u32(1).u32(0).u32(3);
  f1.id("x").dense({1, 0, 2}).id("y").dense({0.5f, 1, 1});
  Emit("read-sparse-dense-fusion", "dense", fusion("indexWeights:1\nqueryWeights:1\n", f1.b));
  Bytes f3;  // two sparse components
  f3.u32(2).u32(2).u32(1).u32(0).u32(1).u32(0);
  f3.id("p").sparse({{5, 1.0f}}).sparse({{1, 2.0f}, {7, 0.5f}});
  f3.id("q").sparse({{5, 0.5f}, {6, 1.0f}}).sparse({{7, 1.0f}});
  Emit("read-sparse-dense-fusion", "sparse-sparse", fusion("queryWeights:1 1\nindexWeights:1 1\n", f3.b));
  return 0;
}
