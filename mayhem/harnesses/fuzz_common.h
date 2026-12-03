// Shared helpers for the nmslib fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <string>
#include <unistd.h>

#include "init.h"

namespace nmsfuzz {

// Every nmslib loader takes a file path, so each input is written to a fresh scratch file
// under $TMPDIR (default /tmp) and removed after the call.
struct TempFile {
  std::string path;
  TempFile(const uint8_t* data, size_t size, const char* suffix = "") {
    const char* dir = getenv("TMPDIR");
    std::string tmpl = std::string(dir && *dir ? dir : "/tmp") + "/nmsfuzz-XXXXXX";
    int fd = mkstemp(&tmpl[0]);
    if (fd < 0) abort();
    size_t off = 0;
    while (off < size) {
      ssize_t n = write(fd, data + off, size - off);
      if (n <= 0) abort();
      off += static_cast<size_t>(n);
    }
    close(fd);
    path = tmpl;
    if (*suffix) {
      std::string p2 = tmpl + suffix;
      if (rename(tmpl.c_str(), p2.c_str()) != 0) abort();
      path = p2;
    }
  }
  ~TempFile() { unlink(path.c_str()); }
};

inline void InitOnce() {
  static bool done = false;
  if (!done) {
    // Registers every space and method factory; logging off (the log level is fixed for the
    // whole process and never changed by an input).
    similarity::initLibrary(0, LIB_LOGNONE, nullptr);
    done = true;
  }
}

}  // namespace nmsfuzz
