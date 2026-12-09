// libFuzzer target: arbitrary bytes into a control connection.
//   cmake -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DENVD_FUZZ=ON
//   ./build-fuzz/wire_fuzz -max_len=1024 -max_total_time=60
#include <cstddef>
#include <cstdint>
#include <sys/socket.h>
#include <unistd.h>

#include "arena.hpp"
#include "control.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
  if (write(sv[1], data, size) == ssize_t(size)) {
    shutdown(sv[1], SHUT_WR);
    Arena arena;
    serve_conn(sv[0], arena);
  }
  close(sv[0]);
  close(sv[1]);
  return 0;
}
