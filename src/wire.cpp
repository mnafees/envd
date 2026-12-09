#include "wire.hpp"

#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace wire {

std::optional<Head> parse_head(std::span<const uint8_t, kPrefix> b) {
  uint32_t frame_len = uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 | uint32_t{b[2]} << 8 | b[3];
  if (frame_len > kMaxFrame || frame_len < 3) return std::nullopt;
  uint16_t header_len = static_cast<uint16_t>(b[5] << 8 | b[6]);
  if (header_len > frame_len - 3) return std::nullopt;
  return Head{b[4], header_len, frame_len - 3 - header_len};
}

bool read_exact(int fd, void* buf, size_t n, Clock::time_point deadline) {
  auto* p = static_cast<uint8_t*>(buf);
  while (n > 0) {
    auto left =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (left <= 0) return false;
    pollfd pfd{fd, POLLIN, 0};
    int r = poll(&pfd, 1, static_cast<int>(left));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    ssize_t k = read(fd, p, n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return false;
    p += k;
    n -= static_cast<size_t>(k);
  }
  return true;
}

static bool write_all(int fd, const void* buf, size_t n) {
  auto* p = static_cast<const uint8_t*>(buf);
  while (n > 0) {
    ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return false;
    p += k;
    n -= static_cast<size_t>(k);
  }
  return true;
}

bool write_frame(int fd, uint8_t type, std::string_view header, std::span<const uint8_t> payload) {
  if (header.size() > UINT16_MAX || payload.size() > kMaxFrame - 3 - header.size()) return false;
  uint32_t frame_len = static_cast<uint32_t>(3 + header.size() + payload.size());
  uint8_t pre[kPrefix] = {
      static_cast<uint8_t>(frame_len >> 24), static_cast<uint8_t>(frame_len >> 16),
      static_cast<uint8_t>(frame_len >> 8),  static_cast<uint8_t>(frame_len),
      type,
      static_cast<uint8_t>(header.size() >> 8), static_cast<uint8_t>(header.size()),
  };
  return write_all(fd, pre, sizeof pre) && write_all(fd, header.data(), header.size()) &&
         write_all(fd, payload.data(), payload.size());
}

}  // namespace wire
