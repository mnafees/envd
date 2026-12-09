// Framed control protocol: one length-prefixed request, one length-prefixed reply.
//
//   uint32 frame_len   big-endian, bytes after this field, max kMaxFrame
//   uint8  type
//   uint16 header_len  big-endian
//   bytes  header      UTF-8 JSON object
//   bytes  payload     frame_len - 3 - header_len bytes
//
// Secret material only ever travels in the payload, never in the JSON header.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace wire {

inline constexpr uint32_t kMaxFrame = 262144;
inline constexpr size_t kPrefix = 7;

enum Type : uint8_t {
  SecretAdd = 1,
  SecretRemove = 2,
  SecretList = 3,
  Ok = 100,
  Fail = 101,
};

struct Head {
  uint8_t type;
  uint16_t header_len;
  uint32_t payload_len;
};

// Validates the 7-byte prefix. No allocation happens before this passes.
std::optional<Head> parse_head(std::span<const uint8_t, kPrefix> b);

using Clock = std::chrono::steady_clock;

// Reads exactly n bytes or fails on EOF, error, or deadline.
bool read_exact(int fd, void* buf, size_t n, Clock::time_point deadline);

bool write_frame(int fd, uint8_t type, std::string_view header,
                 std::span<const uint8_t> payload = {});

}  // namespace wire
