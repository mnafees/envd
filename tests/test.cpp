// One self-check for wire, arena and the control handlers. Exits non-zero on the first failure.
#undef NDEBUG
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <span>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "arena.hpp"
#include "control.hpp"
#include "wire.hpp"

using nlohmann::json;
using namespace std::chrono_literals;

static std::array<uint8_t, 7> prefix(uint32_t frame_len, uint8_t type, uint16_t header_len) {
  return {uint8_t(frame_len >> 24), uint8_t(frame_len >> 16), uint8_t(frame_len >> 8),
          uint8_t(frame_len),       type,                     uint8_t(header_len >> 8),
          uint8_t(header_len)};
}

static void test_wire() {
  auto h = wire::parse_head(prefix(3 + 2 + 5, 1, 2));
  assert(h && h->type == 1 && h->header_len == 2 && h->payload_len == 5);
  assert(wire::parse_head(prefix(3, 3, 0)));                      // smallest legal frame
  assert(!wire::parse_head(prefix(2, 3, 0)));                     // too short for type+header_len
  assert(wire::parse_head(prefix(wire::kMaxFrame, 1, 0)));        // exactly at the cap
  assert(!wire::parse_head(prefix(wire::kMaxFrame + 1, 1, 0)));   // over the cap
  assert(!wire::parse_head(prefix(0xffffffff, 1, 0)));
  assert(wire::parse_head(prefix(3 + 10, 1, 10)));                // header fills the frame
  assert(!wire::parse_head(prefix(3 + 10, 1, 11)));               // header_len past the end
}

static void test_arena() {
  Arena a;
  auto x = a.add("x", 100, 0);
  auto y = a.add("y", 200, 0);
  auto z = a.add("z", 300, 0);
  assert(x.size() == 100 && y.size() == 200 && z.size() == 300);
  assert(y.data() == x.data() + 100 && z.data() == y.data() + 200);
  assert(a.add("x", 1, 0).empty());                 // duplicate name
  assert(a.add("e", 0, 0).empty());                 // empty secret
  assert(a.add("big", Arena::kSize, 0).empty());    // no room

  std::memset(y.data(), 0xAA, y.size());
  bool seen = false;
  assert(a.with("y", [&](std::span<const uint8_t> b) { seen = b.size() == 200 && b[199] == 0xAA; }));
  assert(seen && !a.with("nope", [](auto) {}));

  // Removal zeroes the range. The mapping is still ours, so reading it back is defined.
  assert(a.remove("y") && !a.remove("y"));
  for (uint8_t b : y) assert(b == 0);

  // The gap is reused first-fit; something too big for it goes after z.
  assert(a.add("w", 300, 0).data() == z.data() + 300);
  assert(a.add("v", 200, 0).data() == y.data());

  // Expiry zeroes too.
  auto t = a.add("t", 8, 1000);
  std::memset(t.data(), 0xBB, t.size());
  a.reap(999);
  assert(a.with("t", [](auto) {}));
  a.reap(1000);
  assert(!a.with("t", [](auto) {}));
  for (uint8_t b : t) assert(b == 0);
  assert(a.with("x", [](auto) {}));                 // never-expiring entries survive
}

// --- control handlers, driven over a socketpair ---

struct Reply {
  uint8_t type;
  json header;
};

static Reply roundtrip(int fd, uint8_t type, std::string_view header, std::string_view payload = {}) {
  assert(wire::write_frame(fd, type, header,
                           {reinterpret_cast<const uint8_t*>(payload.data()), payload.size()}));
  uint8_t pre[wire::kPrefix];
  auto deadline = wire::Clock::now() + 5s;
  assert(wire::read_exact(fd, pre, sizeof pre, deadline));
  auto head = wire::parse_head(pre);
  assert(head && head->payload_len == 0);  // no reply ever carries a payload in M0
  std::string hdr(head->header_len, '\0');
  assert(wire::read_exact(fd, hdr.data(), hdr.size(), deadline));
  return {head->type, json::parse(hdr)};
}

static void test_control() {
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    Arena arena;
    serve_conn(sv[1], arena);
    _exit(0);
  }
  close(sv[1]);
  int fd = sv[0];
  auto failed = [](const Reply& r, const char* code) {
    return r.type == wire::Fail && r.header == json{{"code", code}};
  };

  assert(roundtrip(fd, wire::SecretAdd, R"({"name":"openai"})", "sk-real-key").type == wire::Ok);
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":"openai"})", "again"), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":"a","extra":1})", "k"), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":"../etc"})", "k"), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":".."})", "k"), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":"a","ttl_s":-1})", "k"), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, R"({"name":"a"})", ""), "bad_request"));
  assert(failed(roundtrip(fd, wire::SecretAdd, "not json", "k"), "bad_request"));
  assert(roundtrip(fd, wire::SecretAdd, R"({"name":"tmp","ttl_s":3600})", "k2").type == wire::Ok);

  // Unknown type: FAIL, and the connection stays usable.
  assert(failed(roundtrip(fd, 99, "{}", "ignored payload"), "bad_request"));

  auto ls = roundtrip(fd, wire::SecretList, "{}");
  assert(ls.type == wire::Ok && ls.header["secrets"].size() == 2);
  assert(ls.header["secrets"][0] == (json{{"name", "openai"}, {"size", 11}, {"expires", 0}}));
  assert(ls.header["secrets"][1]["expires"].get<int64_t>() > std::time(nullptr));
  assert(ls.header.dump().find("sk-real-key") == std::string::npos);  // never the bytes

  assert(roundtrip(fd, wire::SecretRemove, R"({"name":"openai"})").type == wire::Ok);
  assert(failed(roundtrip(fd, wire::SecretRemove, R"({"name":"openai"})"), "not_found"));
  assert(roundtrip(fd, wire::SecretList, "{}").header["secrets"].size() == 1);

  // A bad prefix ends the connection after one FAIL.
  uint8_t bad[wire::kPrefix] = {0xff, 0xff, 0xff, 0xff, 1, 0, 0};
  assert(write(fd, bad, sizeof bad) == sizeof bad);
  uint8_t buf[64];
  ssize_t total = 0, k;
  while ((k = read(fd, buf, sizeof buf)) > 0) total += k;
  assert(k == 0 && total > 0);
  close(fd);
}

int main() {
  test_wire();
  test_arena();
  test_control();
  std::puts("ok");
}
