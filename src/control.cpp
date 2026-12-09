#include "control.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <initializer_list>
#include <optional>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "wire.hpp"

using nlohmann::json;
using namespace std::chrono_literals;

namespace {

constexpr auto kFrameDeadline = 5s;
constexpr uint64_t kMaxTtl = 10ull * 365 * 86400;

// Parses a header as a JSON object and rejects any key outside `allowed`.
std::optional<json> parse_header(std::string_view s,
                                 std::initializer_list<std::string_view> allowed) {
  json j = json::parse(s, nullptr, /*allow_exceptions=*/false);
  if (!j.is_object()) return std::nullopt;
  for (auto it = j.begin(); it != j.end(); ++it)
    if (std::ranges::find(allowed, std::string_view(it.key())) == allowed.end())
      return std::nullopt;
  return j;
}

// Names end up in logs, listings and (later) file paths: keep them boring.
std::optional<std::string> header_name(const std::optional<json>& j) {
  if (!j || !j->contains("name") || !(*j)["name"].is_string()) return std::nullopt;
  auto name = (*j)["name"].get<std::string>();
  auto ok = [](unsigned char c) { return std::isalnum(c) || c == '_' || c == '-' || c == '.'; };
  // No leading dot: rules out "." and "..", which are all-legal characters but not files.
  if (name.empty() || name.size() > 64 || name.front() == '.' || !std::ranges::all_of(name, ok))
    return std::nullopt;
  return name;
}

bool fail(int fd, const char* code) {
  return wire::write_frame(fd, wire::Fail, json{{"code", code}}.dump());
}

bool drain(int fd, size_t n, wire::Clock::time_point deadline) {
  uint8_t buf[4096];
  bool ok = true;
  while (n > 0 && ok) {
    size_t k = std::min(n, sizeof buf);
    ok = wire::read_exact(fd, buf, k, deadline);
    n -= k;
  }
  explicit_bzero(buf, sizeof buf);  // a rejected SECRET_ADD payload is still a secret
  return ok;
}

// The payload goes from the socket straight into the arena; it never touches the heap.
bool on_add(int fd, Arena& arena, std::string_view hdr, size_t payload_len,
            wire::Clock::time_point deadline) {
  auto j = parse_header(hdr, {"name", "ttl_s"});
  auto name = header_name(j);
  uint64_t ttl = 0;
  bool valid = name.has_value();
  if (valid && j->contains("ttl_s")) {
    valid = (*j)["ttl_s"].is_number_unsigned();
    if (valid) ttl = (*j)["ttl_s"].get<uint64_t>();
    valid = valid && ttl <= kMaxTtl;
  }
  std::span<uint8_t> dst;
  if (valid) dst = arena.add(*name, payload_len, ttl ? std::time(nullptr) + int64_t(ttl) : 0);
  // Covers bad header, duplicate name, empty payload and a full arena.
  if (dst.empty()) return drain(fd, payload_len, deadline) && fail(fd, "bad_request");
  if (!wire::read_exact(fd, dst.data(), dst.size(), deadline)) {
    arena.remove(*name);
    return false;
  }
  return wire::write_frame(fd, wire::Ok, "{}");
}

bool on_remove(int fd, Arena& arena, std::string_view hdr) {
  auto name = header_name(parse_header(hdr, {"name"}));
  if (!name) return fail(fd, "bad_request");
  if (!arena.remove(*name)) return fail(fd, "not_found");
  return wire::write_frame(fd, wire::Ok, "{}");
}

// Names, sizes and expiry only. No message returns secret bytes.
bool on_list(int fd, const Arena& arena, std::string_view hdr) {
  if (!parse_header(hdr, {})) return fail(fd, "bad_request");
  json secrets = json::array();
  for (const auto& e : arena.entries())
    secrets.push_back({{"name", e.name}, {"size", e.len}, {"expires", e.expires}});
  return wire::write_frame(fd, wire::Ok, json{{"secrets", std::move(secrets)}}.dump());
}

}  // namespace

void serve_conn(int fd, Arena& arena) {
  timeval tv{.tv_sec = kFrameDeadline.count(), .tv_usec = 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);  // a stalled reader cannot hang us

  for (;;) {
    auto deadline = wire::Clock::now() + kFrameDeadline;
    uint8_t pre[wire::kPrefix];
    if (!wire::read_exact(fd, pre, sizeof pre, deadline)) return;
    auto head = wire::parse_head(pre);
    if (!head) {
      fail(fd, "bad_request");
      return;  // framing is lost; the connection cannot continue
    }
    std::string hdr(head->header_len, '\0');
    if (!wire::read_exact(fd, hdr.data(), hdr.size(), deadline)) return;

    arena.reap(std::time(nullptr));
    bool ok;
    if (head->type == wire::SecretAdd) {
      ok = on_add(fd, arena, hdr, head->payload_len, deadline);
    } else if (!drain(fd, head->payload_len, deadline)) {
      return;
    } else if (head->payload_len != 0) {
      ok = fail(fd, "bad_request");
    } else if (head->type == wire::SecretRemove) {
      ok = on_remove(fd, arena, hdr);
    } else if (head->type == wire::SecretList) {
      ok = on_list(fd, arena, hdr);
    } else { 
      ok = fail(fd, "bad_request");  // unknown type: reply and stay open, as ssh-agent does
    }
    if (!ok) return;
  }
}

int serve(const std::string& sock_path, uid_t operator_uid) {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (sock_path.size() >= sizeof addr.sun_path) {
    std::fprintf(stderr, "envd: socket path too long\n");
    return 1;
  }
  std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

  Arena arena;
  int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (ls < 0) return std::perror("envd: socket"), 1;
  unlink(sock_path.c_str());
  umask(0177);  // the socket is 0600 from the instant it exists
  if (bind(ls, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0)
    return std::perror("envd: bind"), 1;
  if (operator_uid != geteuid() && chown(sock_path.c_str(), operator_uid, gid_t(-1)) != 0)
    return std::perror("envd: chown control socket"), 1;
  if (listen(ls, 16) != 0) return std::perror("envd: listen"), 1;
  std::fprintf(stderr, "envd: arena=mlock control=%s operator_uid=%u\n", sock_path.c_str(),
               unsigned(operator_uid));

  for (;;) {
    pollfd pfd{ls, POLLIN, 0};
    int r = poll(&pfd, 1, 1000);
    arena.reap(std::time(nullptr));  // secrets expire even when nobody is talking to us
    if (r <= 0) continue;
    int fd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) continue;
    ucred cred{};
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 && cred.uid == operator_uid)
      serve_conn(fd, arena);
    close(fd);  // wrong uid: closed with no reply
  }
}
