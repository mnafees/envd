#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "control.hpp"
#include "wire.hpp"

using nlohmann::json;
using namespace std::chrono_literals;

namespace {

int usage() {
  std::fputs("usage: envd serve [--operator-uid UID]\n"
             "       envd add <name> [--ttl 8h]\n"
             "       envd rm <name>\n"
             "       envd ls\n"
             "control socket: $ENVD_SOCKET, default /run/envd/control.sock\n",
             stderr);
  return 2;
}

std::string socket_path() {
  const char* p = std::getenv("ENVD_SOCKET");
  return p ? p : "/run/envd/control.sock";
}

// "90", "90s", "15m", "8h", "7d" -> seconds.
std::optional<uint64_t> parse_duration(std::string_view s) {
  uint64_t n = 0;
  auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
  if (ec != std::errc{}) return std::nullopt;
  std::string_view unit(p, s.data() + s.size());
  uint64_t mult = unit.empty() || unit == "s" ? 1
                  : unit == "m"               ? 60
                  : unit == "h"               ? 3600
                  : unit == "d"               ? 86400
                                              : 0;
  if (mult == 0 || n > UINT64_MAX / mult) return std::nullopt;
  return n * mult;
}

// Sends one request and returns the OK header, or prints why not.
std::optional<json> call(uint8_t type, const json& header, std::span<const uint8_t> payload = {}) {
  std::string path = socket_path();
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof addr.sun_path) {
    std::fprintf(stderr, "envd: socket path too long\n");
    return std::nullopt;
  }
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0 || connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
    std::fprintf(stderr, "envd: connect %s: %s\n", path.c_str(), std::strerror(errno));
    return std::nullopt;
  }

  std::optional<json> out;
  auto deadline = wire::Clock::now() + 10s;
  uint8_t pre[wire::kPrefix];
  std::optional<wire::Head> head;
  std::string hdr;
  if (wire::write_frame(fd, type, header.dump(), payload) &&
      wire::read_exact(fd, pre, sizeof pre, deadline) && (head = wire::parse_head(pre)) &&
      (hdr.resize(head->header_len), wire::read_exact(fd, hdr.data(), hdr.size(), deadline))) {
    json j = json::parse(hdr, nullptr, false);
    if (head->type == wire::Ok && j.is_object())
      out = std::move(j);
    else
      std::fprintf(stderr, "envd: %s\n", j.value("code", "bad reply").c_str());
  } else {
    // The daemon drops non-operator peers without a word.
    std::fprintf(stderr, "envd: no reply from daemon (are you the operator?)\n");
  }
  close(fd);
  return out;
}

// Reads a secret from the terminal with echo off, or from piped stdin.
// Returns the length, or -1 if it is empty or does not fit.
ssize_t read_secret(uint8_t* buf, size_t cap) {
  bool tty = isatty(STDIN_FILENO);
  termios old{};
  if (tty) {
    tcgetattr(STDIN_FILENO, &old);
    termios noecho = old;
    noecho.c_lflag &= ~tcflag_t(ECHO);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &noecho);
    std::fputs("secret: ", stderr);
  }
  size_t n = 0;
  ssize_t k;
  while (n < cap && (k = read(STDIN_FILENO, buf + n, cap - n)) > 0) {
    n += size_t(k);
    if (tty && buf[n - 1] == '\n') break;
  }
  if (tty) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    std::fputc('\n', stderr);
  }
  if (n == cap) return -1;  // cannot tell a full buffer from a truncated secret
  if (n > 0 && buf[n - 1] == '\n') --n;
  return n > 0 ? ssize_t(n) : -1;
}

int cmd_add(std::string_view name, uint64_t ttl) {
  uint8_t secret[16384];
  ssize_t n = read_secret(secret, sizeof secret);
  int rc = 1;
  if (n < 0) {
    std::fprintf(stderr, "envd: secret is empty or longer than %zu bytes\n", sizeof secret - 1);
  } else {
    json header{{"name", name}};
    if (ttl) header["ttl_s"] = ttl;
    rc = call(wire::SecretAdd, header, {secret, size_t(n)}) ? 0 : 1;
  }
  explicit_bzero(secret, sizeof secret);
  return rc;
}

int cmd_ls() {
  auto reply = call(wire::SecretList, json::object());
  if (!reply) return 1;
  for (const auto& s : reply->value("secrets", json::array())) {
    char when[32] = "never";
    if (std::time_t t = s.value("expires", int64_t{0}); t != 0) {
      std::tm tm{};
      gmtime_r(&t, &tm);
      std::strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    }
    std::printf("%s\t%zu\t%s\n", s.value("name", "?").c_str(), s.value("size", size_t{0}), when);
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) try {
  if (argc < 2) return usage();
  std::string_view cmd = argv[1];

  if (cmd == "serve") {
    uid_t operator_uid = getuid();
    if (argc == 4 && std::string_view(argv[2]) == "--operator-uid") {
      std::string_view v = argv[3];
      if (std::from_chars(v.data(), v.data() + v.size(), operator_uid).ptr != v.data() + v.size())
        return usage();
    } else if (argc != 2) {
      return usage();
    }
    return serve(socket_path(), operator_uid);
  }
  if (cmd == "add") {
    uint64_t ttl = 0;
    if (argc == 5 && std::string_view(argv[3]) == "--ttl") {
      auto d = parse_duration(argv[4]);
      if (!d || *d == 0) return usage();
      ttl = *d;
    } else if (argc != 3) {
      return usage();
    }
    return cmd_add(argv[2], ttl);
  }
  if (cmd == "rm" && argc == 3) return call(wire::SecretRemove, json{{"name", argv[2]}}) ? 0 : 1;
  if (cmd == "ls" && argc == 2) return cmd_ls();
  return usage();
} catch (const std::exception& e) {
  std::fprintf(stderr, "envd: %s\n", e.what());
  return 1;
}
