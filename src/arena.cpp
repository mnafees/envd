#include "arena.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/mman.h>
#include <system_error>

// M0: anonymous mmap + mlock. memfd_secret with this as the fallback arrives in M3.
Arena::Arena() {
  void* p = mmap(nullptr, kSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) throw std::system_error(errno, std::generic_category(), "arena mmap");
  // Fail closed: an arena that can swap, dump or leak into a fork is not an arena.
  if (mlock(p, kSize) != 0 || madvise(p, kSize, MADV_DONTDUMP) != 0 ||
      madvise(p, kSize, MADV_WIPEONFORK) != 0) {
    int e = errno;
    munmap(p, kSize);
    throw std::system_error(e, std::generic_category(), "arena mlock/madvise");
  }
  base_ = static_cast<uint8_t*>(p);
}

Arena::~Arena() {
  explicit_bzero(base_, kSize);
  munmap(base_, kSize);
}

std::span<uint8_t> Arena::add(std::string_view name, size_t len, int64_t expires) {
  if (len == 0 || len > kSize || entries_.size() >= kMaxEntries) return {};
  if (std::ranges::any_of(entries_, [&](const Entry& e) { return e.name == name; })) return {};
  // First fit over the gaps between entries.
  size_t off = 0;
  auto it = entries_.begin();
  for (; it != entries_.end(); ++it) {
    if (it->off - off >= len) break;
    off = it->off + it->len;
  }
  if (it == entries_.end() && kSize - off < len) return {};
  entries_.insert(it, Entry{std::string(name), off, len, expires});
  return {base_ + off, len};
}

std::vector<Arena::Entry>::iterator Arena::erase(std::vector<Entry>::iterator it) {
  explicit_bzero(base_ + it->off, it->len);
  return entries_.erase(it);
}

bool Arena::remove(std::string_view name) {
  auto it = std::ranges::find_if(entries_, [&](const Entry& e) { return e.name == name; });
  if (it == entries_.end()) return false;
  erase(it);
  return true;
}

void Arena::reap(int64_t now) {
  for (auto it = entries_.begin(); it != entries_.end();)
    it = (it->expires != 0 && it->expires <= now) ? erase(it) : it + 1;
}
