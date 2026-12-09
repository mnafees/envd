// Fixed secret arena outside the C++ heap. Only entry metadata lives on the heap.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

class Arena {
 public:
  static constexpr size_t kSize = 64 * 1024;
  static constexpr size_t kMaxEntries = 256;  // keeps a SECRET_LIST reply inside one header

  struct Entry {
    std::string name;
    size_t off;
    size_t len;
    int64_t expires;  // unix seconds, 0 = never
  };

  Arena();  // throws std::system_error if the memory cannot be mapped and locked
  ~Arena();
  Arena(const Arena&) = delete;
  Arena& operator=(const Arena&) = delete;

  // Reserves len bytes for the caller to fill in place. Returns an empty span if
  // the name is taken, len is 0, or there is no room.
  std::span<uint8_t> add(std::string_view name, size_t len, int64_t expires);

  // Zeroes and frees. False if there is no such secret.
  bool remove(std::string_view name);

  // Zeroes and frees everything that expired at or before now.
  void reap(int64_t now);

  // The only way to read a secret. The span aliases arena memory and must not escape fn.
  template <class F>
  bool with(std::string_view name, F&& fn) const {
    for (const Entry& e : entries_)
      if (e.name == name) {
        fn(std::span<const uint8_t>(base_ + e.off, e.len));
        return true;
      }
    return false;
  }

  const std::vector<Entry>& entries() const { return entries_; }

 private:
  std::vector<Entry>::iterator erase(std::vector<Entry>::iterator it);

  uint8_t* base_;
  std::vector<Entry> entries_;  // sorted by off; the gaps between them are the free list
};
