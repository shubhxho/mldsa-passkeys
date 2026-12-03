// Tiny test harness: TEST(name) { CHECK(cond); } and a main that runs them all.
#pragma once

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

#include "mldsa_passkeys/json.hpp"

namespace test {
struct Case {
  const char* name;
  std::function<void()> fn;
};
inline std::vector<Case>& registry() {
  static std::vector<Case> r;
  return r;
}
inline int failures = 0;
struct Register {
  Register(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};

inline mldsa_pk::json::Value load(const std::string& name) {
  std::ifstream f(std::string(VECTORS_DIR) + "/" + name);
  if (!f) {
    std::fprintf(stderr, "cannot open %s\n", name.c_str());
    std::exit(2);
  }
  std::stringstream ss;
  ss << f.rdbuf();
  auto v = mldsa_pk::json::parse(ss.str());
  if (!v) {
    std::fprintf(stderr, "bad JSON in %s\n", name.c_str());
    std::exit(2);
  }
  return *v;
}

inline std::vector<std::string> list_dir(const std::string& sub) {
  std::vector<std::string> out;
  for (const auto& e : std::filesystem::directory_iterator(std::string(VECTORS_DIR) + "/" + sub)) out.push_back(e.path().filename().string());
  return out;
}

inline const std::string& str(const mldsa_pk::json::Value& v, const char* k) {
  static const std::string empty;
  const auto* x = v.get(k);
  return x && x->as_string() ? *x->as_string() : empty;
}
}  // namespace test

#define TEST(name)                                         \
  static void name();                                      \
  static test::Register reg_##name(#name, name);           \
  static void name()

#define CHECK(cond)                                                                 \
  do {                                                                              \
    if (!(cond)) {                                                                  \
      std::fprintf(stderr, "  %s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
      ++test::failures;                                                             \
    }                                                                               \
  } while (0)

#define TEST_MAIN                                                              \
  int main() {                                                                 \
    int checks_before;                                                         \
    for (auto& c : test::registry()) {                                         \
      checks_before = test::failures;                                          \
      c.fn();                                                                  \
      std::printf("%s %s\n", test::failures == checks_before ? "ok  " : "FAIL", c.name); \
    }                                                                          \
    std::printf("%zu tests, %d failed checks\n", test::registry().size(), test::failures); \
    return test::failures ? 1 : 0;                                             \
  }
