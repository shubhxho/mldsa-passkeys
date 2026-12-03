// Small strict JSON parser and writer (RFC 8259). Objects keep key order; duplicate keys,
// lone surrogates, raw control characters and trailing data are rejected.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace mldsa_pk::json {

struct Value;
using Array = std::vector<Value>;
using Object = std::vector<std::pair<std::string, Value>>;
struct Null {
  bool operator==(const Null&) const = default;
};
// Numbers are kept as source text.
struct Number {
  std::string text;
  bool operator==(const Number&) const = default;
};

struct Value {
  std::variant<Null, bool, Number, std::string, Array, Object> v;

  Value() = default;
  Value(bool b) : v(b) {}                     // NOLINT
  Value(Number n) : v(std::move(n)) {}        // NOLINT
  Value(std::string s) : v(std::move(s)) {}   // NOLINT
  Value(const char* s) : v(std::string(s)) {} // NOLINT
  Value(Array a) : v(std::move(a)) {}         // NOLINT
  Value(Object o) : v(std::move(o)) {}        // NOLINT
  bool operator==(const Value&) const;

  const Value* get(std::string_view key) const;
  const std::string* as_string() const { return std::get_if<std::string>(&v); }
  const Array* as_array() const { return std::get_if<Array>(&v); }
  const Object* as_object() const { return std::get_if<Object>(&v); }
  const bool* as_bool() const { return std::get_if<bool>(&v); }

  std::string dump() const;
};

std::optional<Value> parse(std::string_view text);

}  // namespace mldsa_pk::json
