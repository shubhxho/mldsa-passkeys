// Minimal strict CBOR (RFC 8949). Integers in int64 range, byte/text strings, arrays,
// maps with integer or text keys, false/true/null. Rejects floats, tags, indefinite
// lengths, non-shortest integers, duplicate keys, bad UTF-8, nesting deeper than 16.
// Encoding is deterministic (§4.2.1): shortest lengths, map keys sorted by encoding.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "mldsa_passkeys/common.hpp"

namespace mldsa_pk::cbor {

struct Value;
using Array = std::vector<Value>;
using Map = std::vector<std::pair<Value, Value>>;

struct Null {
  bool operator==(const Null&) const = default;
};

struct Value {
  std::variant<std::int64_t, Bytes, std::string, Array, Map, bool, Null> v;

  Value() : v(Null{}) {}
  Value(std::int64_t i) : v(i) {}           // NOLINT
  Value(int i) : v(std::int64_t{i}) {}      // NOLINT
  Value(Bytes b) : v(std::move(b)) {}       // NOLINT
  Value(std::string s) : v(std::move(s)) {} // NOLINT
  Value(const char* s) : v(std::string(s)) {}  // NOLINT
  Value(Array a) : v(std::move(a)) {}       // NOLINT
  Value(Map m) : v(std::move(m)) {}         // NOLINT
  Value(bool b) : v(b) {}                   // NOLINT

  bool operator==(const Value&) const;

  const std::int64_t* as_int() const { return std::get_if<std::int64_t>(&v); }
  const Bytes* as_bytes() const { return std::get_if<Bytes>(&v); }
  const std::string* as_text() const { return std::get_if<std::string>(&v); }
  const Map* as_map() const { return std::get_if<Map>(&v); }

  // Map lookup by integer or text key; nullptr if absent or not a map.
  const Value* get(const Value& key) const;
};

enum class DecodeError { Truncated, NonCanonical, Unsupported, DuplicateKey, BadUtf8, TooDeep, TrailingBytes, IntegerRange };

struct Decoded {
  Value value;
  std::size_t length;
};

Bytes encode(const Value& v);
// Decode one item from the front of `buf`.
std::variant<Decoded, DecodeError> decode_first(ByteView buf);
// Decode exactly one item.
std::variant<Value, DecodeError> decode(ByteView buf);

}  // namespace mldsa_pk::cbor
