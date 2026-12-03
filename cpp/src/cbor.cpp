#include "mldsa_passkeys/cbor.hpp"

#include <algorithm>

namespace mldsa_pk::cbor {

bool Value::operator==(const Value& o) const { return v == o.v; }

const Value* Value::get(const Value& key) const {
  const Map* m = as_map();
  if (!m) return nullptr;
  for (const auto& [k, val] : *m)
    if (k == key) return &val;
  return nullptr;
}

namespace {

void head(Bytes& out, std::uint8_t major, std::uint64_t n) {
  std::uint8_t m = std::uint8_t(major << 5);
  auto be = [&](int bytes) {
    for (int i = bytes - 1; i >= 0; --i) out.push_back(std::uint8_t(n >> (8 * i)));
  };
  if (n < 24) {
    out.push_back(std::uint8_t(m | n));
  } else if (n < 0x100) {
    out.push_back(m | 24);
    be(1);
  } else if (n < 0x10000) {
    out.push_back(m | 25);
    be(2);
  } else if (n < 0x100000000ULL) {
    out.push_back(m | 26);
    be(4);
  } else {
    out.push_back(m | 27);
    be(8);
  }
}

void encode_into(Bytes& out, const Value& v) {
  struct Visitor {
    Bytes& out;
    void operator()(std::int64_t i) const { i >= 0 ? head(out, 0, std::uint64_t(i)) : head(out, 1, ~std::uint64_t(i)); }
    void operator()(const Bytes& b) const {
      head(out, 2, b.size());
      out.insert(out.end(), b.begin(), b.end());
    }
    void operator()(const std::string& s) const {
      head(out, 3, s.size());
      out.insert(out.end(), s.begin(), s.end());
    }
    void operator()(const Array& a) const {
      head(out, 4, a.size());
      for (const auto& x : a) encode_into(out, x);
    }
    void operator()(const Map& m) const {
      std::vector<std::pair<Bytes, Bytes>> e;
      for (const auto& [k, val] : m) e.emplace_back(encode(k), encode(val));
      // Deterministic order: bytewise lexicographic on the encoded keys (RFC 8949 §4.2.1).
      std::sort(e.begin(), e.end(), [](const auto& x, const auto& y) {
        const Bytes& a = x.first;
        const Bytes& b = y.first;
        std::size_t n = std::min(a.size(), b.size());
        for (std::size_t i = 0; i < n; ++i)
          if (a[i] != b[i]) return a[i] < b[i];
        return a.size() < b.size();
      });
      head(out, 5, e.size());
      for (const auto& [k, val] : e) {
        out.insert(out.end(), k.begin(), k.end());
        out.insert(out.end(), val.begin(), val.end());
      }
    }
    void operator()(bool b) const { out.push_back(b ? 0xf5 : 0xf4); }
    void operator()(Null) const { out.push_back(0xf6); }
  };
  std::visit(Visitor{out}, v.v);
}

bool valid_utf8(ByteView s) {
  std::size_t i = 0;
  while (i < s.size()) {
    std::uint8_t c = s[i];
    std::size_t n;
    std::uint32_t cp;
    if (c < 0x80) { ++i; continue; }
    if ((c & 0xe0) == 0xc0) { n = 1; cp = c & 0x1f; }
    else if ((c & 0xf0) == 0xe0) { n = 2; cp = c & 0x0f; }
    else if ((c & 0xf8) == 0xf0) { n = 3; cp = c & 0x07; }
    else return false;
    if (i + n >= s.size()) return false;
    for (std::size_t j = 1; j <= n; ++j) {
      if ((s[i + j] & 0xc0) != 0x80) return false;
      cp = cp << 6 | (s[i + j] & 0x3f);
    }
    static constexpr std::uint32_t kMin[4] = {0, 0x80, 0x800, 0x10000};
    if (cp < kMin[n] || cp > 0x10ffff || (cp >= 0xd800 && cp < 0xe000)) return false;
    i += n + 1;
  }
  return true;
}

constexpr int kMaxDepth = 16;

struct Reader {
  ByteView buf;
  std::size_t pos = 0;
  std::optional<DecodeError> err;

  bool fail(DecodeError e) {
    if (!err) err = e;
    return false;
  }

  bool take(std::size_t n, ByteView& out) {
    if (n > buf.size() - pos) return fail(DecodeError::Truncated);
    out = buf.subspan(pos, n);
    pos += n;
    return true;
  }

  bool arg(std::uint8_t info, std::uint64_t& n) {
    if (info < 24) {
      n = info;
      return true;
    }
    int bytes;
    std::uint64_t min;
    switch (info) {
      case 24: bytes = 1; min = 24; break;
      case 25: bytes = 2; min = 0x100; break;
      case 26: bytes = 4; min = 0x10000; break;
      case 27: bytes = 8; min = 0x100000000ULL; break;
      default: return fail(DecodeError::Unsupported);
    }
    ByteView b;
    if (!take(std::size_t(bytes), b)) return false;
    n = 0;
    for (auto x : b) n = n << 8 | x;
    if (n < min) return fail(DecodeError::NonCanonical);
    return true;
  }

  bool length(std::uint8_t info, std::size_t& n) {
    std::uint64_t v;
    if (!arg(info, v)) return false;
    if (v > buf.size() - pos) return fail(DecodeError::Truncated);
    n = std::size_t(v);
    return true;
  }

  bool value(int depth, Value& out) {
    if (depth > kMaxDepth) return fail(DecodeError::TooDeep);
    ByteView ib;
    if (!take(1, ib)) return false;
    std::uint8_t major = ib[0] >> 5, info = ib[0] & 0x1f;
    switch (major) {
      case 0:
      case 1: {
        std::uint64_t n;
        if (!arg(info, n)) return false;
        if (n > std::uint64_t(INT64_MAX)) return fail(DecodeError::IntegerRange);
        out = major == 0 ? Value(std::int64_t(n)) : Value(-1 - std::int64_t(n));
        return true;
      }
      case 2:
      case 3: {
        std::size_t n;
        ByteView b;
        if (!length(info, n) || !take(n, b)) return false;
        if (major == 2) {
          out = Value(Bytes(b.begin(), b.end()));
        } else {
          if (!valid_utf8(b)) return fail(DecodeError::BadUtf8);
          out = Value(std::string(b.begin(), b.end()));
        }
        return true;
      }
      case 4: {
        std::size_t n;
        if (!length(info, n)) return false;
        Array a(n);
        for (auto& x : a)
          if (!value(depth + 1, x)) return false;
        out = Value(std::move(a));
        return true;
      }
      case 5: {
        std::size_t n;
        if (!length(info, n)) return false;
        Map m;
        m.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
          Value k, v;
          if (!value(depth + 1, k)) return false;
          if (!k.as_int() && !k.as_text()) return fail(DecodeError::Unsupported);
          for (const auto& e : m)
            if (e.first == k) return fail(DecodeError::DuplicateKey);
          if (!value(depth + 1, v)) return false;
          m.emplace_back(std::move(k), std::move(v));
        }
        out = Value(std::move(m));
        return true;
      }
      case 7:
        if (info == 20) out = Value(false);
        else if (info == 21) out = Value(true);
        else if (info == 22) out = Value();
        else return fail(DecodeError::Unsupported);
        return true;
      default:
        return fail(DecodeError::Unsupported);
    }
  }
};

}  // namespace

Bytes encode(const Value& v) {
  Bytes out;
  encode_into(out, v);
  return out;
}

std::variant<Decoded, DecodeError> decode_first(ByteView buf) {
  Reader r{buf, 0, std::nullopt};
  Value v;
  if (!r.value(0, v)) return *r.err;
  return Decoded{std::move(v), r.pos};
}

std::variant<Value, DecodeError> decode(ByteView buf) {
  auto d = decode_first(buf);
  if (auto* e = std::get_if<DecodeError>(&d)) return *e;
  auto& ok = *std::get_if<Decoded>(&d);
  if (ok.length != buf.size()) return DecodeError::TrailingBytes;
  return std::move(ok.value);
}

}  // namespace mldsa_pk::cbor
