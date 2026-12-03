#include "mldsa_passkeys/json.hpp"

#include <cstdint>

namespace mldsa_pk::json {

bool Value::operator==(const Value& o) const { return v == o.v; }

const Value* Value::get(std::string_view key) const {
  const Object* o = as_object();
  if (!o) return nullptr;
  for (const auto& [k, val] : *o)
    if (k == key) return &val;
  return nullptr;
}

namespace {

void dump_string(std::string& out, const std::string& s) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += "\\u00";
          out.push_back(kHex[c >> 4]);
          out.push_back(kHex[c & 15]);
        } else {
          out.push_back(char(c));
        }
    }
  }
  out.push_back('"');
}

void dump_into(std::string& out, const Value& v) {
  struct Visitor {
    std::string& out;
    void operator()(Null) const { out += "null"; }
    void operator()(bool b) const { out += b ? "true" : "false"; }
    void operator()(const Number& n) const { out += n.text; }
    void operator()(const std::string& s) const { dump_string(out, s); }
    void operator()(const Array& a) const {
      out.push_back('[');
      for (std::size_t i = 0; i < a.size(); ++i) {
        if (i) out.push_back(',');
        dump_into(out, a[i]);
      }
      out.push_back(']');
    }
    void operator()(const Object& o) const {
      out.push_back('{');
      for (std::size_t i = 0; i < o.size(); ++i) {
        if (i) out.push_back(',');
        dump_string(out, o[i].first);
        out.push_back(':');
        dump_into(out, o[i].second);
      }
      out.push_back('}');
    }
  };
  std::visit(Visitor{out}, v.v);
}

void put_utf8(std::string& out, std::uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(char(cp));
  } else if (cp < 0x800) {
    out.push_back(char(0xc0 | cp >> 6));
    out.push_back(char(0x80 | (cp & 0x3f)));
  } else if (cp < 0x10000) {
    out.push_back(char(0xe0 | cp >> 12));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(char(0x80 | (cp & 0x3f)));
  } else {
    out.push_back(char(0xf0 | cp >> 18));
    out.push_back(char(0x80 | ((cp >> 12) & 0x3f)));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(char(0x80 | (cp & 0x3f)));
  }
}

constexpr int kMaxDepth = 32;

struct Parser {
  std::string_view s;
  std::size_t pos = 0;

  void ws() {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r')) ++pos;
  }
  bool eat(char c) {
    if (pos < s.size() && s[pos] == c) {
      ++pos;
      return true;
    }
    return false;
  }
  bool lit(std::string_view w) {
    if (s.substr(pos, w.size()) != w) return false;
    pos += w.size();
    return true;
  }
  bool digits() {
    std::size_t start = pos;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
    return pos > start;
  }
  bool hex4(std::uint32_t& out) {
    if (pos + 4 > s.size()) return false;
    out = 0;
    for (int i = 0; i < 4; ++i) {
      char c = s[pos++];
      int d = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
      if (d < 0) return false;
      out = out << 4 | std::uint32_t(d);
    }
    return true;
  }

  // Validates UTF-8 of raw (unescaped) bytes as it copies them.
  bool raw_utf8(std::string& out) {
    unsigned char c = static_cast<unsigned char>(s[pos]);
    std::size_t n;
    std::uint32_t cp;
    if (c < 0x80) { out.push_back(char(c)); ++pos; return true; }
    if ((c & 0xe0) == 0xc0) { n = 1; cp = c & 0x1f; }
    else if ((c & 0xf0) == 0xe0) { n = 2; cp = c & 0x0f; }
    else if ((c & 0xf8) == 0xf0) { n = 3; cp = c & 0x07; }
    else return false;
    if (pos + n >= s.size()) return false;
    for (std::size_t j = 1; j <= n; ++j) {
      unsigned char d = static_cast<unsigned char>(s[pos + j]);
      if ((d & 0xc0) != 0x80) return false;
      cp = cp << 6 | (d & 0x3f);
    }
    static constexpr std::uint32_t kMin[4] = {0, 0x80, 0x800, 0x10000};
    if (cp < kMin[n] || cp > 0x10ffff || (cp >= 0xd800 && cp < 0xe000)) return false;
    out.append(s.substr(pos, n + 1));
    pos += n + 1;
    return true;
  }

  bool string(std::string& out) {
    if (!eat('"')) return false;
    for (;;) {
      if (pos >= s.size()) return false;
      char c = s[pos];
      if (c == '"') {
        ++pos;
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20) return false;
      if (c != '\\') {
        if (!raw_utf8(out)) return false;
        continue;
      }
      ++pos;
      if (pos >= s.size()) return false;
      char e = s[pos++];
      switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          std::uint32_t hi;
          if (!hex4(hi)) return false;
          std::uint32_t cp = hi;
          if (hi >= 0xd800 && hi < 0xdc00) {
            std::uint32_t lo;
            if (!eat('\\') || !eat('u') || !hex4(lo) || lo < 0xdc00 || lo >= 0xe000) return false;
            cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
          } else if (hi >= 0xdc00 && hi < 0xe000) {
            return false;
          }
          put_utf8(out, cp);
          break;
        }
        default: return false;
      }
    }
  }

  bool value(int depth, Value& out) {
    if (depth > kMaxDepth) return false;
    ws();
    if (pos >= s.size()) return false;
    char c = s[pos];
    if (c == 'n') { out = Value(); return lit("null"); }
    if (c == 't') { out = Value(true); return lit("true"); }
    if (c == 'f') { out = Value(false); return lit("false"); }
    if (c == '"') {
      std::string str;
      if (!string(str)) return false;
      out = Value(std::move(str));
      return true;
    }
    if (c == '[') {
      ++pos;
      Array a;
      ws();
      if (!eat(']')) {
        for (;;) {
          Value v;
          if (!value(depth + 1, v)) return false;
          a.push_back(std::move(v));
          ws();
          if (eat(']')) break;
          if (!eat(',')) return false;
        }
      }
      out = Value(std::move(a));
      return true;
    }
    if (c == '{') {
      ++pos;
      Object o;
      ws();
      if (!eat('}')) {
        for (;;) {
          ws();
          std::string k;
          if (!string(k)) return false;
          for (const auto& e : o)
            if (e.first == k) return false;
          ws();
          if (!eat(':')) return false;
          Value v;
          if (!value(depth + 1, v)) return false;
          o.emplace_back(std::move(k), std::move(v));
          ws();
          if (eat('}')) break;
          if (!eat(',')) return false;
        }
      }
      out = Value(std::move(o));
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      std::size_t start = pos;
      eat('-');
      if (!eat('0') && !digits()) return false;
      if (eat('.') && !digits()) return false;
      if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
        ++pos;
        if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
        if (!digits()) return false;
      }
      out = Value(Number{std::string(s.substr(start, pos - start))});
      return true;
    }
    return false;
  }
};

}  // namespace

std::string Value::dump() const {
  std::string out;
  dump_into(out, *this);
  return out;
}

std::optional<Value> parse(std::string_view text) {
  Parser p{text};
  Value v;
  if (!p.value(0, v)) return std::nullopt;
  p.ws();
  if (p.pos != text.size()) return std::nullopt;
  return v;
}

}  // namespace mldsa_pk::json
