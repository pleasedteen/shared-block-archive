#include "json.h"

#include <cctype>
#include <cstdlib>
#include <cstring>

namespace {

struct Parser {
  const char* p;
  const char* end;
  std::string err;

  void ws() {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p;
  }

  bool fail(const char* msg) {
    if (err.empty()) err = msg;
    return false;
  }

  bool parse_value(JsonValue* v) {
    ws();
    if (p >= end) return fail("unexpected end of JSON");
    switch (*p) {
      case '{': return parse_obj(v);
      case '[': return parse_arr(v);
      case '"':
        v->type = JsonValue::STR;
        return parse_str(&v->str);
      case 't':
        if (end - p >= 4 && std::memcmp(p, "true", 4) == 0) {
          p += 4;
          v->type = JsonValue::BOOL;
          v->boolean = true;
          return true;
        }
        return fail("bad literal");
      case 'f':
        if (end - p >= 5 && std::memcmp(p, "false", 5) == 0) {
          p += 5;
          v->type = JsonValue::BOOL;
          v->boolean = false;
          return true;
        }
        return fail("bad literal");
      case 'n':
        if (end - p >= 4 && std::memcmp(p, "null", 4) == 0) {
          p += 4;
          v->type = JsonValue::NUL;
          return true;
        }
        return fail("bad literal");
      default: return parse_num(v);
    }
  }

  bool parse_num(JsonValue* v) {
    const char* start = p;
    if (p < end && (*p == '-' || *p == '+')) ++p;
    bool any = false;
    while (p < end && (std::isdigit((unsigned char)*p) || *p == '.' || *p == 'e' ||
                       *p == 'E' || *p == '+' || *p == '-')) {
      any = true;
      ++p;
    }
    if (!any) return fail("bad number");
    std::string tmp(start, p);
    char* e = nullptr;
    double d = std::strtod(tmp.c_str(), &e);
    if (!e || *e) return fail("bad number");
    v->type = JsonValue::NUM;
    v->number = d;
    return true;
  }

  bool parse_str(std::string* out) {
    if (p >= end || *p != '"') return fail("expected string");
    ++p;
    out->clear();
    while (p < end) {
      char c = *p++;
      if (c == '"') return true;
      if (c != '\\') {
        *out += c;
        continue;
      }
      if (p >= end) return fail("bad escape");
      char e = *p++;
      switch (e) {
        case '"': *out += '"'; break;
        case '\\': *out += '\\'; break;
        case '/': *out += '/'; break;
        case 'b': *out += '\b'; break;
        case 'f': *out += '\f'; break;
        case 'n': *out += '\n'; break;
        case 'r': *out += '\r'; break;
        case 't': *out += '\t'; break;
        case 'u': {
          if (end - p < 4) return fail("bad \\u escape");
          unsigned cp = 0;
          for (int i = 0; i < 4; ++i) {
            char h = *p++;
            cp <<= 4;
            if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
            else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
            else return fail("bad \\u escape");
          }
          if (cp < 0x80) {
            *out += (char)cp;
          } else if (cp < 0x800) {
            *out += (char)(0xC0 | (cp >> 6));
            *out += (char)(0x80 | (cp & 0x3F));
          } else {
            *out += (char)(0xE0 | (cp >> 12));
            *out += (char)(0x80 | ((cp >> 6) & 0x3F));
            *out += (char)(0x80 | (cp & 0x3F));
          }
          break;
        }
        default: return fail("bad escape");
      }
    }
    return fail("unterminated string");
  }

  bool parse_arr(JsonValue* v) {
    ++p;  // [
    v->type = JsonValue::ARR;
    ws();
    if (p < end && *p == ']') {
      ++p;
      return true;
    }
    while (true) {
      v->arr.emplace_back();
      if (!parse_value(&v->arr.back())) return false;
      ws();
      if (p >= end) return fail("unterminated array");
      if (*p == ',') {
        ++p;
        continue;
      }
      if (*p == ']') {
        ++p;
        return true;
      }
      return fail("expected , or ]");
    }
  }

  bool parse_obj(JsonValue* v) {
    ++p;  // {
    v->type = JsonValue::OBJ;
    ws();
    if (p < end && *p == '}') {
      ++p;
      return true;
    }
    while (true) {
      ws();
      std::string key;
      if (!parse_str(&key)) return false;
      ws();
      if (p >= end || *p != ':') return fail("expected :");
      ++p;
      v->obj.emplace_back(std::move(key), JsonValue{});
      if (!parse_value(&v->obj.back().second)) return false;
      ws();
      if (p >= end) return fail("unterminated object");
      if (*p == ',') {
        ++p;
        continue;
      }
      if (*p == '}') {
        ++p;
        return true;
      }
      return fail("expected , or }");
    }
  }
};

}  // namespace

const JsonValue* JsonValue::get(const std::string& key) const {
  for (const auto& kv : obj)
    if (kv.first == key) return &kv.second;
  return nullptr;
}

std::string JsonValue::S(const std::string& key, const std::string& dflt) const {
  const JsonValue* v = get(key);
  return (v && v->type == STR) ? v->str : dflt;
}
double JsonValue::N(const std::string& key, double dflt) const {
  const JsonValue* v = get(key);
  return (v && v->type == NUM) ? v->number : dflt;
}
bool JsonValue::B(const std::string& key, bool dflt) const {
  const JsonValue* v = get(key);
  return (v && v->type == BOOL) ? v->boolean : dflt;
}
const JsonValue* JsonValue::A(const std::string& key) const {
  const JsonValue* v = get(key);
  return (v && v->type == ARR) ? v : nullptr;
}
const JsonValue* JsonValue::O(const std::string& key) const {
  const JsonValue* v = get(key);
  return (v && v->type == OBJ) ? v : nullptr;
}

bool json_parse(const std::string& text, JsonValue* out, std::string* err) {
  Parser ps{text.data(), text.data() + text.size(), {}};
  *out = JsonValue{};
  if (!ps.parse_value(out)) {
    if (err) *err = ps.err;
    return false;
  }
  ps.ws();
  if (ps.p != ps.end) {
    if (err) *err = "trailing data after JSON value";
    return false;
  }
  return true;
}
