// Minimal JSON DOM + parser, enough for the archive manifest and demo plans.
#pragma once

#include <string>
#include <utility>
#include <vector>

struct JsonValue {
  enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
  bool boolean = false;
  double number = 0;
  std::string str;
  std::vector<JsonValue> arr;
  std::vector<std::pair<std::string, JsonValue>> obj;  // insertion order kept

  const JsonValue* get(const std::string& key) const;
  std::string S(const std::string& key, const std::string& dflt = "") const;
  double N(const std::string& key, double dflt = 0) const;
  bool B(const std::string& key, bool dflt = false) const;
  const JsonValue* A(const std::string& key) const;
  const JsonValue* O(const std::string& key) const;
};

// Parses exactly one JSON value; trailing non-whitespace is an error.
bool json_parse(const std::string& text, JsonValue* out, std::string* err);
