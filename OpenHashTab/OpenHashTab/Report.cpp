// SPDX-License-Identifier: GPL-3.0-or-later
#include "Report.h"
#include <array>
#ifdef _WIN32
#include <Windows.h>
#endif

namespace oht {
#ifdef _WIN32
void SetResultPath(ResultRow& row, std::wstring_view path) {
  row.path.clear();
  row.path_exact.clear();
  if (path.empty()) return;
  const auto length = static_cast<int>(path.size());
  const auto count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), length, nullptr, 0, nullptr, nullptr);
  if (count) {
    row.path.resize(count);
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), length, row.path.data(), count, nullptr, nullptr);
    return;
  }
  // NTFS accepts isolated UTF-16 surrogates. Replacing them with U+FFFD
  // would make two different files indistinguishable in the same report.
  constexpr char digits[] = "0123456789abcdef";
  row.path_exact = "UTF-16:";
  for (const auto unit : path) {
    for (int shift = 12; shift >= 0; shift -= 4) row.path_exact += digits[(unit >> shift) & 15];
  }
  row.path = row.path_exact;
}
#endif

const char* StatusName(ResultStatus status) {
  switch (status) {
  case ResultStatus::Computed: return "computed";
  case ResultStatus::Match: return "match";
  case ResultStatus::Mismatch: return "mismatch";
  case ResultStatus::MissingLeft: return "missing_left";
  case ResultStatus::MissingRight: return "missing_right";
  case ResultStatus::Error: return "error";
  case ResultStatus::Cancelled: return "cancelled";
  case ResultStatus::Unverified: return "unverified";
  }
  return "error";
}

static std::string JsonString(std::string_view value) {
  constexpr char hex[] = "0123456789abcdef";
  std::string result = "\"";
  for (const unsigned char c : value) {
    if (c == '"' || c == '\\') { result += '\\'; result += static_cast<char>(c); }
    else if (c < 0x20) {
      result += "\\u00";
      result += hex[c >> 4];
      result += hex[c & 15];
    } else result += static_cast<char>(c);
  }
  result += '"';
  return result;
}

static bool CsvNeedsPrefix(std::string_view value) {
  // Quotes alone do not prevent spreadsheets from evaluating file names as
  // formulas. JSON retains the exact original string for machine consumers.
  const auto first = value.find_first_not_of(" \t\r\n");
  return (!value.empty() && (value.front() == '\t' || value.front() == '\r' || value.front() == '\n')) ||
      (first != value.npos && std::string_view("=+-@").find(value[first]) != value.npos);
}

static std::string CsvString(std::string_view value) {
  std::string result = "\"";
  if (CsvNeedsPrefix(value)) result += '\'';
  for (const auto c : value) {
    if (c == '"') result += '"';
    result += c;
  }
  result += '"';
  return result;
}

std::string WriteReport(const std::vector<ResultRow>& rows, ReportFormat format) {
  constexpr std::array<const char*, 10> fields{"path", "algorithm", "expected", "actual", "status", "error",
      "source", "attempts", "rename_group", "path_exact"};
  // Keep the original six columns for reports with no extended data.
  std::array<bool, fields.size()> present{true, true, true, true, true, true};
  std::string result;
  if (format == ReportFormat::Csv) {
    for (const auto& row : rows) {
      present[6] |= !row.source.empty();
      present[7] |= !row.attempts.empty();
      present[8] |= row.rename_group != 0;
      present[9] |= !row.path_exact.empty() || CsvNeedsPrefix(row.path);
    }
    for (size_t i = 0; i < fields.size(); ++i) {
      if (!present[i]) continue;
      if (i) result += ',';
      result += fields[i];
    }
    result += "\r\n";
  } else result = "{\"schema_version\":1,\"results\":[";
  bool first_row = true;
  for (const auto& row : rows) {
    const auto group = row.rename_group ? std::to_string(row.rename_group) : std::string{};
    const auto exact = format == ReportFormat::Csv && CsvNeedsPrefix(row.path) ? "UTF-8:" + row.path : row.path_exact;
    const std::array<std::string_view, fields.size()> values{row.path, row.algorithm, row.expected, row.actual,
        StatusName(row.status), row.error, row.source, row.attempts, group, exact};
    if (format == ReportFormat::Json) result += first_row ? "\n  {" : ",\n  {";
    for (size_t i = 0; i < values.size(); ++i) {
      if (!present[i] && (format == ReportFormat::Csv || values[i].empty())) continue;
      if (i) result += ',';
      if (format == ReportFormat::Json) result += JsonString(fields[i]) + ":" + JsonString(values[i]);
      else result += CsvString(values[i]);
    }
    result += format == ReportFormat::Json ? "}" : "\r\n";
    first_row = false;
  }
  if (format == ReportFormat::Json) result += "\n]}\n";
  return result;
}

int ResultExitCode(const std::vector<ResultRow>& rows) {
  int result = 0;
  for (const auto& row : rows) {
    if (row.status == ResultStatus::Cancelled) return 4;
    if (row.status == ResultStatus::Error || row.status == ResultStatus::Unverified) result = 3;
    else if (result == 0 && (row.status == ResultStatus::Mismatch ||
        row.status == ResultStatus::MissingLeft || row.status == ResultStatus::MissingRight)) result = 1;
  }
  return result;
}
} // namespace oht
