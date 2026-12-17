// SPDX-License-Identifier: GPL-3.0-or-later
#include "ReportUI.h"
#include "Coordinator.h"
#include "FileHashTask.h"
#include "utl.h"
#include <tuple>

std::wstring ResultStatusText(oht::ResultStatus status) {
  switch (status) {
  case oht::ResultStatus::Computed: return utl::GetString(IDS_RESULT_COMPUTED);
  case oht::ResultStatus::Match: return utl::GetString(IDS_MATCH_GROUP);
  case oht::ResultStatus::Mismatch: return utl::GetString(IDS_MISMATCH_GROUP);
  case oht::ResultStatus::MissingLeft: return utl::GetString(IDS_RESULT_MISSING_LEFT);
  case oht::ResultStatus::MissingRight: return utl::GetString(IDS_RESULT_MISSING_RIGHT);
  case oht::ResultStatus::Unverified: return utl::GetString(IDS_UNVERIFIED);
  case oht::ResultStatus::Cancelled: return utl::GetString(IDS_CANCELLED);
  default: return utl::GetString(IDS_ERROR);
  }
}

void SaveReport(HWND owner, const std::vector<oht::ResultRow>& rows, oht::ReportFormat format) {
  const auto filename = format == oht::ReportFormat::Json ? L"verification-report.json" : L"verification-report.csv";
  const auto path = utl::SaveDialog(owner, nullptr, filename);
  if (path.empty()) return;
  const auto content = oht::WriteReport(rows, format);
  if (const auto error = utl::SaveMemoryAsFile(path.c_str(), content.data(), content.size())) {
    MessageBoxW(owner, utl::ErrorToString(error).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
  }
}

static std::string HexString(const std::vector<uint8_t>& bytes) {
  std::string result(bytes.size() * 2, '\0');
  for (size_t i = 0; i < bytes.size(); ++i) {
    result[2 * i] = utl::hex<char>(bytes[i] >> 4, false);
    result[2 * i + 1] = utl::hex<char>(bytes[i] & 15, false);
  }
  return result;
}

std::vector<oht::ResultRow> VerificationReport(const Coordinator& coordinator, const std::vector<uint8_t>& check_against) {
  std::vector<oht::ResultRow> rows;
  for (const auto& file : coordinator.GetFiles()) {
    const bool use_input = file->GetExpectedHashes().empty() && !check_against.empty();
    const auto add = [&](oht::ResultRow row) {
      oht::SetResultPath(row, file->GetDisplayName());
      if (!row.expected.empty()) row.source = use_input ? "input" : "manifest";
      if (file->IsAmbiguous() && row.status == oht::ResultStatus::Match)
        row.status = oht::ResultStatus::Unverified;
      row.attempts = file->GetAttempts();
      rows.push_back(std::move(row));
    };
    if (const auto error = file->GetError()) {
      const auto status = error == ERROR_CANCELLED || error == ERROR_OPERATION_ABORTED ?
          oht::ResultStatus::Cancelled : oht::ResultStatus::Error;
      const auto message = std::to_string(error) + ": " + utl::WideToUTF8(utl::ErrorToString(error).c_str());
      const auto index = coordinator.GetSumfileAlgorithm();
      const std::string name = index >= 0 && !use_input ? LegacyHashAlgorithm::Algorithms()[index].GetName() : "";
      if (use_input) add({{}, {}, HexString(check_against), {}, status, message});
      else if (!file->GetExpectedHashes().empty()) {
        for (const auto& expected : file->GetExpectedHashes()) {
          const auto algorithm = expected.algorithm >= 0 ? LegacyHashAlgorithm::Algorithms()[expected.algorithm].GetName() : "";
          add({{}, algorithm, HexString(expected.value), {}, status, message});
        }
      } else add({{}, name, {}, {}, status, message});
      continue;
    }
    bool input_applied = false;
    for (const auto& algorithm : LegacyHashAlgorithm::Algorithms()) {
      const auto& actual = file->GetHashResult()[algorithm.Idx()];
      if (actual.empty()) continue;
      std::vector<const std::vector<uint8_t>*> expected;
      if (use_input) {
        if (check_against.size() == actual.size()) {
          expected.push_back(&check_against);
          input_applied = true;
        }
      } else {
        for (const auto& entry : file->GetExpectedHashes()) if (entry.AppliesTo(algorithm)) expected.push_back(&entry.value);
      }
      if (expected.empty()) add({{}, algorithm.GetName(), {}, HexString(actual), oht::ResultStatus::Computed, {}});
      for (const auto value : expected) {
        add({{}, algorithm.GetName(), HexString(*value), HexString(actual),
            *value == actual ? oht::ResultStatus::Match : oht::ResultStatus::Mismatch, {}});
      }
    }
    if (use_input && !input_applied)
      add({{}, {}, HexString(check_against), {}, oht::ResultStatus::Unverified, {}});
    if (!use_input) {
      const auto& algorithms = LegacyHashAlgorithm::Algorithms();
      for (const auto& entry : file->GetExpectedHashes()) {
        const bool reported = std::any_of(std::begin(algorithms), std::end(algorithms), [&](const auto& algorithm) {
          return entry.AppliesTo(algorithm) && !file->GetHashResult()[algorithm.Idx()].empty();
        });
        if (!reported) {
          const auto name = entry.algorithm >= 0 ? algorithms[entry.algorithm].GetName() : "";
          add({{}, name, HexString(entry.value), {}, oht::ResultStatus::Mismatch, {}});
        }
      }
    }
  }
  std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
    return std::tie(a.path, a.algorithm, a.expected, a.actual) < std::tie(b.path, b.algorithm, b.expected, b.actual);
  });
  return rows;
}
