//    Copyright 2019-2025 namazso <admin@namazso.eu>
//    This file is part of OpenHashTab.
//
//    OpenHashTab is free software: you can redistribute it and/or modify
//    it under the terms of the GNU General Public License as published by
//    the Free Software Foundation, either version 3 of the License, or
//    (at your option) any later version.
//
//    OpenHashTab is distributed in the hope that it will be useful,
//    but WITHOUT ANY WARRANTY; without even the implied warranty of
//    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//    GNU General Public License for more details.
//
//    You should have received a copy of the GNU General Public License
//    along with OpenHashTab.  If not, see <https://www.gnu.org/licenses/>.
#include "SumFileParser.h"

#include "base64.h"
#include "utl.h"
#include <Hasher.h>

int SumFileAlgorithm(std::wstring_view path) {
  const auto name = path.substr(path.find_last_of(L"/\\") + 1);
  const auto dot = name.rfind(L'.');
  if (dot == name.npos) return -1;
  // Compound extensions such as .ed2k-old.sums identify a single algorithm.
  const auto suffix = name.substr(dot);
  const auto previous = dot && suffix.size() == 5 && !_wcsnicmp(suffix.data(), L".sums", 5)
      ? name.rfind(L'.', dot - 1) : name.npos;
  const auto ext = utl::WideToUTF8(std::wstring(name.substr((previous == name.npos ? dot : previous) + 1)).c_str());
  for (const auto& algorithm : LegacyHashAlgorithm::Algorithms())
    for (auto candidate = algorithm.GetExtensions(); *candidate; ++candidate)
      if (!_stricmp(*candidate, ext.c_str())) return algorithm.Idx();
  return -1;
}

static std::string NormalizeLabel(std::string name) {
  std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(tolower(c)); });
  name.erase(std::remove(name.begin(), name.end(), '-'), name.end());
  return name;
}

std::string DotHashAlgorithmName(const LegacyHashAlgorithm& algorithm) {
  return NormalizeLabel(algorithm.GetName());
}

std::string EscapeSfvFilename(std::string filename, bool forward_slashes) {
  // Whitespace before the CRC is the separator, including any trailing spaces in the name.
  if (filename.ends_with(' ') || filename.ends_with('\t')) return {};
  if (forward_slashes)
    std::replace(filename.begin(), filename.end(), '\\', '/');
  // Do not let another reader treat a filename as a comment or a GNU digest.
  const bool absolute = filename.find(':') != filename.npos || filename.starts_with("\\\\") || filename.starts_with("//");
  if (filename.starts_with(';') || filename.starts_with('#') || (!absolute && filename.find("  ") != filename.npos))
    filename.insert(0, forward_slashes ? "./" : ".\\");
  return filename;
}

// Corz .hash records label only the immediately following checksum. Ignore
// unrelated comments and labels for another path. Retain conflicting labels for diagnostics.
static int DotHashAlgorithm(std::string_view comment, std::string_view name) {
  if (comment.empty()) return -1;
  const auto first = comment.find('#', 1);
  const auto last = comment.rfind('#');
  if (first == comment.npos || first == last ||
      !ctre::match<R"(\d{4}\.\d{2}\.\d{2}@\d{2}\.\d{2}:\d{2})">(comment.substr(last + 1))) return -1;
  const auto path = comment.substr(first + 1, last - first - 1);
  if (path.size() != name.size() || !std::equal(path.begin(), path.end(), name.begin(), [](char a, char b) {
        return a == b || (a == '\\' && b == '/') || (a == '/' && b == '\\');
      })) return -1;
  static const auto labels = [] {
    std::unordered_map<std::string, int> result;
    for (const auto& algo : LegacyHashAlgorithm::Algorithms())
      result.emplace(DotHashAlgorithmName(algo), algo.Idx());
    return result;
  }();
  const auto found = labels.find(NormalizeLabel(std::string(comment.substr(1, first - 1))));
  if (found == labels.end()) return -1;
  return found->second;
}

static auto k_regex_hex = ctre::match<R"(([0-9a-fA-F]{8,512}) [ \*](.++))">;
static auto k_regex_b64 = ctre::match<R"(([0-9a-zA-Z=+\/,\-_]{6,512}) [ \*](.++))">;
static auto k_regex_sfv = ctre::match<R"((.+?)\s++([0-9a-fA-F]{8}))">;

class SumFileParser2 {
  enum class CommentStyle {
    Unknown,
    Semicolon,
    Hash
  } _comment{CommentStyle::Unknown};

  enum class HashStyle {
    Unknown,
    Hex,
    Sfv,
    Base64
  } _hash{HashStyle::Unknown};

  // A leading '#' line ending in a CRC can be a GNU comment or an SFV filename.
  FileSumList _possible_sfv;
  FileSumList _files;
  std::string_view _last_comment;
  bool _prefer_sfv;

public:
  explicit SumFileParser2(bool prefer_sfv) : _prefer_sfv(prefer_sfv) {}
  bool CanRetrySfv() const { return !_prefer_sfv && (_hash == HashStyle::Hex || _hash == HashStyle::Base64); }
  FileSumList& Results() { return _hash == HashStyle::Unknown ? _possible_sfv : _files; }

  bool ProcessLine(std::string_view sv) {
    if (sv.find('\0') != std::string_view::npos)
      return false;
    if (sv.find_first_not_of("\r\n\t\f\v ") == std::string_view::npos)
      return true; // empty line

    const auto comment = std::exchange(_last_comment, std::string_view{});
    if ((_comment == CommentStyle::Unknown || _comment == CommentStyle::Semicolon) && sv[0] == L';') {
      // Older exports could silently lose a file such as ";lost.txt". Refuse
      // ambiguous records instead of validating only the remaining rows.
      if (k_regex_sfv(sv)) return false;
      _comment = CommentStyle::Semicolon;
      _prefer_sfv = true;
      return true;
    }

    // A .sfv extension or SFV header disambiguates names like "352441C2  scans.bin".
    // With no hint, prefer GNU if the rest of the file agrees with that syntax.
    const bool sfv = _hash == HashStyle::Unknown && _prefer_sfv &&
        sv.find(" *") == sv.npos && k_regex_sfv(sv);
    // Do not discard a possible initial SFV name as a GNU comment if the
    // second line also admits both interpretations.
    if (!_prefer_sfv && !_possible_sfv.empty() && sv.find(" *") == sv.npos &&
        k_regex_sfv(sv) && (k_regex_hex(sv) || k_regex_b64(sv))) return false;
    if (!sfv && (_hash == HashStyle::Unknown || _hash == HashStyle::Hex)) {
      if (auto [whole, hash_str, file] = k_regex_hex(sv); whole) {
        auto hash = utl::HashStringToBytes(std::string_view{hash_str});
        if (!hash.empty() && hash.size() <= LegacyHashAlgorithm::k_max_size) {
          _hash = HashStyle::Hex;
          const auto index = DotHashAlgorithm(comment, std::string_view{file});
          _files.emplace_back(std::string(file), std::move(hash), index);
          return true;
        }
      }
    }

    if (!sfv && (_hash == HashStyle::Unknown || _hash == HashStyle::Base64)) {
      if (auto [whole, hash_match, file] = k_regex_b64(sv); whole) {
        const auto hash_str = std::string(hash_match);
        auto hash = b64::decode(hash_str.c_str(), hash_str.size());
        if (!hash.empty() && hash.size() <= LegacyHashAlgorithm::k_max_size) {
          _hash = HashStyle::Base64;
          const auto index = DotHashAlgorithm(comment, std::string_view{file});
          _files.emplace_back(std::string(file), std::move(hash), index);
          return true;
        }
      }
    }

    if ((_hash == HashStyle::Unknown || _hash == HashStyle::Sfv)) {
      if (auto [whole, file_match, hash_str] = k_regex_sfv(sv); whole) {
        // According to wikipedia delimiter is always space.
        auto file = std::string(file_match);
        const auto notspace = file.find_last_not_of(' ');
        file.resize(notspace == std::string_view::npos ? 0 : notspace + 1);
        auto hash = utl::HashStringToBytes(std::string_view{hash_str});
        if (!hash.empty()) {
          if (_hash == HashStyle::Unknown && _comment != CommentStyle::Semicolon && sv.front() == '#') {
            _possible_sfv.emplace_back(std::move(file), std::move(hash));
            return true;
          }
          _hash = HashStyle::Sfv;
          _files.splice(_files.end(), _possible_sfv);
          _files.emplace_back(std::move(file), std::move(hash));
          return true;
        }
      }
    }

    if ((_comment == CommentStyle::Unknown || _comment == CommentStyle::Hash) && sv.front() == '#') {
      _comment = CommentStyle::Hash;
      _last_comment = sv;
      return true;
    }

    return false;
  }
};

// Returns error code if reading failed. If the file is not a sumfile or empty success is returned, but output is empty
DWORD TryParseSumFile(HANDLE h, FileSumList& output, std::wstring_view path, const std::atomic<bool>* cancelled, bool sidecar) {
  static constexpr auto k_min_sumfile_size = 6; // 6 bytes for base64 CRC

  output.clear();

  BY_HANDLE_FILE_INFORMATION fi;
  if (!GetFileInformationByHandle(h, &fi))
    return GetLastError();

  if (fi.nFileSizeHigh > 0 || fi.nFileSizeLow < k_min_sumfile_size)
    return ERROR_SUCCESS;

  const auto size = static_cast<size_t>(fi.nFileSizeLow);

  // Binary data is not a sumfile. Check the head with a normal read: once a file has
  // been mapped, NTFS reserves space for sparse holes that are later read through the cache.
  char head[4096];
  OVERLAPPED at_start{};
  DWORD head_size{};
  if (!ReadFile(h, head, static_cast<DWORD>(std::min(size, sizeof(head))), &head_size, &at_start))
    return GetLastError();
  if (std::find(head, head + head_size, '\0') != head + head_size)
    return ERROR_SUCCESS;

  const auto mapping = CreateFileMappingW(
    h,
    nullptr,
    PAGE_READONLY,
    0,
    0,
    nullptr
  );

  if (!mapping)
    return GetLastError();

  const auto address = MapViewOfFile(
    mapping,
    FILE_MAP_READ,
    0,
    0,
    0
  );

  if (!address) {
    const auto error = GetLastError();
    CloseHandle(mapping);
    return error;
  }

  auto first = static_cast<const char*>(address);
  const auto last = first + size;

  // skip UTF-8 BOM if any
  if (0 == memcmp(first, "\xEF\xBB\xBF", 3))
    first += 3; // file is at least 6 bytes so this is safe

  // Bare digests may contain spaces. Named syntax takes precedence for lists
  // ("12 352441c2" and "352441c2  12" refer to the file named "12").
  std::vector<uint8_t> bare;
  if (size <= LegacyHashAlgorithm::k_max_size * 4) {
    const std::string_view sv{first, static_cast<size_t>(last - first)};
    const auto begin = sv.find_first_not_of("\r\n\t\f\v ");
    if (begin != sv.npos)
      bare = utl::HashStringToBytes(sv.substr(begin, sv.find_last_not_of("\r\n\t\f\v ") - begin + 1));
  }
  const auto index = sidecar && !bare.empty() ? SumFileAlgorithm(path) : -1;
  if (index >= 0 && bare.size() == LegacyHashAlgorithm::Algorithms()[index].GetSize()) {
    // A neighboring file may use a bare digest split into groups of hex digits.
    output.emplace_back(std::string{}, std::move(bare));
  } else {
    bool prefer_sfv = path.size() >= 4 && !_wcsnicmp(path.data() + path.size() - 4, L".sfv", 4);
    for (;;) {
      SumFileParser2 parser(prefer_sfv);
      auto it = first;
      while (it != last && !(cancelled && cancelled->load())) {
        const auto newline = std::find_if(it, last, [](char c) { return c == '\n' || c == '\r' || c == '\0'; });
        // Do not touch the mapped sparse regions beyond a NUL.
        if (newline != last && *newline == '\0') break;
        if (it != newline && !parser.ProcessLine({it, static_cast<size_t>(newline - it)})) break;
        it = newline == last ? last : newline + 1;
      }
      if (it == last) {
        output = std::move(parser.Results());
        break;
      }
      if (!parser.CanRetrySfv() || (cancelled && cancelled->load())) break;
      prefer_sfv = true;
    }
    if (output.empty() && !bare.empty())
      output.emplace_back(std::string{}, std::move(bare));
  }

  UnmapViewOfFile(address);
  CloseHandle(mapping);

  for (const auto& file : output) {
    if (cancelled && cancelled->load()) break;
    if (!file.first.empty() && utl::UTF8ToWide(file.first.c_str()).empty()) {
      output.clear();
      break;
    }
  }
  if (cancelled && cancelled->load()) {
    output.clear();
    return ERROR_CANCELLED;
  }
  return ERROR_SUCCESS;
}
