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
#pragma once

class LegacyHashAlgorithm;

struct FileSum {
  std::string first;
  std::vector<uint8_t> second;
  int algorithm; // -1 for an unlabeled entry

  FileSum(std::string name, std::vector<uint8_t> digest, int index = -1)
      : first(std::move(name)), second(std::move(digest)), algorithm(index) {}
};
using FileSumList = std::list<FileSum>;
int SumFileAlgorithm(std::wstring_view path);
std::string DotHashAlgorithmName(const LegacyHashAlgorithm& algorithm);
std::string EscapeSfvFilename(std::string filename, bool forward_slashes);
DWORD TryParseSumFile(HANDLE h, FileSumList& output, std::wstring_view path = {},
                      const std::atomic<bool>* cancelled = nullptr, bool sidecar = false);
