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

#include "path.h"

class Coordinator;

class FileHashTask {
  // Increasing this will make CPU use more efficient,
  // but also increase memory usage
  static constexpr size_t k_block_size = 2 << 20; // 2 MB

  friend class ReadQueue;
  FileHashTask* _previous_waiter{};
  FileHashTask* _next_waiter{};

  static VOID NTAPI HashWorkCallback(
    _Inout_ PTP_CALLBACK_INSTANCE instance,
    _Inout_opt_ PVOID ctx,
    _Inout_ PTP_WORK work
  );

  static VOID WINAPI IoCallback(
    _Inout_ PTP_CALLBACK_INSTANCE instance,
    _Inout_opt_ PVOID ctx,
    _Inout_opt_ PVOID overlapped,
    _In_ ULONG result,
    _In_ ULONG_PTR bytes_transferred,
    _Inout_ PTP_IO io
  );

  static void ProcessReadQueue(FileHashTask* task, uint8_t* block);

  uint8_t* _block{nullptr};

  PTP_WORK _threadpool_hash_work = nullptr;

  PTP_IO _threadpool_io = nullptr;

  std::unique_ptr<HashBox[]> _hash_contexts;

  OVERLAPPED _overlapped{};

  using hash_results_t = std::array<std::vector<uint8_t>, LegacyHashAlgorithm::k_count>;

  hash_results_t _hash_results;

  std::mutex _io_mutex;
  HANDLE _handle{INVALID_HANDLE_VALUE};
  std::wstring _path;
  FILETIME _creation{};
  FILETIME _attempt{};
  std::string _prior_attempts;

  Coordinator* _prop_page;

  ProcessedFileList::FileInfo _file_info;

  uint64_t _file_size{};
  FILETIME _last_write{};
  uint64_t _current_offset{};

  uint64_t _file_index{};
  uint32_t _volume_serial{};

  DWORD _error{ERROR_SUCCESS};

  std::atomic<unsigned> _hash_start_counter{0};
  std::atomic<unsigned> _hash_finish_counter{0};

  int _match_state{MatchState_None};
  bool _ambiguous{};
  bool IsCancelled() const;

  uint8_t _lparam_idx[LegacyHashAlgorithm::k_count]{};

public:
#ifdef OHT_IO_TESTS
  inline static std::atomic<DWORD> test_read_error{};
  inline static std::atomic<void(*)()> test_after_finish{};
#endif
  FileHashTask(const FileHashTask&) = delete;
  FileHashTask(FileHashTask&&) = delete;
  FileHashTask& operator=(const FileHashTask&) = delete;
  FileHashTask& operator=(FileHashTask&&) = delete;

  FileHashTask(Coordinator* prop_page, const std::wstring& path, ProcessedFileList::FileInfo file_info);

  ~FileHashTask();

  void StartProcessing();
  void PrepareRetry();

private:
  void CaptureMetadata();
  DWORD CheckMetadata(HANDLE file) const;
  void CloseCallbacks();
  DWORD PrepareRead(uint8_t*& block);
  DWORD ReadBlockAsync();
  void ReleaseSlot();

  void OverlappedCompletionRoutine(ULONG error_code, ULONG_PTR bytes_transferred);

  void AddToHashQueue();

  void DoHashRound();

  void FinishedBlock();

  // Do NOT use "this" after calling Finish(), as it might be deleted
  // This may be the last reference to Coordinator, which then deletes us in destructor.
  void Finish();

  size_t GetCurrentBlockSize() const {
    auto size = _file_size - _current_offset;
    if (size > k_block_size)
      size = k_block_size;
    return (size_t)size;
  }

public:
  LPARAM ToLparam(size_t hasher) const { return reinterpret_cast<LPARAM>(&_lparam_idx[hasher]); }

  static std::pair<FileHashTask*, size_t> FromLparam(LPARAM lparam) {
    const auto lp = reinterpret_cast<const uint8_t*>(lparam);
    return {CONTAINING_RECORD(lp - *lp, FileHashTask, _lparam_idx), *lp};
  }

  DWORD GetError() const { return _error; }

  uint64_t GetSize() const { return _file_size; }

  FILETIME GetCreationTime() const { return _creation; }
  std::wstring GetPath() const;
  std::string GetAttempts() const;

  const hash_results_t& GetHashResult() const { return _hash_results; }

  const std::wstring& GetDisplayName() const { return _file_info.relative_path; }
  const std::list<ProcessedFileList::ExpectedHash>& GetExpectedHashes() const { return _file_info.expected_hashes; }

  enum : int {
    MatchState_None = -1,
    MatchState_Mismatch = -2
  };

  int GetMatchState() const { return _match_state; }
  bool IsAmbiguous() const { return _ambiguous; }
  bool MatchesAlgorithm(size_t index) const;

  void SetCancelled();
};
