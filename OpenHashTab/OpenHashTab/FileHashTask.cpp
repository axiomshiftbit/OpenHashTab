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
#include "FileHashTask.h"

#include "Coordinator.h"
#include "Queues.h"
#include "utl.h"

#include <cstdio>

VOID NTAPI FileHashTask::HashWorkCallback(
  _Inout_ PTP_CALLBACK_INSTANCE instance,
  _Inout_opt_ PVOID ctx,
  _Inout_ PTP_WORK work
) {
  UNREFERENCED_PARAMETER(instance);
  UNREFERENCED_PARAMETER(work);
  static_cast<FileHashTask*>(ctx)->DoHashRound();
}

VOID WINAPI FileHashTask::IoCallback(
  _Inout_ PTP_CALLBACK_INSTANCE instance,
  _Inout_opt_ PVOID ctx,
  _Inout_opt_ PVOID overlapped,
  _In_ ULONG result,
  _In_ ULONG_PTR bytes_transferred,
  _Inout_ PTP_IO io
) {
  UNREFERENCED_PARAMETER(instance);
  UNREFERENCED_PARAMETER(overlapped);
  UNREFERENCED_PARAMETER(io);
  static_cast<FileHashTask*>(ctx)->OverlappedCompletionRoutine(result, bytes_transferred);
}

FileHashTask::FileHashTask(Coordinator* prop_page, const std::wstring& path, ProcessedFileList::FileInfo file_info)
    : _path{utl::MakePathLongCompatible(path)}
    , _prop_page{prop_page}
    , _file_info{std::move(file_info)} {
  for (auto i = 0u; i < LegacyHashAlgorithm::k_count; ++i)
    _lparam_idx[i] = static_cast<uint8_t>(i);
  CaptureMetadata();
}

void FileHashTask::CaptureMetadata() {
  for (const auto& expected : _file_info.expected_hashes) {
    if (expected.conflicting_label) {
      _error = ERROR_INVALID_DATA;
      return;
    }
  }
  // Record identity for the upcoming run, but don't pin every file in a directory.
  const auto handle = utl::OpenForRead(_path);
  if (handle == INVALID_HANDLE_VALUE) {
    _error = GetLastError();
    return;
  }
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(handle, &info))
    _error = GetLastError();
  CloseHandle(handle);
  _file_size = uint64_t{info.nFileSizeHigh} << 32 | info.nFileSizeLow;
  _creation = info.ftCreationTime;
  _last_write = info.ftLastWriteTime;
  _file_index = uint64_t{info.nFileIndexHigh} << 32 | info.nFileIndexLow;
  _volume_serial = info.dwVolumeSerialNumber;
}

DWORD FileHashTask::CheckMetadata(HANDLE file) const {
  BY_HANDLE_FILE_INFORMATION info{};
  if (!GetFileInformationByHandle(file, &info))
    return GetLastError();
  if (info.dwVolumeSerialNumber != _volume_serial ||
      (uint64_t{info.nFileIndexHigh} << 32 | info.nFileIndexLow) != _file_index ||
      CompareFileTime(&_creation, &info.ftCreationTime) != 0)
    return ERROR_FILE_INVALID;
  const auto size = uint64_t{info.nFileSizeHigh} << 32 | info.nFileSizeLow;
  if (size < _file_size)
    return ERROR_HANDLE_EOF;
  if (size != _file_size || CompareFileTime(&_last_write, &info.ftLastWriteTime) != 0)
    return ERROR_FILE_INVALID;
  return ERROR_SUCCESS;
}

void FileHashTask::CloseCallbacks() {
  // Finish() publishes the result from a worker. Only the owner thread may
  // join that worker, before reusing this task or unlocking the shell module.
  if (_threadpool_io) {
    WaitForThreadpoolIoCallbacks(_threadpool_io, FALSE);
    CloseThreadpoolIo(_threadpool_io);
    _threadpool_io = nullptr;
  }
  if (_threadpool_hash_work) {
    WaitForThreadpoolWorkCallbacks(_threadpool_hash_work, FALSE);
    CloseThreadpoolWork(_threadpool_hash_work);
    _threadpool_hash_work = nullptr;
  }
}

FileHashTask::~FileHashTask() {
  CloseCallbacks();
  assert(_block == nullptr && _handle == INVALID_HANDLE_VALUE);
}

std::wstring FileHashTask::GetPath() const {
  // The shell expects ordinary DOS/UNC paths. Keep extended syntax where
  // Win32 would truncate or normalize a component.
  if (_path.size() < MAX_PATH && !_path.empty() && _path.back() != L'.' && _path.back() != L' ' &&
      _path.find(L".\\") == std::wstring::npos && _path.find(L" \\") == std::wstring::npos) {
    if (_path.starts_with(L"\\\\?\\UNC\\"))
      return L"\\\\" + _path.substr(8);
    if (_path.starts_with(L"\\\\?\\") && _path.size() >= 7 && _path[5] == L':')
      return _path.substr(4);
  }
  return _path;
}

std::string FileHashTask::GetAttempts() const {
  SYSTEMTIME time{};
  if ((!_attempt.dwLowDateTime && !_attempt.dwHighDateTime) || !FileTimeToSystemTime(&_attempt, &time))
    return _prior_attempts;
  char stamp[32];
  std::snprintf(stamp, sizeof(stamp), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
    unsigned(time.wYear), unsigned(time.wMonth), unsigned(time.wDay), unsigned(time.wHour),
    unsigned(time.wMinute), unsigned(time.wSecond), unsigned(time.wMilliseconds));
  return _prior_attempts.empty() ? stamp : _prior_attempts + "," + stamp;
}

void FileHashTask::PrepareRetry() {
  CloseCallbacks();
  _prior_attempts = GetAttempts();
  _attempt = {};
  _error = ERROR_SUCCESS;
  _file_size = _current_offset = 0;
  _match_state = MatchState_None;
  _ambiguous = false;
  CaptureMetadata();
}

void FileHashTask::StartProcessing() {
  _prop_page->Reference();
  GetSystemTimeAsFileTime(&_attempt);
  if (IsCancelled())
    _error = ERROR_CANCELLED;
  else if (_prop_page->GetActiveAlgorithms().empty())
    _error = ERROR_INVALID_PARAMETER;
  if (_error) {
    Finish();
    return;
  }

  switch (g_read_queue.Acquire(this)) {
  case ReadQueue::Admission::Start:
    ProcessReadQueue(this, nullptr);
    break;
  case ReadQueue::Admission::Waiting:
    break;
  case ReadQueue::Admission::Cancelled:
    _error = ERROR_CANCELLED;
    Finish();
    break;
  }
}

bool FileHashTask::IsCancelled() const {
  return _prop_page->IsCancelled();
}

void FileHashTask::SetCancelled() {
  if (g_read_queue.Remove(this)) {
    _error = ERROR_CANCELLED;
    Finish();
    return;
  }
  // Serialize against submission and close, including the case where the
  // caller cancels just as the previous block has finished hashing.
  std::lock_guard guard{_io_mutex};
  if (_handle != INVALID_HANDLE_VALUE)
    CancelIoEx(_handle, nullptr);
}

void FileHashTask::ProcessReadQueue(FileHashTask* task, uint8_t* block) {
  // Drain failed submissions iteratively. A failed ReadFile has no pending
  // completion to wake another task, including on a single-file request.
  while (task) {
    const auto error = task->PrepareRead(block);
    if (!error)
      return; // The callback now owns both slot and buffer.
    task->_block = nullptr;
    task->_error = error;
    task->Finish();
    task = g_read_queue.Release();
  }
  if (block)
    VirtualFree(block, 0, MEM_RELEASE);
}

DWORD FileHashTask::PrepareRead(uint8_t*& block) {
  if (IsCancelled())
    return ERROR_CANCELLED;
  // Prevent writes during hashing. A delete or rename remains possible, so
  // revalidate the original path immediately before publishing the digest.
  const auto handle = CreateFileW(_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
    nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const auto error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? ERROR_FILE_INVALID : error;
  }
  {
    std::lock_guard guard{_io_mutex};
    _handle = handle;
  }
  if (const auto error = CheckMetadata(_handle))
    return error;

  const auto& active = _prop_page->GetActiveAlgorithms();
  try {
    _hash_contexts = std::make_unique<HashBox[]>(active.size());
    for (size_t i = 0; i < active.size(); ++i) {
      auto& context = _hash_contexts[i];
      context = LegacyHashAlgorithm::Algorithms()[active[i]].MakeContext();
      if (!context.IsInitialized())
        return ERROR_NOT_ENOUGH_MEMORY;
      _hash_results[active[i]].reserve(context.GetOutputSize());
    }
  } catch (const std::bad_alloc&) {
    return ERROR_NOT_ENOUGH_MEMORY;
  }

  if (active.size() > 1) {
    _threadpool_hash_work = CreateThreadpoolWork(HashWorkCallback, this, nullptr);
    if (!_threadpool_hash_work)
      return GetLastError();
  }
  _threadpool_io = CreateThreadpoolIo(_handle, IoCallback, this, nullptr);
  if (!_threadpool_io)
    return GetLastError();
  if (!block) {
    block = static_cast<uint8_t*>(VirtualAlloc(nullptr, k_block_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!block)
      return GetLastError();
  }
  _block = block;
  return ReadBlockAsync();
}

DWORD FileHashTask::ReadBlockAsync() {
  std::lock_guard guard{_io_mutex};
  if (IsCancelled())
    return ERROR_CANCELLED;

  _overlapped = {};
  _overlapped.Offset = static_cast<DWORD>(_current_offset);
  _overlapped.OffsetHigh = static_cast<DWORD>(_current_offset >> 32);
  StartThreadpoolIo(_threadpool_io);

  const auto read_size = static_cast<DWORD>(GetCurrentBlockSize());
#ifdef OHT_IO_TESTS
  if (const auto failure = test_read_error.load())
    SetLastError(failure);
  else
#endif
  if (ReadFile(_handle, _block, read_size, nullptr, &_overlapped))
    return ERROR_SUCCESS;
  const auto error = GetLastError();
  if (error == ERROR_IO_PENDING)
    return ERROR_SUCCESS;
  CancelThreadpoolIo(_threadpool_io);
  return error;
}

void FileHashTask::OverlappedCompletionRoutine(ULONG error_code, ULONG_PTR bytes_transferred) {
  if (error_code == ERROR_SUCCESS && bytes_transferred != GetCurrentBlockSize())
    error_code = ERROR_HANDLE_EOF;

  if (IsCancelled())
    error_code = ERROR_CANCELLED;
  if (error_code) {
    _error = error_code;
    ReleaseSlot();
    return;
  }
  AddToHashQueue();
}

void FileHashTask::AddToHashQueue() {
  // Do one update on the completion thread and only schedule other active
  // algorithms. No work items are needed for a single-algorithm run.
  const auto count = static_cast<unsigned>(_prop_page->GetActiveAlgorithms().size());
  _hash_start_counter.store(count, std::memory_order_relaxed);
  _hash_finish_counter.store(count, std::memory_order_relaxed);
  for (auto i = 1u; i < count; ++i)
    SubmitThreadpoolWork(_threadpool_hash_work);
  DoHashRound();
}

void FileHashTask::DoHashRound() {
  const auto ctx_index = --_hash_start_counter;
  if (!IsCancelled())
    _hash_contexts[ctx_index].Update(_block, GetCurrentBlockSize());
  if (--_hash_finish_counter == 0)
    FinishedBlock();
}

void FileHashTask::FinishedBlock() {
  if (!IsCancelled()) {
    const auto block_size = GetCurrentBlockSize();
    _prop_page->FileProgressCallback(block_size);
    _current_offset += block_size;
    if (GetCurrentBlockSize() > 0) {
      const auto error = ReadBlockAsync();
      if (!error)
        return;
      _error = error;
    }
  }
  ReleaseSlot();
}

void FileHashTask::ReleaseSlot() {
  auto* block = std::exchange(_block, nullptr);
  Finish();
#ifdef OHT_IO_TESTS
  if (const auto pause = test_after_finish.load())
    pause();
#endif
  ProcessReadQueue(g_read_queue.Release(), block);
}

bool FileHashTask::MatchesAlgorithm(size_t index) const {
  if (index >= _hash_results.size() || _hash_results[index].empty()) return false;
  const auto& expected = _file_info.expected_hashes;
  return std::any_of(expected.begin(), expected.end(), [&](const auto& entry) {
    return entry.AppliesTo(LegacyHashAlgorithm::Algorithms()[index]) && entry.value == _hash_results[index];
  });
}

void FileHashTask::Finish() {
  if (IsCancelled())
    _error = ERROR_CANCELLED;
  if (!_error) {
    const auto current = CreateFileW(_path.c_str(), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (current == INVALID_HANDLE_VALUE) {
      _error = GetLastError();
      if (_error == ERROR_FILE_NOT_FOUND || _error == ERROR_PATH_NOT_FOUND)
        _error = ERROR_FILE_INVALID;
    } else {
      _error = CheckMetadata(current);
      CloseHandle(current);
    }
  }
  if (!_error) {
    const auto& active = _prop_page->GetActiveAlgorithms();
    for (size_t i = 0; i < active.size(); ++i) {
      auto& result = _hash_results[active[i]];
      auto& context = _hash_contexts[i];
      result.resize(context.GetOutputSize());
      context.Finish(result.data());
    }

    _match_state = MatchState_None;
    _ambiguous = false;
    for (const auto& expected : _file_info.expected_hashes) {
      bool matched = false;
      for (const auto& algorithm : LegacyHashAlgorithm::Algorithms()) {
        if (expected.AppliesTo(algorithm) && _hash_results[algorithm.Idx()] == expected.value) {
          // Multiple variants can legitimately produce the same bytes, e.g. eD2k on a short file.
          if (matched) _ambiguous = true;
          matched = true;
          if (_match_state == MatchState_None || !LegacyHashAlgorithm::Algorithms()[_match_state].IsSecure())
            _match_state = algorithm.Idx();
        }
      }
      if (!matched) {
        _match_state = MatchState_Mismatch;
        _ambiguous = false;
        break;
      }
    }
    if (_ambiguous) _match_state = MatchState_None;
  }

  _hash_contexts.reset();
  {
    std::lock_guard guard{_io_mutex};
    if (_handle != INVALID_HANDLE_VALUE) {
      CloseHandle(_handle);
      _handle = INVALID_HANDLE_VALUE;
    }
  }
  auto* const owner = _prop_page;
  owner->FileCompletionCallback(this);
  owner->Dereference();
}
