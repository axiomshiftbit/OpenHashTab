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
#include "Coordinator.h"

#include "FileHashTask.h"
#include "Settings.h"
#include "utl.h"
#include "wnd.h"

Coordinator::Coordinator(std::list<std::wstring> files)
    : _files_raw(std::move(files)) {}

Coordinator::~Coordinator() {
  Cancel();
  std::unique_lock lock{_window_mutex};
  _completion.wait(lock, [this] { return _references == 0; });
  // FileHashTask destructors join any callback that has reported completion
  // but not yet returned. Keep the coordinator alive through those joins.
  lock.unlock();
  _file_tasks.clear();
}

void Coordinator::RegisterWindow(HWND window) {
  // Turns out the dialog can sometimes be still running at the time we receive a RELEASE, so let's reference here
  Reference();
  std::lock_guard guard{_window_mutex};
  assert(_window == nullptr);
  _window = window;
}

void Coordinator::UnregisterWindow() {
  {
    std::lock_guard guard{_window_mutex};
    assert(_window != nullptr);
    _window = nullptr;
  }
  Dereference();
}

unsigned Coordinator::Reference() {
  std::lock_guard guard{_window_mutex};
  const auto references = ++_references;
  DebugMsg("ref+ %d\n", references);
  return references;
}

unsigned Coordinator::Dereference() {
  std::lock_guard guard{_window_mutex};
  const auto references = --_references;
  if (!references)
    _completion.notify_all();
  DebugMsg("ref- %d\n", references);
  return references;
}

void Coordinator::AddFile(const std::wstring& path, const ProcessedFileList::FileInfo& fi) {
  auto task = std::make_unique<FileHashTask>(this, path, fi);
  _size_total += task->GetSize();
  _file_tasks.emplace_back(std::move(task));
}

void Coordinator::AddFiles() {
  // The user can select algorithms and repeat preparation before starting.
  _file_tasks.clear();
  _size_total = 0;
  _size_progressed = 0;
  _completed_count = 0;
  _cancelled = false;
  _is_sumfile = false;
  _files = ProcessEverything(_files_raw, &settings);
  const auto type = _files.sumfile_type;
  if (type != -2) {
    _is_sumfile = true;
    // A .hash file can name a different algorithm on each line. Preserve
    // the user's active set for any rows without labels in a mixed list.
    std::array<bool, LegacyHashAlgorithm::k_count> required{};
    bool unlabeled = false;
    for (const auto& file : _files.files)
      for (const auto& expected : file.second.expected_hashes) {
        if (expected.algorithm < 0) unlabeled = true;
        else required[expected.algorithm] = true;
      }
    for (size_t i = 0; i < required.size(); ++i)
      if (required[i] || (!unlabeled && settings.sumfile_algorithm_only))
        settings.algorithms[i].SetNoSave(required[i]);
  }
  for (const auto& file : _files.files)
    AddFile(file.first, file.second);
}

void Coordinator::ProcessFiles() {
  _active_algorithms.clear();
  for (unsigned i = 0; i < LegacyHashAlgorithm::k_count; ++i)
    if (settings.algorithms[i])
      _active_algorithms.push_back(i);

  std::vector<FileHashTask*> tasks;
  tasks.reserve(_file_tasks.size());
  for (const auto& task : _file_tasks)
    tasks.push_back(task.get());
  StartBatch(tasks);
}

void Coordinator::RetryErrors() {
  WaitForCompletion();
  _cancelled = false;
  std::vector<FileHashTask*> tasks;
  _size_total = 0;
  for (const auto& task : _file_tasks) {
    if (task->GetError()) {
      task->PrepareRetry();
      _size_total += task->GetSize();
      tasks.push_back(task.get());
    }
  }
  StartBatch(tasks);
}

void Coordinator::StartBatch(const std::vector<FileHashTask*>& tasks) {
  // Publish the total before an empty or unreadable file can finish.
  {
    std::lock_guard guard{_window_mutex};
    _size_progressed = 0;
    _completed_count = static_cast<unsigned>(_file_tasks.size() - tasks.size());
    _files_not_finished = static_cast<unsigned>(tasks.size());
    if (tasks.empty() && _window)
      PostMessageW(_window, wnd::WM_USER_ALL_FILES_FINISHED, wnd::k_user_magic_wparam, 0);
  }
  for (const auto task : tasks)
    task->StartProcessing();
}

void Coordinator::Cancel(bool wait) {
  // Stop every queued read before aborting the first in-flight operation.
  _cancelled = true;
  for (const auto& file : _file_tasks)
    file->SetCancelled();

  if (wait)
    WaitForCompletion();
}

void Coordinator::WaitForCompletion() const {
  std::unique_lock lock{_window_mutex};
  _completion.wait(lock, [this] { return _files_not_finished == 0; });
}

void Coordinator::FileCompletionCallback(FileHashTask* file) {
  UNREFERENCED_PARAMETER(file);

  std::lock_guard guard{_window_mutex};

  ++_completed_count;
  if (--_files_not_finished == 0) {
    _completion.notify_all();
    if (_window)
      PostMessageW(_window, wnd::WM_USER_ALL_FILES_FINISHED, wnd::k_user_magic_wparam, 0);
  }
}

void Coordinator::FileProgressCallback(uint64_t size_progress) {
  if (_size_total == 0)
    return;

  const auto old_progress = _size_progressed.fetch_add(size_progress);
  const auto new_progress = old_progress + size_progress;
  const auto old_part = oht::ProgressFraction({old_progress, _size_total}, k_progress_resolution);
  const auto new_part = oht::ProgressFraction({new_progress, _size_total}, k_progress_resolution);

  if (old_part != new_part) {
    std::lock_guard guard{_window_mutex};
    if (_window)
      SendNotifyMessageW(
        _window,
        wnd::WM_USER_FILE_PROGRESS,
        wnd::k_user_magic_wparam,
        static_cast<LPARAM>(oht::ProgressFraction({_size_progressed.load(), _size_total}, k_progress_resolution))
      );
  }
}

std::pair<std::wstring, std::wstring> Coordinator::GetSumfileDefaultSavePathAndBaseName() {
  std::wstring name{L"checksums"};
  if (_files.files.size() == 1) {
    const auto& file = _files.files.begin()->first;
    const auto file_path = file.c_str();
    const auto file_name = (LPCWSTR)PathFindFileNameW(file_path);
    name = file_name;
  }
  return {_files.base_path, std::move(name)};
}
