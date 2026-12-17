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
#include "Queues.h"
#include "FileHashTask.h"

// Share at most 128 MiB of read buffers across all windows in this process.
ReadQueue g_read_queue{64};

ReadQueue::Admission ReadQueue::Acquire(FileHashTask* task) {
  std::lock_guard guard{_mutex};
  if (task->IsCancelled())
    return Admission::Cancelled;
  if (_available) {
    --_available;
    return Admission::Start;
  }

  task->_previous_waiter = _back;
  if (_back)
    _back->_next_waiter = task;
  else
    _front = task;
  _back = task;
  return Admission::Waiting;
}

void ReadQueue::Unlink(FileHashTask* task) {
  if (task->_previous_waiter)
    task->_previous_waiter->_next_waiter = task->_next_waiter;
  else
    _front = task->_next_waiter;
  if (task->_next_waiter)
    task->_next_waiter->_previous_waiter = task->_previous_waiter;
  else
    _back = task->_previous_waiter;
  task->_previous_waiter = task->_next_waiter = nullptr;
}

FileHashTask* ReadQueue::Release() {
  // Hand off the slot or return it to the budget under the same lock used
  // to enqueue. A concurrent waiter can never miss the last release.
  std::lock_guard guard{_mutex};
  auto* task = _front;
  if (task)
    Unlink(task);
  else
    ++_available;
  return task;
}

bool ReadQueue::Remove(FileHashTask* task) {
  std::lock_guard guard{_mutex};
  if (task != _front && !task->_previous_waiter)
    return false;
  Unlink(task);
  return true;
}
