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

class FileHashTask;

// A slot covers a file, its active hash contexts and one 2 MiB buffer.
// The waiting links live in FileHashTask so enqueue cannot fail under pressure.
class ReadQueue {
  std::mutex _mutex;
  size_t _available;
  FileHashTask* _front{};
  FileHashTask* _back{};

  void Unlink(FileHashTask* task);

public:
  explicit ReadQueue(size_t slots) : _available(slots) {}
  enum class Admission { Start, Waiting, Cancelled };

  Admission Acquire(FileHashTask* task);
  FileHashTask* Release();
  bool Remove(FileHashTask* task);
};

extern ReadQueue g_read_queue;
