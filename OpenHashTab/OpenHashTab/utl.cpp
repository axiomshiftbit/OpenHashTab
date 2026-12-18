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
#include "utl.h"

#include "Settings.h"

extern "C" NTSTATUS NTAPI LdrResSearchResource(
  PVOID ImageBase,
  PULONG_PTR ResourcePath,
  ULONG ResourcePathLength,
  ULONG Flags,
  PVOID* Resource,
  PULONG_PTR Size,
  PVOID Reserved1,
  PVOID Reserved2
);

static NTSTATUS load_string(
  HINSTANCE instance,
  USHORT string_id,
  ULONG lang_id,
  PCWCH* out_ptr,
  PUSHORT out_cch
) {
  *out_ptr = nullptr;
  *out_cch = 0;
  ULONG_PTR path[4];
  path[0] = (ULONG_PTR)RT_STRING;
  path[1] = ((USHORT)string_id >> 4) + 1;
  path[2] = lang_id;
  path[3] = (USHORT)string_id;
  PVOID resource{};
  ULONG_PTR size{};
  NTSTATUS status = LdrResSearchResource(
    instance,
    path,
    4,
    1,
    &resource,
    &size,
    nullptr,
    nullptr
  );
  if (status == STATUS_INVALID_PARAMETER_3) {
    // win7 workaround

    status = LdrResSearchResource(
      instance,
      path,
      3,
      1,
      &resource,
      &size,
      nullptr,
      nullptr
    );
  }
  if (NT_SUCCESS(status) && resource) {
    const size_t table_index = string_id & 0xF;
    const auto words_begin = (PUSHORT)resource;
    const auto words_end = words_begin + size / sizeof(USHORT);
    size_t i = 0;
    for (auto it = words_begin; it < words_end - 1;) {
      const auto len = *it;
      it += 1;
      if (i == table_index) {
        *out_ptr = (PCWCH)it;
        *out_cch = len;
        return STATUS_SUCCESS;
      }
      it += len;
      ++i;
    }
  }
  return status;
}

std::vector<uint8_t> utl::FindHashInString(std::wstring_view wv) {
  static auto regex = ctre::search<LR"(\b(?:[0-9a-fA-F]{2})(?: ?+[0-9a-fA-F]{2}){3,}+\b)">;

  if (auto whole = regex(wv); whole)
    return HashStringToBytes(std::wstring_view{std::wstring(whole)});
  return {};
}

int utl::FormattedMessageBox(HWND hwnd, LPCWSTR caption, UINT type, _In_z_ _Printf_format_string_ LPCWSTR fmt, ...) {
  va_list args;
  va_start(args, fmt);
  const auto str = FormatStringV(fmt, args);
  va_end(args);
  return MessageBoxW(hwnd, str.c_str(), caption, type);
}

std::wstring utl::GetString(UINT id) {
  static ULONG langid_override = detail::GetSettingDWORD("LangIdOverride", 0);
  PCWCH v{};
  USHORT len{};
  load_string(GetInstance(), (USHORT)id, langid_override, &v, &len);
  if (!len && langid_override) load_string(GetInstance(), static_cast<USHORT>(id), 0, &v, &len);
  if (!len) return {};
  return {v, v + len};
}

std::wstring utl::GetWindowTextString(HWND hwnd) {
  SetLastError(0);
  // GetWindowTextLength may return more than actual length, so we can't use a std::wstring directly
  const auto len = GetWindowTextLengthW(hwnd);
  // if text is 0 long, GetWindowTextLength returns 0, same as when error happened
  if (len == 0 && GetLastError() != 0)
    return {};
  const auto p = std::make_unique<wchar_t[]>((size_t)len + 1);
  GetWindowTextW(hwnd, p.get(), len + 1);
  return {p.get()};
}

void utl::SetWindowTextStringFromTable(HWND hwnd, UINT id) {
  SetWindowTextW(hwnd, utl::GetString(id).c_str());
}

long utl::FloorIconSize(long size) {
  static constexpr long icon_sizes[] = {256, 192, 128, 96, 64, 48, 40, 32, 24, 16};
  for (auto v : icon_sizes)
    if (size >= v) {
      size = v;
      break;
    }
  return size;
}

HICON utl::SetIconButton(HWND button, int resource) {
  RECT rect{};
  GetWindowRect(button, &rect);
  const auto max_raw = std::min(rect.right - rect.left, rect.bottom - rect.top);
  const auto max = FloorIconSize(max_raw * 3 / 4);

  const auto icon = LoadImageW(
    GetInstance(),
    MAKEINTRESOURCEW(resource),
    IMAGE_ICON,
    max,
    max,
    LR_DEFAULTCOLOR
  );

  SendMessageW(button, BM_SETIMAGE, (WPARAM)IMAGE_ICON, (LPARAM)icon);
  return (HICON)icon;
}

bool utl::AreFilesTheSame(HANDLE a, HANDLE b) {
  if (const auto kernel32 = GetModuleHandleW(L"kernel32")) {
    using fn_t = decltype(GetFileInformationByHandleEx);
    if (const auto pfn = (fn_t*)(void*)GetProcAddress(kernel32, "GetFileInformationByHandleEx")) {
      struct xFILE_ID_INFO {
        ULONGLONG VolumeSerialNumber;
        FILE_ID_128 FileId;
      };

      static constexpr auto FileIdInfo = static_cast<FILE_INFO_BY_HANDLE_CLASS>(18);

      xFILE_ID_INFO fiia{}, fiib{};

      if (pfn(a, FileIdInfo, &fiia, sizeof(fiia)) && pfn(b, FileIdInfo, &fiib, sizeof(fiib))) {
        const auto& ida = fiia.FileId.Identifier;
        const auto& idb = fiib.FileId.Identifier;
        return fiia.VolumeSerialNumber == fiib.VolumeSerialNumber
               && std::equal(std::begin(ida), std::end(ida), std::begin(idb));
      }
    }
  }

  BY_HANDLE_FILE_INFORMATION fia, fib;
  if (!GetFileInformationByHandle(a, &fia) || !GetFileInformationByHandle(b, &fib))
    return false;

  return fia.dwVolumeSerialNumber == fib.dwVolumeSerialNumber
         && fia.nFileIndexLow == fib.nFileIndexLow
         && fia.nFileIndexHigh == fib.nFileIndexHigh;
}

std::wstring utl::MakePathLongCompatible(const std::wstring& file) {
  if (file.empty() || file.size() >= PATHCCH_MAX_CCH || file.find(L'\0') != file.npos) return {};

  // Resolve relative names once. GetFullPathNameW would change literal trailing
  // dots and spaces in extended paths, so keep their native segment spelling.
  std::wstring absolute;
  if (!file.starts_with(L"\\\\?\\")) {
    const auto length = GetFullPathNameW(file.c_str(), 0, nullptr, nullptr);
    if (!length || length > PATHCCH_MAX_CCH) return {};
    absolute.resize(length);
    const auto written = GetFullPathNameW(file.c_str(), length, absolute.data(), nullptr);
    if (!written || written >= length) return {};
    absolute.resize(written);
    if (absolute.starts_with(L"\\\\.\\")) return {};
  }
  const auto& source = absolute.empty() ? file : absolute;
  std::wstring path(std::min<size_t>(source.size() + 8, PATHCCH_MAX_CCH), L'\0');
  if (FAILED(PathCchCanonicalizeEx(path.data(), path.size(), source.c_str(),
      PATHCCH_ENSURE_IS_EXTENDED_LENGTH_PATH | PATHCCH_DO_NOT_NORMALIZE_SEGMENTS))) return {};
  path.resize(wcslen(path.c_str()));
  return path;
}

std::wstring utl::ResolveOutputPath(const std::wstring& file) {
  // Never turn an ambiguous output name into an overwrite of another file.
  if (file.empty() || file.back() == L'.' || file.back() == L' ') return {};
  auto path = MakePathLongCompatible(file);
  if (!path.starts_with(L"\\\\?\\") || path.back() == L'\\') return {};
  size_t first;
  if (path.size() >= 7 && ((path[4] >= L'A' && path[4] <= L'Z') || (path[4] >= L'a' && path[4] <= L'z')) &&
      path[5] == L':' && path[6] == L'\\') {
    first = 7;
  } else if (_wcsnicmp(path.c_str(), L"\\\\?\\UNC\\", 8) == 0) {
    const auto server = path.find(L'\\', 8);
    if (server == path.npos || server == 8) return {};
    const auto share = path.find(L'\\', server + 1);
    if (share == path.npos || share == server + 1) return {};
    first = 8;
  } else {
    return {};
  }
  if (path.find_first_of(L":/*?\"<>|", first) != path.npos) return {};
  return path;
}

HANDLE utl::OpenForRead(const std::wstring& file, bool async) {
  return CreateFileW(
    MakePathLongCompatible(file).c_str(),
    GENERIC_READ,
    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    nullptr,
    OPEN_EXISTING,
    FILE_ATTRIBUTE_NORMAL | (async ? FILE_FLAG_OVERLAPPED : 0),
    nullptr
  );
}

DWORD utl::SetClipboardText(HWND hwnd, std::wstring_view text) {
  if (!OpenClipboard(hwnd)) return GetLastError();
  DWORD error = ERROR_SUCCESS;
  if (!EmptyClipboard()) {
    error = GetLastError();
  } else if (const auto cb = GlobalAlloc(GMEM_MOVEABLE, (text.size() + 1) * sizeof(wchar_t))) {
    bool transferred = false;
    if (const auto buffer = static_cast<LPWSTR>(GlobalLock(cb))) {
      if (!text.empty()) memcpy(buffer, text.data(), text.size() * sizeof(wchar_t));
      buffer[text.size()] = 0;
      GlobalUnlock(cb);
      transferred = SetClipboardData(CF_UNICODETEXT, cb) != nullptr;
      if (!transferred) error = GetLastError();
    } else {
      error = GetLastError();
    }
    if (!transferred) GlobalFree(cb);
  } else {
    error = GetLastError();
  }
  CloseClipboard();
  return error;
}

std::wstring utl::GetClipboardText(HWND hwnd) {
  std::wstring wstr;
  if (OpenClipboard(hwnd)) {
    const auto hglb = GetClipboardData(CF_UNICODETEXT);
    if (hglb) {
      const auto text = static_cast<LPCWSTR>(GlobalLock(hglb));

      if (text) {
        const auto capacity = GlobalSize(hglb) / sizeof(wchar_t);
        const auto end = std::find(text, text + capacity, L'\0');
        if (end != text + capacity)
          wstr.assign(text, end);
        GlobalUnlock(hglb);
      }
    }

    CloseClipboard();
  }

  return wstr;
}

std::wstring utl::SaveDialog(HWND hwnd, const wchar_t* defpath, const wchar_t* defname, bool overwrite) {
  const auto name = std::make_unique<wchar_t[]>(PATHCCH_MAX_CCH);
  wcscpy_s(name.get(), PATHCCH_MAX_CCH, defname);

  OPENFILENAME of{};
  of.lStructSize = sizeof(OPENFILENAME);
  of.hwndOwner = hwnd;
  of.lpstrFile = name.get();
  of.nMaxFile = PATHCCH_MAX_CCH;
  of.lpstrInitialDir = defpath;
  of.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST;
  if (overwrite) of.Flags |= OFN_OVERWRITEPROMPT;
  if (!GetSaveFileNameW(&of)) {
    const auto error = CommDlgExtendedError();
    // if error is 0 the user just cancelled the action
    if (error)
      FormattedMessageBox(
        hwnd,
        L"Error",
        MB_ICONERROR | MB_OK,
        L"GetSaveFileName returned with error %08X: %s",
        error,
        utl::ErrorToString(error).c_str()
      );
    return {};
  }
  // Compiler keeps crying about it even though it's impossible
  name[PATHCCH_MAX_CCH - 1] = 0;
  return {name.get()};
}

DWORD utl::SaveMemoryAsFile(const wchar_t* path, const void* p, size_t size,
    const std::atomic<bool>* cancelled, bool overwrite) {
  if (cancelled && cancelled->load()) return ERROR_CANCELLED;
  auto target = ResolveOutputPath(path);
  if (target.empty()) return ERROR_INVALID_NAME;
  auto slash = target.find_last_of(L'\\');
  auto attributes = GetFileAttributesW(target.c_str());
  const bool replacing = attributes != INVALID_FILE_ATTRIBUTES;
  if (replacing && !overwrite) return ERROR_FILE_EXISTS;
  if (!replacing) {
    const auto error = GetLastError();
    if (error != ERROR_FILE_NOT_FOUND) return error;
  } else {
    // Publish at the target of a file link, preserving the link itself.
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
      const auto link = CreateFileW(target.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
      if (link == INVALID_HANDLE_VALUE) return GetLastError();
      const auto length = GetFinalPathNameByHandleW(link, nullptr, 0, FILE_NAME_NORMALIZED);
      DWORD error = length ? ERROR_SUCCESS : GetLastError();
      if (!error) {
        target.resize(length);
        const auto written = GetFinalPathNameByHandleW(link, target.data(), length, FILE_NAME_NORMALIZED);
        if (!written) error = GetLastError();
        else if (written >= length) error = ERROR_INSUFFICIENT_BUFFER;
        else target.resize(written);
      }
      CloseHandle(link);
      if (error) return error;
      target = ResolveOutputPath(target);
      if (target.empty()) return ERROR_INVALID_NAME;
      slash = target.find_last_of(L'\\');
      attributes = GetFileAttributesW(target.c_str());
      if (attributes == INVALID_FILE_ATTRIBUTES) return GetLastError();
    }
    if (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY)) return ERROR_ACCESS_DENIED;
  }

  GUID id{};
  const auto hr = CoCreateGuid(&id);
  if (FAILED(hr)) return HRESULT_CODE(hr);
  wchar_t guid[39]{};
  StringFromGUID2(id, guid, static_cast<int>(std::size(guid)));
  const auto temporary = target.substr(0, slash + 1) + L".openhashtab-" + guid + L".tmp";
  std::vector<BYTE> target_security;
  SECURITY_ATTRIBUTES file_security{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
  const auto read_security = [&](SECURITY_INFORMATION security_info) -> DWORD {
    DWORD required{};
    GetFileSecurityW(target.c_str(), security_info, nullptr, 0, &required);
    if (!required) return GetLastError();
    target_security.resize(required);
    if (!GetFileSecurityW(target.c_str(), security_info, target_security.data(), required, &required))
      return GetLastError();
    file_security.lpSecurityDescriptor = target_security.data();
    return ERROR_SUCCESS;
  };
  const auto create_temporary = [&] {
    return CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, replacing ? &file_security : nullptr,
      CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  };
  if (replacing) {
    // Preserve the original owner, group and access rules before transferring
    // content. Staging in the same parent preserves its inheritance context.
    if (const auto error = read_security(OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION))
      return error;
  }

  auto h = create_temporary();
  if (h == INVALID_HANDLE_VALUE && replacing && GetLastError() == ERROR_INVALID_OWNER) {
    // A caller may modify a file whose owner it cannot assign (for example an
    // unelevated user and an Administrators-owned file): keep the access rules.
    if (const auto error = read_security(DACL_SECURITY_INFORMATION)) return error;
    h = create_temporary();
  }
  if (h == INVALID_HANDLE_VALUE) return GetLastError();

  DWORD error = ERROR_SUCCESS;
  if (replacing) {
    // Copy the existing streams and attributes before changing the main stream.
    // Publishing by a same-directory rename also preserves the staged DACL.
    if (!CloseHandle(h)) error = GetLastError();
    h = INVALID_HANDLE_VALUE;
    if (!error && !CopyFileExW(target.c_str(), temporary.c_str(), nullptr, nullptr, nullptr, 0))
      error = GetLastError();
    if (!error) {
      h = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (h == INVALID_HANDLE_VALUE) error = GetLastError();
    }
  }
  const auto data = static_cast<const uint8_t*>(p);
  for (size_t offset = 0; !error && offset < size;) {
    if (cancelled && cancelled->load()) { error = ERROR_CANCELLED; break; }
    const auto count = static_cast<DWORD>(std::min<size_t>(size - offset, 1024 * 1024));
    DWORD written{};
    if (!WriteFile(h, data + offset, count, &written, nullptr)) { error = GetLastError(); break; }
    if (!written) { error = ERROR_WRITE_FAULT; break; }
    offset += written;
  }
  if (!error && replacing && !SetEndOfFile(h)) error = GetLastError();
  if (!error && !FlushFileBuffers(h)) error = GetLastError();
  if (h != INVALID_HANDLE_VALUE && !CloseHandle(h) && !error) error = GetLastError();
  const DWORD move_flags = MOVEFILE_WRITE_THROUGH | (replacing ? MOVEFILE_REPLACE_EXISTING : 0);
  if (!error && cancelled && cancelled->load()) error = ERROR_CANCELLED;
  if (!error && !MoveFileExW(temporary.c_str(), target.c_str(), move_flags)) error = GetLastError();
  if (error) DeleteFileW(temporary.c_str());
  return error;
}

std::wstring utl::UTF8ToWide(const char* p) {
  const auto wsize = MultiByteToWideChar(
    CP_UTF8,
    MB_ERR_INVALID_CHARS,
    p,
    -1,
    nullptr,
    0
  );

  if (wsize == 0) return {};
  std::wstring wstr;
  // size includes null
  wstr.resize((size_t)wsize - 1);

  MultiByteToWideChar(
    CP_UTF8,
    MB_ERR_INVALID_CHARS,
    p,
    -1,
    wstr.data(),
    wsize
  );

  return wstr;
}

std::string utl::WideToUTF8(const wchar_t* p) {
  const auto size = WideCharToMultiByte(
    CP_UTF8,
    0,
    p,
    -1,
    nullptr,
    0,
    nullptr,
    nullptr
  );

  if (size == 0) return {};
  std::string str;
  // size includes null
  str.resize((size_t)size - 1);

  WideCharToMultiByte(
    CP_UTF8,
    0,
    p,
    -1,
    str.data(),
    size,
    nullptr,
    nullptr
  );

  return str;
}

std::wstring utl::ErrorToString(DWORD error) {
  std::wstring wstr{};

  // FormatMessageW: "This buffer cannot be larger than 64K bytes."
  wstr.resize(64 * 1024 / sizeof(wchar_t));

  HMODULE source = nullptr;
  DWORD flags = FORMAT_MESSAGE_IGNORE_INSERTS;
  if (error >= WINHTTP_ERROR_BASE && error < WINHTTP_ERROR_BASE + 1000) {
    source = GetModuleHandleW(L"winhttp");
    flags |= FORMAT_MESSAGE_FROM_HMODULE;
  } else {
    flags |= FORMAT_MESSAGE_FROM_SYSTEM;
  }

  const auto size = FormatMessageW(
    flags,
    source,
    error,
    0,
    wstr.data(),
    static_cast<DWORD>(wstr.size()),
    nullptr
  );
  wstr.resize(size);
  const auto pos = wstr.find_last_not_of(L"\r\n");
  if (pos != std::wstring::npos)
    wstr.resize(pos + 1);
  return wstr;
}

std::pair<const char*, size_t> utl::GetResource(LPCWSTR name, LPCWSTR type) {
  const auto rc = FindResourceW(
    GetInstance(),
    name,
    type
  );
  if (rc) {
    const auto rc_data = LoadResource(GetInstance(), rc);
    const auto size = SizeofResource(GetInstance(), rc);
    if (rc_data && size) {
      const auto data = static_cast<const char*>(LockResource(rc_data));
      if (data)
        return {data, size};
    }
  }
  return {nullptr, 0};
}

utl::UniqueFont utl::GetDPIScaledFont(const wchar_t* face_name) {
  NONCLIENTMETRICS ncm;
  ncm.cbSize = sizeof(ncm);
  SystemParametersInfoW(
    SPI_GETNONCLIENTMETRICS,
    0,
    &ncm,
    0
  );
  auto font = ncm.lfStatusFont;
  if (face_name) {
    wcscpy_s(font.lfFaceName, face_name);
  }
  return {CreateFontIndirectW(&font), {}};
}

void utl::SetFontForChildren(HWND hwnd, HFONT font) {
  for (auto wnd = GetWindow(hwnd, GW_CHILD); wnd; wnd = GetWindow(wnd, GW_HWNDNEXT))
    SetWindowFont(wnd, font, TRUE);
}

int utl::GetDPIScaledPixels(HWND hwnd, int px) {
  const auto hdc = GetDC(hwnd);
  const auto ret = MulDiv(px, GetDeviceCaps(hdc, LOGPIXELSY), 96);
  ReleaseDC(hwnd, hdc);
  return ret;
}
