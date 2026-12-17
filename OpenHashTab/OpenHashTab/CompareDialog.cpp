// SPDX-License-Identifier: GPL-3.0-or-later
#include "CompareDialog.h"
#include "ProgressText.h"
#include "ReportUI.h"
#include <Hasher.h>
#include <algorithm>

CompareDialog::~CompareDialog() {
  Stop();
  if (_worker.joinable()) _worker.join();
}

void CompareDialog::Stop() {
  _cancelled.store(true);
  if (_worker.joinable()) CancelSynchronousIo(_worker.native_handle());
}

void CompareDialog::SetRunning(bool running) {
  _running = running;
  for (const auto id : {IDC_COMPARE_LEFT, IDC_COMPARE_RIGHT, IDC_COMPARE_LEFT_FILE, IDC_COMPARE_LEFT_FOLDER,
      IDC_COMPARE_RIGHT_FILE, IDC_COMPARE_RIGHT_FOLDER, IDC_COMPARE_ALGORITHM, IDC_COMPARE_START}) {
    EnableWindow(GetDlgItem(_hwnd, id), !running);
  }
  EnableWindow(GetDlgItem(_hwnd, IDC_COMPARE_CANCEL), running);
  for (const auto id : {IDC_COMPARE_FILTER, IDC_COMPARE_SEARCH})
    EnableWindow(GetDlgItem(_hwnd, id), !running);
  EnableWindow(GetDlgItem(_hwnd, IDC_COMPARE_VISIBLE), !running && !_visible.empty());
  EnableWindow(GetDlgItem(_hwnd, IDC_COMPARE_JSON), !running && !_rows.empty());
  EnableWindow(GetDlgItem(_hwnd, IDC_COMPARE_CSV), !running && !_rows.empty());
}

void CompareDialog::PickPath(int control, bool folder) {
  std::wstring path;
  if (folder) {
    const auto initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    {
      ATL::CComPtr<IFileOpenDialog> picker;
      auto hr = picker.CoCreateInstance(CLSID_FileOpenDialog);
      if (SUCCEEDED(hr)) hr = picker->SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
      if (SUCCEEDED(hr)) hr = picker->Show(_hwnd);
      if (SUCCEEDED(hr)) {
        ATL::CComPtr<IShellItem> item;
        hr = picker->GetResult(&item);
        if (SUCCEEDED(hr)) {
          PWSTR value{};
          hr = item->GetDisplayName(SIGDN_FILESYSPATH, &value);
          if (SUCCEEDED(hr)) path = value;
          CoTaskMemFree(value);
        }
      }
      if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
        const auto text = utl::FormatString(L"0x%08X", static_cast<unsigned>(hr));
        MessageBoxW(_hwnd, text.c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
      }
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
  } else {
    std::vector<wchar_t> buffer(32768);
    OPENFILENAMEW picker{};
    picker.lStructSize = sizeof(picker);
    picker.hwndOwner = _hwnd;
    picker.lpstrFile = buffer.data();
    picker.nMaxFile = static_cast<DWORD>(buffer.size());
    picker.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&picker)) path = buffer.data();
    else if (const auto error = CommDlgExtendedError()) {
      const auto text = utl::FormatString(L"0x%08X", error);
      MessageBoxW(_hwnd, text.c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
    }
  }
  if (!path.empty()) SetDlgItemTextW(_hwnd, control, path.c_str());
}

void CompareDialog::Start() {
  if (_running) return;
  const auto left = utl::GetWindowTextString(GetDlgItem(_hwnd, IDC_COMPARE_LEFT));
  const auto right = utl::GetWindowTextString(GetDlgItem(_hwnd, IDC_COMPARE_RIGHT));
  const auto index = ComboBox_GetCurSel(GetDlgItem(_hwnd, IDC_COMPARE_ALGORITHM));
  if (left.empty() || right.empty() || index < 0 || index >= LegacyHashAlgorithm::k_count) {
    MessageBoxW(_hwnd, utl::GetString(IDS_COMPARE_EMPTY_PATH).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
    return;
  }
  ClearResults();
  _error = {};
  _done = false;
  _cancelled = false;
  _processed = _total = 0;
  _started = GetTickCount64();
  SetDlgItemTextW(_hwnd, IDC_COMPARE_SUMMARY, utl::GetString(IDS_PROCESSING).c_str());
  SetDlgItemTextW(_hwnd, IDC_COMPARE_PROGRESS, L"");
  if (!SetTimer(_hwnd, 1, 250, nullptr)) {
    const auto error = GetLastError();
    SetDlgItemTextW(_hwnd, IDC_COMPARE_SUMMARY, utl::GetString(IDS_ERROR).c_str());
    SetRunning(false);
    MessageBoxW(_hwnd, utl::ErrorToString(error).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
    return;
  }
  SetRunning(true);
  const auto algorithm = &LegacyHashAlgorithm::Algorithms()[index];
  try {
    _worker = std::thread([this, left, right, algorithm] {
      try {
        _rows = oht::ComparePaths(left, right, *algorithm, _cancelled, [this](oht::ProgressSnapshot progress) {
          _total = progress.total;
          _processed = progress.processed;
        });
      } catch (...) { _error = std::current_exception(); }
      _done = true;
    });
  } catch (const std::exception& error) {
    KillTimer(_hwnd, 1);
    SetRunning(false);
    SetDlgItemTextW(_hwnd, IDC_COMPARE_SUMMARY, utl::GetString(IDS_ERROR).c_str());
    MessageBoxW(_hwnd, utl::UTF8ToWide(error.what()).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
  }
}

void CompareDialog::Poll() {
  const auto done = _done.load();
  SetDlgItemTextW(_hwnd, IDC_COMPARE_PROGRESS,
      ProgressText({_processed.load(), _total.load()}, GetTickCount64() - _started, done || _cancelled.load()).c_str());
  if (!done || !_running) return;
  KillTimer(_hwnd, 1);
  _worker.join();
  SetRunning(false);
  if (_closing) { EndDialog(_hwnd, IDCANCEL); return; }
  if (_error) {
    SetDlgItemTextW(_hwnd, IDC_COMPARE_SUMMARY, utl::GetString(IDS_ERROR).c_str());
    try { std::rethrow_exception(_error); }
    catch (const std::exception& error) {
      MessageBoxW(_hwnd, utl::UTF8ToWide(error.what()).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_OK | MB_ICONERROR);
    }
    catch (...) { MessageBoxW(_hwnd, utl::GetString(IDS_ERROR).c_str(), L"OpenHashTab", MB_OK | MB_ICONERROR); }
    return;
  }
  unsigned long long matches = 0, differences = 0, missing = 0, errors = 0;
  for (const auto& row : _rows) {
    matches += row.status == oht::ResultStatus::Match;
    differences += row.status == oht::ResultStatus::Mismatch;
    missing += row.status == oht::ResultStatus::MissingLeft || row.status == oht::ResultStatus::MissingRight;
    errors += row.status == oht::ResultStatus::Error || row.status == oht::ResultStatus::Unverified;
  }
  Refresh();
  auto summary = utl::FormatString(utl::GetString(IDS_COMPARE_SUMMARY).c_str(), matches, differences, missing, errors);
  if (oht::ResultExitCode(_rows) == 4) summary += L" \u00b7 " + utl::GetString(IDS_CANCELLED);
  SetDlgItemTextW(_hwnd, IDC_COMPARE_SUMMARY, summary.c_str());
}

void CompareDialog::ClearResults() {
  _rows.clear();
  _visible.clear();
  ListView_DeleteAllItems(GetDlgItem(_hwnd, IDC_COMPARE_RESULTS));
  for (const auto id : {IDC_COMPARE_SUMMARY, IDC_COMPARE_COUNT, IDC_COMPARE_PROGRESS})
    SetDlgItemTextW(_hwnd, id, L"");
  SetRunning(false);
}

static bool AcceptStatus(oht::ResultStatus status, int filter) {
  using S = oht::ResultStatus;
  switch (filter) {
  case 1: return status != S::Match;
  case 2: return status == S::Error;
  case 3: return status == S::MissingLeft || status == S::MissingRight;
  case 4: return status == S::Mismatch;
  case 5: return status == S::Unverified || status == S::Cancelled;
  case 6: return status == S::Match;
  default: return true;
  }
}

void CompareDialog::Refresh() {
  if (_running) return;
  const auto filter = ComboBox_GetCurSel(GetDlgItem(_hwnd, IDC_COMPARE_FILTER));
  const auto query = utl::GetWindowTextString(GetDlgItem(_hwnd, IDC_COMPARE_SEARCH));
  _visible.clear();
  for (size_t i = 0; i < _rows.size(); ++i) {
    const auto& row = _rows[i];
    if (!AcceptStatus(row.status, filter)) continue;
    const auto contains = [&](const std::string& value) {
      return StrStrIW(utl::UTF8ToWide(value.c_str()).c_str(), query.c_str()) != nullptr;
    };
    if (query.empty() || contains(row.path) || contains(row.expected) || contains(row.actual)) _visible.push_back(i);
  }
  std::stable_sort(_visible.begin(), _visible.end(), [&](size_t first, size_t second) {
    const auto& a = _rows[_descending ? second : first];
    const auto& b = _rows[_descending ? first : second];
    switch (_sort) {
    case 0: return a.path < b.path;
    case 1: return a.status < b.status;
    case 2: return a.expected < b.expected;
    case 3: return a.actual < b.actual;
    case 4: return a.error < b.error;
    case 5: return a.size < b.size;
    case 6: return a.rename_group < b.rename_group;
    default: return a.rename_group && (!b.rename_group || a.rename_group < b.rename_group);
    }
  });
  const auto list = GetDlgItem(_hwnd, IDC_COMPARE_RESULTS);
  SendMessageW(list, WM_SETREDRAW, FALSE, 0);
  ListView_DeleteAllItems(list);
  int hash_width = utl::GetDPIScaledPixels(list, 190);
  for (auto i : _visible) {
    const auto& row = _rows[i];
    const std::wstring values[] = {utl::UTF8ToWide(row.path.c_str()), ResultStatusText(row.status),
        utl::UTF8ToWide(row.expected.c_str()), utl::UTF8ToWide(row.actual.c_str()), utl::UTF8ToWide(row.error.c_str()),
        std::to_wstring(row.size), row.rename_group ? L"#" + std::to_wstring(row.rename_group) : L""};
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = INT_MAX;
    item.pszText = const_cast<LPWSTR>(values[0].c_str());
    const auto index = ListView_InsertItem(list, &item);
    for (int column = 1; column < 7; ++column)
      ListView_SetItemText(list, index, column, const_cast<LPWSTR>(values[column].c_str()));
    for (int column : {2, 3})
      hash_width = std::max(hash_width, ListView_GetStringWidth(list, values[column].c_str()) + utl::GetDPIScaledPixels(list, 16));
  }
  ListView_SetColumnWidth(list, 2, hash_width);
  ListView_SetColumnWidth(list, 3, hash_width);
  SendMessageW(list, WM_SETREDRAW, TRUE, 0);
  InvalidateRect(list, nullptr, TRUE);
  const auto count = std::to_wstring(_visible.size()) + L" / " + std::to_wstring(_rows.size());
  SetDlgItemTextW(_hwnd, IDC_COMPARE_COUNT, count.c_str());
  EnableWindow(GetDlgItem(_hwnd, IDC_COMPARE_VISIBLE), !_visible.empty());
}

void CompareDialog::SaveVisible() {
  if (_visible.empty()) return;
  const auto menu = CreatePopupMenu();
  if (!menu) return;
  AppendMenuW(menu, MF_STRING, 1, utl::GetString(IDS_REPORT_JSON).c_str());
  AppendMenuW(menu, MF_STRING, 2, utl::GetString(IDS_REPORT_CSV).c_str());
  RECT rect{};
  GetWindowRect(GetDlgItem(_hwnd, IDC_COMPARE_VISIBLE), &rect);
  const auto choice = TrackPopupMenu(menu, TPM_RETURNCMD, rect.left, rect.bottom, 0, _hwnd, nullptr);
  DestroyMenu(menu);
  if (!choice) return;
  std::vector<oht::ResultRow> rows;
  rows.reserve(_visible.size());
  for (auto i : _visible) rows.push_back(_rows[i]);
  SaveReport(_hwnd, rows, choice == 1 ? oht::ReportFormat::Json : oht::ReportFormat::Csv);
}

INT_PTR CompareDialog::DlgProc(UINT message, WPARAM wparam, LPARAM lparam) {
  if (message == WM_INITDIALOG) {
    utl::SetFontForChildren(_hwnd, _font.get());
    utl::SetWindowTextStringFromTable(_hwnd, IDS_COMPARE_TITLE);
    const std::pair<int, int> labels[] = {
      {IDC_COMPARE_LEFT_LABEL, IDS_COMPARE_LEFT}, {IDC_COMPARE_RIGHT_LABEL, IDS_COMPARE_RIGHT},
      {IDC_COMPARE_ALGORITHM_LABEL, IDS_ALGORITHM}, {IDC_COMPARE_START, IDS_COMPARE_START},
      {IDC_COMPARE_CANCEL, IDS_CANCEL}, {IDCANCEL, IDS_CLOSE}, {IDC_COMPARE_JSON, IDS_REPORT_JSON}, {IDC_COMPARE_CSV, IDS_REPORT_CSV},
      {IDC_COMPARE_LEFT_FILE, IDS_BROWSE_FILE}, {IDC_COMPARE_RIGHT_FILE, IDS_BROWSE_FILE},
      {IDC_COMPARE_LEFT_FOLDER, IDS_BROWSE_FOLDER}, {IDC_COMPARE_RIGHT_FOLDER, IDS_BROWSE_FOLDER},
    };
    for (const auto& [control, text] : labels) utl::SetWindowTextStringFromTable(GetDlgItem(_hwnd, control), text);
    for (const auto& algorithm : LegacyHashAlgorithm::Algorithms()) {
      ComboBox_AddString(GetDlgItem(_hwnd, IDC_COMPARE_ALGORITHM), utl::UTF8ToWide(algorithm.GetName()).c_str());
    }
    ComboBox_SetCurSel(GetDlgItem(_hwnd, IDC_COMPARE_ALGORITHM), LegacyHashAlgorithm::IdxByName("SHA-256"));
    for (const auto id : {IDC_COMPARE_LEFT, IDC_COMPARE_RIGHT}) SendDlgItemMessageW(_hwnd, id, EM_SETLIMITTEXT, 32767, 0);
    const auto list = GetDlgItem(_hwnd, IDC_COMPARE_RESULTS);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    const int columns[] = {IDS_FILENAME, IDS_RESULT_STATUS, IDS_EXPECTED_HASH, IDS_ACTUAL_HASH, IDS_ERROR, IDS_SIZE_BYTES, IDS_RENAME_GROUP};
    const int widths[] = {155, 140, 300, 300, 320, 110, 190};
    for (int i = 0; i < 7; ++i) {
      const auto name = utl::GetString(columns[i]);
      LVCOLUMNW column{};
      column.mask = LVCF_TEXT | LVCF_WIDTH;
      column.pszText = const_cast<LPWSTR>(name.c_str());
      column.cx = utl::GetDPIScaledPixels(list, widths[i]);
      ListView_InsertColumn(list, i, &column);
    }
    const auto filter = GetDlgItem(_hwnd, IDC_COMPARE_FILTER);
    for (int label : {IDS_FILTER_ALL, IDS_FILTER_DIFF, IDS_ERROR_GROUP, IDS_FILTER_MISSING,
         IDS_MISMATCH_GROUP, IDS_UNVERIFIED, IDS_MATCH_GROUP})
      ComboBox_AddString(filter, utl::GetString(label).c_str());
    ComboBox_SetCurSel(filter, 0);
    SendDlgItemMessageW(_hwnd, IDC_COMPARE_SEARCH, EM_SETCUEBANNER, TRUE,
        reinterpret_cast<LPARAM>(utl::GetString(IDS_SEARCH_RESULTS).c_str()));
    utl::SetWindowTextStringFromTable(GetDlgItem(_hwnd, IDC_COMPARE_VISIBLE), IDS_SAVE_VISIBLE);
    int order[]{0, 1, 6, 5, 2, 3, 4};
    ListView_SetColumnOrderArray(list, 7, order);
    SetRunning(false);
    return TRUE;
  }
  if (message == WM_NOTIFY && !_running) {
    const auto header = reinterpret_cast<NMHDR*>(lparam);
    if (header->idFrom == IDC_COMPARE_RESULTS && header->code == LVN_COLUMNCLICK) {
      const auto column = reinterpret_cast<NMLISTVIEW*>(lparam)->iSubItem;
      _descending = column == _sort && !_descending;
      _sort = column;
      Refresh();
      return TRUE;
    }
  }
  if (message == WM_COMMAND && !_running) {
    const auto id = LOWORD(wparam);
    const auto code = HIWORD(wparam);
    if (((id == IDC_COMPARE_LEFT || id == IDC_COMPARE_RIGHT) && code == EN_CHANGE) ||
        (id == IDC_COMPARE_ALGORITHM && code == CBN_SELCHANGE)) {
      ClearResults();
      return TRUE;
    }
    if ((id == IDC_COMPARE_FILTER && code == CBN_SELCHANGE) || (id == IDC_COMPARE_SEARCH && code == EN_CHANGE)) {
      Refresh();
      return TRUE;
    }
  }
  if (message == WM_TIMER && wparam == 1) { Poll(); return TRUE; }
  if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wparam) == IDCANCEL)) {
    if (_running) { _closing = true; Stop(); }
    else EndDialog(_hwnd, IDCANCEL);
    return TRUE;
  }
  if (message == WM_COMMAND && HIWORD(wparam) == BN_CLICKED) {
    const auto id = LOWORD(wparam);
    if (id == IDC_COMPARE_CANCEL) { Stop(); return TRUE; }
    if (_running) return FALSE;
    switch (id) {
    case IDC_COMPARE_VISIBLE: SaveVisible(); return TRUE;
    case IDC_COMPARE_START: Start(); return TRUE;
    case IDC_COMPARE_LEFT_FILE: PickPath(IDC_COMPARE_LEFT, false); return TRUE;
    case IDC_COMPARE_LEFT_FOLDER: PickPath(IDC_COMPARE_LEFT, true); return TRUE;
    case IDC_COMPARE_RIGHT_FILE: PickPath(IDC_COMPARE_RIGHT, false); return TRUE;
    case IDC_COMPARE_RIGHT_FOLDER: PickPath(IDC_COMPARE_RIGHT, true); return TRUE;
    case IDC_COMPARE_JSON: SaveReport(_hwnd, _rows, oht::ReportFormat::Json); return TRUE;
    case IDC_COMPARE_CSV: SaveReport(_hwnd, _rows, oht::ReportFormat::Csv); return TRUE;
    }
  }
  return FALSE;
}
