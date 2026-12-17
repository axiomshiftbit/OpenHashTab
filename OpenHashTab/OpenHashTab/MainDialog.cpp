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
#include "MainDialog.h"
#include <ShlObj.h>
#include <filesystem>

#include "Coordinator.h"
#include "Exporter.h"
#include "FileHashTask.h"
#include "hash_colors.h"
#include "Settings.h"
#include "SettingsDialog.h"
#include "utl.h"
#include "virustotal.h"
#include "ProgressText.h"
#include "CompareDialog.h"
#include "ReportUI.h"
#include "wnd.h"

static bool ColorLine(const Settings& settings, LPNMLVCUSTOMDRAW plvcd, HashColorType type) {
  auto& entry = HASH_COLOR_SETTING_MAP[(size_t)type];
  bool was_set = false;
  if (settings.*entry.fg_enabled) {
    was_set = true;
    plvcd->clrText = settings.*entry.fg_color;
  }
  if (settings.*entry.bg_enabled) {
    was_set = true;
    plvcd->clrTextBk = settings.*entry.bg_color;
  }
  return was_set;
}

static HashColorType HashColorTypeForFile(FileHashTask* file, size_t hasher) {
  if (file->GetError() != ERROR_SUCCESS)
    return HashColorType::Error;

  const auto match = file->GetMatchState();
  if (match == FileHashTask::MatchState_Mismatch)
    return HashColorType::Mismatch;

  if (!file->IsAmbiguous() && file->MatchesAlgorithm(hasher)) {
    if (LegacyHashAlgorithm::Algorithms()[hasher].IsSecure())
      return HashColorType::Match;

    return HashColorType::Insecure;
  }
  return HashColorType::Unknown;
}

static const Exporter* GetSelectedExporter(HWND combo) {
  const auto sel = ComboBox_GetCurSel(combo);
  if (sel == CB_ERR) return nullptr;
  const auto data = ComboBox_GetItemData(combo, sel);
  if (data != CB_ERR) return reinterpret_cast<const Exporter*>(data);
  return nullptr;
}

static std::wstring ListView_GetItemTextStr(HWND hwnd, int item, int subitem) {
  const auto pbuf = std::make_unique_for_overwrite<wchar_t[]>(PATHCCH_MAX_CCH);
  pbuf[0] = 0;
  ListView_GetItemText(hwnd, item, subitem, pbuf.get(), PATHCCH_MAX_CCH);
  return pbuf.get();
}

static std::pair<FileHashTask*, size_t> TaskAlgPairFromLVIndex(HWND list_view, int index) {
  LVITEMW lvitem{
    LVIF_PARAM,
    index};
  ListView_GetItem(list_view, &lvitem);
  if (!lvitem.lParam) // TODO: handle virustotal shit better
    return {nullptr, 0};
  return FileHashTask::FromLparam(lvitem.lParam);
}

template <typename Fn>
int CALLBACK ListView_SortItemsTemplate_Helper(LPARAM lParam1, LPARAM lParam2, LPARAM lParamSort) {
  return (*(Fn*)lParamSort)((int)lParam1, (int)lParam2);
}

template <typename Fn>
void ListView_SortItemsTemplate(HWND lv, Fn fn) {
  ListView_SortItemsEx(lv, &ListView_SortItemsTemplate_Helper<Fn>, &fn);
}

MainDialog::MainDialog(HWND hwnd, void* prop_page)
    : _hwnd(hwnd)
    , _prop_page(static_cast<Coordinator*>(prop_page)) {
  _prop_page->RegisterWindow(hwnd);
}

MainDialog::~MainDialog() {
  for (const auto icon : _icons)
    if (icon) DestroyIcon(icon);
  _prop_page->Cancel(false);
  _prop_page->UnregisterWindow();
}

INT_PTR MainDialog::CustomDrawListView(LPARAM lparam, HWND list) {
  const auto lplvcd = reinterpret_cast<LPNMLVCUSTOMDRAW>(lparam);

  switch (lplvcd->nmcd.dwDrawStage) {
  case CDDS_PREPAINT: // NOLINT(bugprone-branch-clone)
    return CDRF_NOTIFYITEMDRAW;

  case CDDS_ITEMPREPAINT:
    return CDRF_NOTIFYSUBITEMDRAW;

  case CDDS_SUBITEM | CDDS_ITEMPREPAINT: //Before a subitem is drawn
  {
    INT_PTR flags = CDRF_DODEFAULT;

    switch (lplvcd->iSubItem) {
    case ColIndex_Hash: {
      const auto index = static_cast<int>(lplvcd->nmcd.dwItemSpec);
      const auto file_hash = TaskAlgPairFromLVIndex(list, index);
      if (!file_hash.first)
        break; // TODO: handle virustotal shit better
      const auto file = file_hash.first;
      const auto hasher = file_hash.second;
      const auto color_type = HashColorTypeForFile(file, hasher);

      // this is horrible
      const auto dlg = (MainDialog*)GetWindowLongPtrW(GetParent(lplvcd->nmcd.hdr.hwndFrom), GWLP_USERDATA);

      if (ColorLine(dlg->_prop_page->settings, lplvcd, color_type))
        flags |= CDRF_NEWFONT;

      if (dlg->_prop_page->settings.display_monospace.Get()) {
        SelectObject(lplvcd->nmcd.hdc, dlg->_mono_font.get());
        flags |= CDRF_NEWFONT;
      }

      break;
    }
    default:
      break;
    }

    return flags;
  }

  default:
    break;
  }
  return CDRF_DODEFAULT;
}

void MainDialog::AddItemToFileList(LPCWSTR filename, LPCWSTR algorithm, LPCWSTR hash, LPARAM lparam) {
  const auto list = _hwnd_HASH_LIST;
  LVITEMW lvitem{
    LVIF_PARAM,
    INT_MAX,
    0,
    0,
    0,
    const_cast<LPWSTR>(L"")};
  lvitem.lParam = lparam;
  const auto item = ListView_InsertItem(list, &lvitem);
  lvitem = {};
  lvitem.iSubItem = ColIndex_Filename;
  lvitem.pszText = const_cast<LPWSTR>(filename);
  SendNotifyMessageW(list, LVM_SETITEMTEXT, (WPARAM)item, (LPARAM)&lvitem);
  lvitem.iSubItem = ColIndex_Algorithm;
  lvitem.pszText = const_cast<LPWSTR>(algorithm);
  SendNotifyMessageW(list, LVM_SETITEMTEXT, (WPARAM)item, (LPARAM)&lvitem);
  lvitem.iSubItem = ColIndex_Hash;
  lvitem.pszText = const_cast<LPWSTR>(hash);
  SendNotifyMessageW(list, LVM_SETITEMTEXT, (WPARAM)item, (LPARAM)&lvitem);
}

void MainDialog::CopyText(const std::wstring& text) {
  if (const auto error = utl::SetClipboardText(_hwnd, text)) {
    MessageBoxW(_hwnd, utl::ErrorToString(error).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
  } else {
    SetTempStatus(utl::GetString(IDS_COPIED).c_str(), 1000);
  }
}

bool MainDialog::Confirm(int message) const {
  return MessageBoxW(_hwnd, utl::GetString(message).c_str(), L"OpenHashTab",
      MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES;
}

void MainDialog::ListDoubleClick(int item, int subitem) {
  if (item == -1)
    return;
  const auto list = _hwnd_HASH_LIST;
  // It's possible it will hold an error message
  const auto hash = ListView_GetItemTextStr(list, item, ColIndex_Hash);
  if (subitem == ColIndex_Hash) {
    CopyText(hash);
  } else {
    const auto name = ListView_GetItemTextStr(list, item, ColIndex_Filename);
    CopyText(hash + L" *" + name);
  }
}

void MainDialog::ListPopupMenu(POINT pt) {
  const auto list = _hwnd_HASH_LIST;

  const auto count = ListView_GetItemCount(list);
  if (!count)
    return;

  LVHITTESTINFO lvhtinfo = {pt};
  const auto item = ListView_HitTest(list, &lvhtinfo);

  MapWindowPoints(list, HWND_DESKTOP, &pt, 1);
  const auto menu = CreatePopupMenu();

#define CTLSTR(name) IDM_##name, utl::GetString(IDS_##name).c_str()

  AppendMenuW(menu, 0, CTLSTR(COPY_HASH));
  AppendMenuW(menu, 0, CTLSTR(COPY_LINE));
  AppendMenuW(menu, 0, CTLSTR(COPY_FILE));
  AppendMenuW(menu, 0, CTLSTR(COPY_PATH));
  AppendMenuW(menu, ListView_GetSelectedCount(list) ? 0 : MF_GRAYED, CTLSTR(COPY_SELECTION));
  AppendMenuW(menu, 0, CTLSTR(COPY_EVERYTHING));
  AppendMenuW(menu, 0, CTLSTR(OPEN_FOLDER));

#undef CTLSTR

  const auto selection = (int)TrackPopupMenuEx(
    menu,
    TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
    pt.x,
    pt.y,
    _hwnd,
    nullptr
  );
  DestroyMenu(menu);

  if (!selection)
    return;

  if (selection == IDM_COPY_SELECTION || selection == IDM_COPY_EVERYTHING) {
    std::wstringstream clipboard;
    for (auto i = 0; i < count; ++i) {
      if (selection == IDM_COPY_SELECTION && !ListView_GetItemState(list, i, LVIS_SELECTED)) continue;
      clipboard << ListView_GetItemTextStr(list, i, ColIndex_Filename) << L"\t"
                << ListView_GetItemTextStr(list, i, ColIndex_Algorithm) << L"\t"
                << ListView_GetItemTextStr(list, i, ColIndex_Hash) << L"\r\n";
    }
    CopyText(clipboard.str());
    return;
  }
  if (item == -1) return;
  if (selection == IDM_COPY_HASH || selection == IDM_COPY_FILE) {
    CopyText(ListView_GetItemTextStr(list, item, selection == IDM_COPY_HASH ? ColIndex_Hash : ColIndex_Filename));
  } else if (selection == IDM_COPY_LINE) {
    CopyText(ListView_GetItemTextStr(list, item, ColIndex_Filename)
             + L"\t" + ListView_GetItemTextStr(list, item, ColIndex_Algorithm)
             + L"\t" + ListView_GetItemTextStr(list, item, ColIndex_Hash));
  } else if (const auto task = TaskAlgPairFromLVIndex(list, item).first) {
    if (selection == IDM_COPY_PATH) CopyText(task->GetPath());
    if (selection == IDM_OPEN_FOLDER) {
      auto pidl = ILCreateFromPathW(task->GetPath().c_str());
      const auto result = pidl ? SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0) : E_FAIL;
      CoTaskMemFree(pidl);
      if (FAILED(result)) MessageBoxW(_hwnd, utl::ErrorToString(result).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
    }
  }
}

void MainDialog::ListSort(ColIndex col, bool desc) {
  const auto lv = _hwnd_HASH_LIST;
  if (col == ColIndex_Hash) {
    ListView_SortItemsTemplate(lv, [lv, desc](int idx1, int idx2) -> int {
      int color1 = -1;
      int color2 = -1;
      const auto pair1 = TaskAlgPairFromLVIndex(lv, idx1);
      const auto pair2 = TaskAlgPairFromLVIndex(lv, idx2);
      if (pair1.first)
        color1 = (int)HashColorTypeForFile(pair1.first, pair1.second);
      if (pair2.first)
        color2 = (int)HashColorTypeForFile(pair2.first, pair2.second);
      return (color1 < color2 ? -1 : color1 == color2 ? 0
                                                      : 1)
             * (desc ? -1 : 1);
    });
  } else {
    ListView_SortItemsTemplate(lv, [lv, col, desc](int idx1, int idx2) -> int {
      const auto str1 = ListView_GetItemTextStr(lv, idx1, col);
      const auto str2 = ListView_GetItemTextStr(lv, idx2, col);
      return str1.compare(str2) * (desc ? -1 : 1);
    });
  }
}

std::string MainDialog::GetSumfileAsString(const Exporter* exporter, bool for_clipboard) {
  std::list<FileHashTask*> files;
  for (const auto& file : _prop_page->GetFiles())
    if (!file->GetError()) {
      const auto& name = file->GetDisplayName();
      if (utl::UTF8ToWide(utl::WideToUTF8(name.c_str()).c_str()) != name) {
        MessageBoxW(_hwnd, utl::ErrorToString(ERROR_NO_UNICODE_TRANSLATION).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
        return {};
      }
      files.push_back(file.get());
    }
  auto content = exporter->GetExportString(&_prop_page->settings, for_clipboard, files);
  if (content.empty() && !files.empty())
    MessageBoxW(_hwnd, utl::ErrorToString(ERROR_INVALID_NAME).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
  return content;
}

void MainDialog::SetTempStatus(LPCWSTR status, UINT time) {
  _temporary_status = true;
  SetWindowTextW(_hwnd_STATIC_PROCESSING, status);
  SetTimer(_hwnd, k_status_update_timer_id, time, nullptr);
}

void MainDialog::UpdateDefaultStatus(bool force_reset) {
  if (force_reset)
    _temporary_status = false;

  if (!_temporary_status) {
    const auto msg = _cancelled ? IDS_CANCELLED : _finished ? IDS_DONE : IDS_PROCESSING;
    SetWindowTextW(_hwnd_STATIC_PROCESSING, utl::GetString(msg).c_str());
  }
}

INT_PTR MainDialog::DlgProc(UINT msg, WPARAM wparam, LPARAM lparam) {
  DebugMsg("DlgProc uMsg: %04X wParam: %08X lParam: %016X\n", msg, wparam, lparam);

  // clang-format off
  constexpr static wnd::MessageMatcher<MainDialog> matchers[] = {
    { &MainDialog::OnInitDialog,        WM_INITDIALOG },
    { &MainDialog::OnClose,             WM_CLOSE },
    { &MainDialog::OnNeedAdjust,        WM_WINDOWPOSCHANGING },
    { &MainDialog::OnNeedAdjust,        WM_WINDOWPOSCHANGED },
    { &MainDialog::OnAllFilesFinished,  wnd::WM_USER_ALL_FILES_FINISHED, wnd::Match_w, wnd::k_user_magic_wparam },
    { &MainDialog::OnFileProgress,      wnd::WM_USER_FILE_PROGRESS, wnd::Match_w, wnd::k_user_magic_wparam },
    { &MainDialog::OnStatusUpdateTimer, WM_TIMER,   wnd::Match_w,   k_status_update_timer_id },
    { &MainDialog::OnProgressTimer,     WM_TIMER,   wnd::Match_w,   k_progress_timer_id },
    { &MainDialog::OnHashListNotify,    WM_NOTIFY,  wnd::Match_w,   IDC_HASH_LIST },
    { &MainDialog::OnHashEditChanged,   WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_EDIT_HASH, EN_CHANGE) },
    { &MainDialog::OnClipboardClicked,  WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_CLIPBOARD, BN_CLICKED) },
    { &MainDialog::OnSettingsClicked,   WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_SETTINGS, BN_CLICKED) },
    { &MainDialog::OnExportClicked,     WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_EXPORT, BN_CLICKED) },
    { &MainDialog::OnRetryClicked,      WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_RETRY, BN_CLICKED) },
    { &MainDialog::OnCancelClicked,     WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_CANCEL, BN_CLICKED) },
    { &MainDialog::OnVTClicked,         WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_VT, BN_CLICKED) },
    { &MainDialog::OnSummaryClicked,    WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_SUMMARY, BN_CLICKED) },
    { &MainDialog::OnCompareClicked,    WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_COMPARE, BN_CLICKED) },
    { &MainDialog::OnReportClicked,     WM_COMMAND, wnd::Match_wlh, MAKELONG(IDC_BUTTON_REPORT, BN_CLICKED) },
    { &MainDialog::OnEditColor,         WM_CTLCOLOREDIT, wnd::Match_all, 0 },
  };
  // clang-format on

  INT_PTR ret = FALSE;
  if (RouteMessage(this, std::begin(matchers), std::end(matchers), msg, wparam, lparam, ret))
    return ret;

  return FALSE;
}

INT_PTR MainDialog::OnInitDialog(UINT, WPARAM, LPARAM) {
  const auto icon = LoadIconW(utl::GetInstance(), MAKEINTRESOURCEW(IDI_ICON1));
  SendMessageW(_hwnd, WM_SETICON, ICON_BIG, (LPARAM)icon);

  // Explorer owns the property page size. Give a standalone window room for SHA-256.
  if (!(GetWindowLongPtrW(_hwnd, GWL_STYLE) & WS_CHILD)) {
    MONITORINFO monitor{sizeof(monitor)};
    RECT rect{};
    if (GetWindowRect(_hwnd, &rect) && GetMonitorInfoW(MonitorFromWindow(_hwnd, MONITOR_DEFAULTTONEAREST), &monitor)) {
      const auto& area = monitor.rcWork;
      const auto width = std::min<int>(utl::GetDPIScaledPixels(_hwnd, 820), area.right - area.left);
      if (width > rect.right - rect.left) {
        const auto x = std::clamp(rect.left, area.left, area.right - width);
        SetWindowPos(_hwnd, nullptr, x, rect.top, width, rect.bottom - rect.top, SWP_NOZORDER | SWP_NOACTIVATE);
      }
    }
  }
  utl::SetFontForChildren(_hwnd, _font.get());

  const auto tips = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
      CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, _hwnd, nullptr, utl::GetInstance(), nullptr);
  if (tips) {
    for (const auto& [button, label] : {std::pair{_hwnd_BUTTON_SETTINGS, IDS_SETTINGS_TITLE},
                                        std::pair{_hwnd_BUTTON_SUMMARY, IDS_SUMMARY}}) {
      TOOLINFOW info{sizeof(info)};
      info.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
      info.hwnd = _hwnd;
      info.uId = reinterpret_cast<UINT_PTR>(button);
      auto caption = utl::GetString(label);
      SetWindowTextW(button, caption.c_str());
      info.lpszText = caption.data();
      SendMessageW(tips, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&info));
    }
  }

  _icons[0] = utl::SetIconButton(_hwnd_BUTTON_SUMMARY, IDI_ICON_SUM);
  _icons[1] = utl::SetIconButton(_hwnd_BUTTON_VT, IDI_ICON_VT);
  _icons[2] = utl::SetIconButton(_hwnd_BUTTON_SETTINGS, IDI_ICON_COG);

  utl::SetWindowTextStringFromTable(_hwnd_STATIC_CHECK_AGAINST, IDS_CHECK_AGAINST);
  utl::SetWindowTextStringFromTable(_hwnd_STATIC_EXPORT_TO, IDS_EXPORT_TO);
  utl::SetWindowTextStringFromTable(_hwnd_BUTTON_EXPORT, IDS_EXPORT_BTN);
  utl::SetWindowTextStringFromTable(_hwnd_STATIC_PROCESSING, IDS_PROCESSING);
  utl::SetWindowTextStringFromTable(_hwnd_BUTTON_CLIPBOARD, IDS_CLIPBOARD);
  utl::SetWindowTextStringFromTable(_hwnd_BUTTON_CANCEL, IDS_CANCEL);
  utl::SetWindowTextStringFromTable(GetDlgItem(_hwnd, IDC_BUTTON_COMPARE), IDS_COMPARE);
  utl::SetWindowTextStringFromTable(GetDlgItem(_hwnd, IDC_BUTTON_REPORT), IDS_REPORT);

  SendMessageW(_hwnd_HASH_LIST, LVM_SETTEXTBKCOLOR, 0, CLR_NONE);
  SendMessageW(_hwnd_HASH_LIST, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT);

  auto algorithm_width = ListView_GetStringWidth(_hwnd_HASH_LIST, utl::GetString(IDS_ALGORITHM).c_str());
  for (const auto& algorithm : LegacyHashAlgorithm::Algorithms()) {
    const auto name = utl::UTF8ToWide(algorithm.GetName());
    algorithm_width = std::max(algorithm_width, ListView_GetStringWidth(_hwnd_HASH_LIST, name.c_str()));
  }
  // List-view text needs padding in addition to its measured glyph width.
  algorithm_width += utl::GetDPIScaledPixels(_hwnd, 16);

  // we put the string table ID in the text length field, to fix it up later
  LVCOLUMN cols[] =
    {
      {LVCF_FMT | LVCF_WIDTH | LVCF_TEXT, LVCFMT_LEFT, utl::GetDPIScaledPixels(_hwnd,  140), nullptr,  IDS_FILENAME},
      {LVCF_FMT | LVCF_WIDTH | LVCF_TEXT, LVCFMT_LEFT, algorithm_width,                    nullptr, IDS_ALGORITHM},
      {LVCF_FMT | LVCF_WIDTH | LVCF_TEXT, LVCFMT_LEFT, utl::GetDPIScaledPixels(_hwnd, 1100), nullptr,      IDS_HASH},
  };

  for (auto i = 0u; i < std::size(cols); ++i) {
    auto& col = cols[i];
    const auto wstr = utl::GetString(col.cchTextMax);
    col.pszText = const_cast<LPWSTR>(wstr.c_str());
    ListView_InsertColumn(_hwnd_HASH_LIST, i, &cols[i]);
  }

  SendMessageW(_hwnd_PROGRESS, PBM_SETRANGE32, 0, Coordinator::k_progress_resolution);

  if (_prop_page->settings.clipboard_autoenable) {
    const auto clip = utl::GetClipboardText(_hwnd);
    // just ignore stupid long clibpoard contents
    if (clip.size() < std::numeric_limits<short>::max()) {
      const auto hash_size = utl::FindHashInString(std::wstring_view{clip}).size();
      auto existing = 0u;
      auto enabled = 0u;
      for (const auto& algo : LegacyHashAlgorithm::Algorithms())
        if (algo.GetSize() == hash_size) {
          ++existing;
          enabled += _prop_page->settings.algorithms[algo.Idx()] ? 1 : 0;
        }
      if (existing != 0 && (!_prop_page->settings.clipboard_autoenable_if_none || enabled == 0)) {
        if (_prop_page->settings.clipboard_autoenable_exclusive)
          for (auto& setting : _prop_page->settings.algorithms)
            setting.SetNoSave(false);
        for (const auto& algo : LegacyHashAlgorithm::Algorithms())
          if (algo.GetSize() == hash_size)
            _prop_page->settings.algorithms[algo.Idx()].SetNoSave(true);
      }
    }
  }

  // !!! enabled algorithms MAY BE CHANGED by this call, if a sumfile is not in a enabled format according to extension
  utl::SetWindowTextStringFromTable(GetDlgItem(_hwnd, IDC_BUTTON_RETRY), IDS_RETRY);
  Start(false);
  return FALSE;
}

void MainDialog::Start(bool retry) {
  if (!retry) _prop_page->AddFiles();
  _awaiting_algorithms = !_prop_page->settings.HasAlgorithms();
  if (_awaiting_algorithms) {
    SetDlgItemTextW(_hwnd, IDC_PROGRESS_DETAILS, utl::GetString(IDS_NO_ALGORITHMS).c_str());
    SetWindowTextW(_hwnd_STATIC_PROCESSING, L"");
    ShowWindow(_hwnd_PROGRESS, SW_HIDE);
    ShowWindow(_hwnd_BUTTON_CANCEL, SW_HIDE);
    Button_Enable(_hwnd_BUTTON_SETTINGS, true);
    return;
  }
  _count_match = _count_mismatch = _count_error = _count_unknown = 0;
  _cancelled = _finished = false;
  ListView_DeleteAllItems(_hwnd_HASH_LIST);
  UpdateDefaultStatus(true);
  for (const int id : {IDC_BUTTON_COMPARE, IDC_BUTTON_REPORT, IDC_BUTTON_SETTINGS, IDC_BUTTON_EXPORT,
       IDC_BUTTON_CLIPBOARD, IDC_BUTTON_SUMMARY, IDC_BUTTON_VT, IDC_BUTTON_RETRY, IDC_EDIT_HASH})
    EnableWindow(GetDlgItem(_hwnd, id), FALSE);
  ShowWindow(GetDlgItem(_hwnd, IDC_BUTTON_RETRY), SW_HIDE);
  ShowWindow(_hwnd_PROGRESS, SW_SHOW);
  SendMessageW(_hwnd_PROGRESS, PBM_SETPOS, 0, 0);
  ShowWindow(_hwnd_BUTTON_CANCEL, SW_SHOW);
  Button_Enable(_hwnd_BUTTON_CANCEL, true);
  ComboBox_ResetContent(_hwnd_COMBO_EXPORT);
  for (const auto& exporter : Exporter::k_exporters)
    if (exporter->IsEnabled(&_prop_page->settings))
    {
      const auto index = ComboBox_AddString(_hwnd_COMBO_EXPORT, utl::UTF8ToWide(exporter->GetName()).c_str());
      if (index >= 0) ComboBox_SetItemData(_hwnd_COMBO_EXPORT, index, reinterpret_cast<LPARAM>(exporter));
    }

  ComboBox_SetCurSel(_hwnd_COMBO_EXPORT, 0);

  if (_prop_page->IsSumfile())
    utl::SetWindowTextStringFromTable(_hwnd_STATIC_SUMFILE, IDS_SUMFILE);

  if (_prop_page->GetFiles().size() == 1)
    ListView_SetColumnWidth(_hwnd_HASH_LIST, ColIndex_Filename, 0);

  _started = GetTickCount64();
  SetTimer(_hwnd, k_progress_timer_id, 500, nullptr);
  if (retry) _prop_page->RetryErrors();
  else _prop_page->ProcessFiles();
  OnProgressTimer(0, 0, 0);
}

INT_PTR MainDialog::OnRetryClicked(UINT, WPARAM, LPARAM) {
  if (_finished && _count_error) Start(true);
  return TRUE;
}

void MainDialog::FileFinished(FileHashTask* file) {
  if (const auto error = file->GetError(); error == ERROR_SUCCESS) {
    switch (file->GetMatchState()) {
    case FileHashTask::MatchState_None:
      ++_count_unknown;
      break;
    case FileHashTask::MatchState_Mismatch:
      ++_count_mismatch;
      break;
    default:
      ++_count_match;
      break;
    }

    const auto& results = file->GetHashResult();

    for (auto i = 0u; i < LegacyHashAlgorithm::k_count; ++i) {
      auto& result = results[i];
      if (!result.empty()) {
        wchar_t hash_str[LegacyHashAlgorithm::k_max_size * 2 + 1];
        utl::HashBytesToString(hash_str, result, _prop_page->settings.display_uppercase);
        const auto tname = utl::UTF8ToWide(LegacyHashAlgorithm::Algorithms()[i].GetName());
        AddItemToFileList(file->GetDisplayName().c_str(), tname.c_str(), hash_str, file->ToLparam(i));
      }
    }
  } else {
    ++_count_error;
    AddItemToFileList(
      file->GetDisplayName().c_str(),
      utl::GetString(IDS_ERROR).c_str(),
      (error == ERROR_FILE_INVALID || error == ERROR_HANDLE_EOF ?
          utl::GetString(IDS_FILE_CHANGED) : utl::ErrorToString(error)).c_str(),
      file->ToLparam(0)
    );
  }
}

INT_PTR MainDialog::OnAllFilesFinished(UINT, WPARAM, LPARAM) {
  std::vector<FileHashTask*> sorted;
  sorted.reserve(_prop_page->GetFiles().size());
  for (const auto& file : _prop_page->GetFiles()) sorted.push_back(file.get());
  std::sort(sorted.begin(), sorted.end(), [](const auto a, const auto b) {
    return a->GetDisplayName() < b->GetDisplayName();
  });
  SendMessageW(_hwnd_HASH_LIST, WM_SETREDRAW, FALSE, 0);
  for (const auto file : sorted) FileFinished(file);
  SendMessageW(_hwnd_HASH_LIST, WM_SETREDRAW, TRUE, 0);
  InvalidateRect(_hwnd_HASH_LIST, nullptr, TRUE);

  _finished = true;
  KillTimer(_hwnd, k_progress_timer_id);
  OnProgressTimer(0, 0, 0);

  // We only enable settings button after processing is done because changing enabled algorithms could result
  // in much more problems
  Button_Enable(_hwnd_BUTTON_SETTINGS, true);
  const bool any = _count_match || _count_mismatch || _count_unknown;
  Button_Enable(_hwnd_BUTTON_EXPORT, any);
  Button_Enable(_hwnd_BUTTON_CLIPBOARD, any && !_count_error && !_cancelled);
  EnableWindow(GetDlgItem(_hwnd, IDC_BUTTON_COMPARE), TRUE);
  EnableWindow(GetDlgItem(_hwnd, IDC_BUTTON_REPORT), TRUE);

  if (detail::GetMachineSettingDWORD("ForceDisableVT", 0) == 0)
    Button_Enable(_hwnd_BUTTON_VT, true);

  Button_Enable(_hwnd_BUTTON_SUMMARY, true);

  Edit_Enable(_hwnd_EDIT_HASH, true);

  ShowWindow(_hwnd_PROGRESS, 0);
  ShowWindow(_hwnd_BUTTON_CANCEL, 0);
  const auto retry = GetDlgItem(_hwnd, IDC_BUTTON_RETRY);
  EnableWindow(retry, _count_error != 0);
  ShowWindow(retry, _count_error ? SW_SHOW : SW_HIDE);

  UpdateDefaultStatus();

  // Clipboard detection may choose algorithms, but only explicit input is a reference.
  OnHashEditChanged(0, 0, 0);
  _last_sort_col = ColIndex_Filename;
  _last_sort_asc = true;

  return FALSE;
}

INT_PTR MainDialog::OnFileProgress(UINT, WPARAM, LPARAM lparam) {
  SendMessageW(_hwnd_PROGRESS, PBM_SETPOS, (WPARAM)lparam, 0);
  return FALSE;
}

INT_PTR MainDialog::OnStatusUpdateTimer(UINT, WPARAM, LPARAM) {
  KillTimer(_hwnd, k_status_update_timer_id);
  UpdateDefaultStatus(true);
  return FALSE;
}

INT_PTR MainDialog::OnProgressTimer(UINT, WPARAM, LPARAM) {
  const auto complete = _prop_page->GetCompletedCount();
  auto text = std::to_wstring(complete) + L"/" + std::to_wstring(_prop_page->GetFiles().size()) + L"  " +
      ProgressText(_prop_page->GetProgress(), GetTickCount64() - _started, _finished || _cancelled);
  if (_finished && _count_error)
    text = utl::GetString(IDS_ERROR_GROUP) + L" " + std::to_wstring(_count_error) + L"  " + text;
  SetWindowTextW(GetDlgItem(_hwnd, IDC_PROGRESS_DETAILS), text.c_str());
  return FALSE;
}

INT_PTR MainDialog::OnHashListNotify(UINT, WPARAM, LPARAM lparam) {
  const auto phdr = reinterpret_cast<LPNMHDR>(lparam);
  switch (phdr->code) {
  case NM_CUSTOMDRAW:
    SetWindowLongPtrW(_hwnd, DWLP_MSGRESULT, CustomDrawListView(lparam, _hwnd_HASH_LIST));
    return TRUE;

  case NM_DBLCLK: {
    const auto lpnmia = reinterpret_cast<LPNMITEMACTIVATE>(lparam);
    LVHITTESTINFO lvhtinfo = {lpnmia->ptAction};
    ListView_SubItemHitTest(_hwnd_HASH_LIST, &lvhtinfo);
    ListDoubleClick(lvhtinfo.iItem, lvhtinfo.iSubItem);
    break;
  }

  case LVN_KEYDOWN: {
    const auto key = reinterpret_cast<NMLVKEYDOWN*>(lparam)->wVKey;
    if (key == 'C' && (GetKeyState(VK_CONTROL) & 0x8000)) {
      std::wstring lines;
      for (int i = -1; (i = ListView_GetNextItem(_hwnd_HASH_LIST, i, LVNI_SELECTED)) != -1;) {
        lines += ListView_GetItemTextStr(_hwnd_HASH_LIST, i, ColIndex_Hash) + L"\r\n";
      }
      if (!lines.empty()) {
        lines.resize(lines.size() - 2);
        CopyText(lines);
      }
    }
    break;
  }

  case NM_RCLICK:
    ListPopupMenu(reinterpret_cast<LPNMITEMACTIVATE>(lparam)->ptAction);
    break;

  case LVN_COLUMNCLICK: {
    const auto plv = (LPNMLISTVIEW)lparam;
    const auto col = (ColIndex)plv->iSubItem;
    if (_last_sort_col != col)
      _last_sort_asc = false; // when sorting by new column, always start with ascending
    _last_sort_col = col;
    _last_sort_asc ^= 1;
    ListSort(col, _last_sort_asc);
    break;
  }

  default:
    break;
  }
  return FALSE;
}

INT_PTR MainDialog::OnExportClicked(UINT, WPARAM, LPARAM) {
  const auto exporter = GetSelectedExporter(_hwnd_COMBO_EXPORT);
  if (_finished && exporter && (_count_match || _count_mismatch || _count_unknown)) {
    const bool partial = _cancelled || _count_error;
    if (partial && !Confirm(IDS_PARTIAL)) return TRUE;
    const auto ext = utl::UTF8ToWide(exporter->GetExtension());
    const auto path_and_basename = _prop_page->GetSumfileDefaultSavePathAndBaseName();
    const auto name = path_and_basename.second + (partial ? L".partial." : L".") + ext;
    const auto is_shift = !partial && !!HIBYTE(GetKeyState(VK_SHIFT));
    const auto sumfile_path = is_shift
                                ? path_and_basename.first + name
                                : utl::SaveDialog(_hwnd, path_and_basename.first.c_str(), name.c_str(), !partial);
    if (!sumfile_path.empty()) {
      const auto parent = sumfile_path.substr(0, sumfile_path.find_last_of(L"\\/") + 1);
      if (!is_shift && _wcsicmp(utl::MakePathLongCompatible(parent).c_str(), path_and_basename.first.c_str()) != 0 &&
          !Confirm(IDS_OTHER_FOLDER)) return TRUE;
      const auto destination = utl::MakePathLongCompatible(sumfile_path);
      const bool exists = GetFileAttributesW(destination.c_str()) != INVALID_FILE_ATTRIBUTES;
      for (const auto& file : _prop_page->GetFiles()) {
        const auto source = utl::MakePathLongCompatible(file->GetPath());
        std::error_code ec;
        if (!_wcsicmp(source.c_str(), destination.c_str()) ||
            (exists && std::filesystem::equivalent(source, destination, ec))) {
          MessageBoxW(_hwnd, utl::ErrorToString(ERROR_ALREADY_EXISTS).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
          return TRUE;
        }
      }
      const auto content = GetSumfileAsString(exporter, false);
      if (content.empty()) return TRUE;
      const auto err = utl::SaveMemoryAsFile(sumfile_path.c_str(), content.c_str(), content.size(), nullptr, !partial);
      if (err != ERROR_SUCCESS)
        MessageBoxW(_hwnd, utl::ErrorToString(err).c_str(), utl::GetString(IDS_ERROR).c_str(), MB_ICONERROR);
    }
  }

  return FALSE;
}

INT_PTR MainDialog::OnCancelClicked(UINT, WPARAM, LPARAM) {
  _cancelled = true;
  Button_Enable(_hwnd_BUTTON_CANCEL, false);
  _prop_page->Cancel(false);

  return FALSE;
}

INT_PTR MainDialog::OnVTClicked(UINT, WPARAM, LPARAM) {
  if (vt::CheckForToS(&_prop_page->settings, _hwnd)) {
    const int algos[] = {
      LegacyHashAlgorithm::IdxByName("SHA-256"),
      LegacyHashAlgorithm::IdxByName("SHA-1"),
      LegacyHashAlgorithm::IdxByName("MD5")};
    const auto algo = std::find_if(std::begin(algos), std::end(algos), [&](const int& v) {
      return _prop_page->settings.algorithms[v];
    });
    if (algo == std::end(algos)) {
      MessageBoxW(
        _hwnd,
        utl::GetString(IDS_VT_NO_COMPATIBLE).c_str(),
        utl::GetString(IDS_ERROR).c_str(),
        MB_ICONERROR | MB_OK
      );
    } else {
      std::list<FileHashTask*> l;
      for (const auto& f : _prop_page->GetFiles())
        if (!f->GetError())
          l.push_back(f.get());
      try {
        const auto result = vt::Query(l, *algo);
        for (const auto& r : result)
          AddItemToFileList(
            r.file->GetDisplayName().c_str(),
            r.found ? utl::FormatString(L"VT (%d/%d)", r.positives, r.total).c_str() : L"VT",
            r.found ? utl::UTF8ToWide(r.permalink.c_str()).c_str() : utl::GetString(IDS_VT_NOT_FOUND).c_str(),
            (LPARAM)0
          );
        Button_Enable(_hwnd_BUTTON_VT, false);
      } catch (const std::runtime_error& e) {
        MessageBoxW(
          _hwnd,
          utl::UTF8ToWide(e.what()).c_str(),
          L"Runtime error",
          MB_ICONERROR | MB_OK
        );
      }
    }
  }

  return FALSE;
}

INT_PTR MainDialog::OnSummaryClicked(UINT, WPARAM, LPARAM) {
  wchar_t msg[512];
  swprintf_s(
    msg,
    L"%s: %u\r\n%s: %u\r\n%s: %u\r\n%s: %u",
    utl::GetString(IDS_MATCH_GROUP).c_str(),
    _count_match,
    utl::GetString(IDS_MISMATCH_GROUP).c_str(),
    _count_mismatch,
    utl::GetString(IDS_UNKNOWN_GROUP).c_str(),
    _count_unknown,
    utl::GetString(IDS_ERROR_GROUP).c_str(),
    _count_error
  );
  MessageBoxW(_hwnd, msg, utl::GetString(IDS_SUMMARY).c_str(), MB_OK);
  return TRUE;
}

INT_PTR MainDialog::OnCompareClicked(UINT, WPARAM, LPARAM) {
  DialogBoxParamW(utl::GetInstance(), MAKEINTRESOURCEW(IDD_COMPARE), _hwnd, &wnd::DlgProcClassBinder<CompareDialog>, 0);
  return TRUE;
}

INT_PTR MainDialog::OnReportClicked(UINT, WPARAM, LPARAM) {
  if (!_finished) return FALSE;
  const auto menu = CreatePopupMenu();
  if (!menu) return FALSE;
  AppendMenuW(menu, MF_STRING, 1, utl::GetString(IDS_REPORT_JSON).c_str());
  AppendMenuW(menu, MF_STRING, 2, utl::GetString(IDS_REPORT_CSV).c_str());
  RECT rectangle{};
  GetWindowRect(GetDlgItem(_hwnd, IDC_BUTTON_REPORT), &rectangle);
  const auto choice = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, rectangle.left, rectangle.bottom, 0, _hwnd, nullptr);
  DestroyMenu(menu);
  if (choice == 1 || choice == 2) {
    const auto text = utl::GetWindowTextString(_hwnd_EDIT_HASH);
    const auto expected = _prop_page->settings.checkagainst_strict ?
        utl::HashStringToBytes(std::wstring_view(text)) : utl::FindHashInString(std::wstring_view(text));
    const bool use_input = !expected.empty() && !_prop_page->IsSumfile() && Confirm(IDS_REPORT_SOURCE);
    SaveReport(_hwnd, VerificationReport(*_prop_page, use_input ? expected : std::vector<uint8_t>{}), choice == 1 ? oht::ReportFormat::Json : oht::ReportFormat::Csv);
  }
  return TRUE;
}

INT_PTR MainDialog::OnClose(UINT, WPARAM, LPARAM) {
  // we should never ever receive WM_CLOSE when running as a property sheet, so DestroyWindow is safe here
  DestroyWindow(_hwnd);

  return FALSE;
}

INT_PTR MainDialog::OnNeedAdjust(UINT, WPARAM, LPARAM) {
  _adapter.Adjust();

  return FALSE;
}

INT_PTR MainDialog::OnHashEditChanged(UINT, WPARAM, LPARAM) {
  const auto edit_str = utl::GetWindowTextString(_hwnd_EDIT_HASH);
  const auto find_hash =
    _prop_page->settings.checkagainst_strict
      ? utl::HashStringToBytes(std::wstring_view{edit_str})
      : utl::FindHashInString(std::wstring_view{edit_str});
  if (!find_hash.empty() && _prop_page->settings.checkagainst_autoformat && !_inhibit_reformat) {
    _inhibit_reformat = true;
    wchar_t hash_str[LegacyHashAlgorithm::k_max_size * 2 + 1];
    utl::HashBytesToString(hash_str, find_hash, _prop_page->settings.display_uppercase);
    SetWindowTextW(_hwnd_EDIT_HASH, hash_str);
    _inhibit_reformat = false;
  }
  HashColorType color = HashColorType::Unknown;
  std::wstring text{};
  if (!find_hash.empty()) {
    color = HashColorType::Mismatch;
    text = utl::GetString(IDS_NOMATCH);
    bool found = false;
    for (const auto& file : _prop_page->GetFiles()) {
      const auto& result = file->GetHashResult();
      for (auto i = 0; i < LegacyHashAlgorithm::k_count; ++i) {
        if (!result[i].empty() && result[i] == find_hash) {
          found = true;
          if (LegacyHashAlgorithm::Algorithms()[i].IsSecure())
            color = HashColorType::Match;
          else
            color = HashColorType::Insecure;
          const auto algorithm_name = utl::UTF8ToWide(LegacyHashAlgorithm::Algorithms()[i].GetName());
          text = algorithm_name + L" / " + file->GetDisplayName();
          break;
        }
      }
      if (found)
        break;
    }
  }

  if (edit_str.empty() && _finished) {
    for (const auto& file : _prop_page->GetFiles()) {
      if (file->IsAmbiguous()) {
        text = utl::GetString(IDS_AMBIGUOUS);
        break;
      }
    }
  }
  SetWindowTextW(_hwnd_STATIC_CHECK_RESULT, text.c_str());
  _check_against_color = color;
  //RedrawWindow(_hwnd_EDIT_HASH, nullptr, nullptr, 0);
  InvalidateRect(_hwnd_EDIT_HASH, nullptr, FALSE);

  return FALSE;
}

INT_PTR MainDialog::OnEditColor(UINT, WPARAM wparam, LPARAM lparam) {
  const auto dc = (HDC)wparam;
  const auto wnd = (HWND)lparam;
  if (wnd == _hwnd_EDIT_HASH) {
    const auto& color = HASH_COLOR_SETTING_MAP[(size_t)_check_against_color];
    const auto bg_enabled = (_prop_page->settings.*(color.bg_enabled)).Get();
    const auto bg_color = (_prop_page->settings.*(color.bg_color)).Get();
    const auto fg_enabled = (_prop_page->settings.*(color.fg_enabled)).Get();
    const auto fg_color = (_prop_page->settings.*(color.fg_color)).Get();

    SetBkMode(dc, TRANSPARENT);
    auto bg_brush = GetStockBrush(DC_BRUSH);
    if (bg_enabled) {
      bg_brush = CreateSolidBrush(bg_color);
      _check_against_brush.reset(bg_brush);
    }

    if (fg_enabled)
      SetTextColor(dc, fg_color);

    return (INT_PTR)bg_brush;
  }

  return FALSE;
}

INT_PTR MainDialog::OnClipboardClicked(UINT, WPARAM, LPARAM) {
  const auto exporter = GetSelectedExporter(_hwnd_COMBO_EXPORT);
  if (_finished && !_count_error && !_cancelled && !_prop_page->GetFiles().empty() && exporter) {
    const auto str = GetSumfileAsString(exporter, true);
    if (!str.empty()) CopyText(utl::UTF8ToWide(str.c_str()));
  }

  return FALSE;
}

INT_PTR MainDialog::OnSettingsClicked(UINT, WPARAM, LPARAM) {
  Settings saved;
  DialogBoxParamW(
    ATL::_AtlBaseModule.GetResourceInstance(),
    MAKEINTRESOURCEW(IDD_SETTINGS),
    _hwnd,
    &wnd::DlgProcClassBinder<SettingsDialog>,
    reinterpret_cast<LPARAM>(&saved)
  );
  // A completed operation and its retries keep their actual algorithm set.
  if (!_awaiting_algorithms)
    std::copy(std::begin(_prop_page->settings.algorithms), std::end(_prop_page->settings.algorithms), saved.algorithms);
  _prop_page->settings = saved;
  if (_awaiting_algorithms && saved.HasAlgorithms()) Start(false);
  else if (_finished) {
    OnHashEditChanged(0, 0, 0);
    InvalidateRect(_hwnd_HASH_LIST, nullptr, TRUE);
  }

  return FALSE;
}
