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

#include "https.h"
#include "json.h"
#include <charconv>

utl::Version utl::GetLatestVersion() {
  HTTPRequest r{};
  r.user_agent = L"OpenHashTab_Update_Checker";
  r.server_name = L"api.github.com";
  r.method = L"GET";
  r.uri = L"/repos/axiomshiftbit/OpenHashTab/releases/latest";
  r.headers = L"Content-Type: application/json\r\nAccept: application/vnd.github.v3+json\r\n";

  const auto reply = DoHTTPS(r);

  if (reply.error_code)
    throw std::runtime_error(FormatString(
      "Error %08X at %d: %s",
      reply.error_code,
      reply.error_location,
      WideToUTF8(ErrorToString(reply.error_code).c_str()).c_str()
    ));

  if (reply.http_code == 404)
    return {CI_VERSION_MAJOR, CI_VERSION_MINOR, CI_VERSION_PATCH}; // No published release yet.

  if (reply.http_code != 200)
    throw std::runtime_error(FormatString(
      "HTTP Status %d received. Server says: %s",
      reply.http_code,
      reply.body.c_str()
    ));


  json_parser parser{reply.body.c_str()};
  const auto j_root = parser.root();

  if (!j_root)
    throw std::runtime_error(FormatString(
      "JSON parse error. Body: %s",
      reply.body.c_str()
    ));

  const json_t* j_name;

  if (json_getType(j_root) != JSON_OBJ || !((j_name = json_getProperty(j_root, "tag_name"))) || json_getType(j_name) != JSON_TEXT)
    throw std::runtime_error(FormatString(
      "Malformed reply. Body: %s",
      reply.body.c_str()
    ));

  const auto ver = json_getValue(j_name);
  Version v{};
  const char* cursor = ver;
  const auto end = ver + strlen(ver);
  const auto component = [&](char prefix, uint16_t& value) {
    if (cursor == end || *cursor++ != prefix) return false;
    const auto result = std::from_chars(cursor, end, value);
    cursor = result.ptr;
    return result.ec == std::errc{};
  };
  if (!component('v', v.major) || !component('.', v.minor) || !component('.', v.patch) || cursor != end)
    throw std::runtime_error(FormatString(
      "Malformed version number: %s",
      ver
    ));

  return v;
}
