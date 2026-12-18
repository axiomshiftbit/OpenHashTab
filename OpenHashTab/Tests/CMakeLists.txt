# SPDX-License-Identifier: GPL-3.0-or-later
set(APP "${CMAKE_CURRENT_SOURCE_DIR}/../OpenHashTab")
add_executable(CoreTests ../../tests/CoreTests.cpp ../../tests/DialogTemplates.rc
    ${APP}/base64.cpp ${APP}/utl.cpp ${APP}/SumFileParser.cpp ${APP}/path.cpp
    ${APP}/Settings.cpp ${APP}/Coordinator.cpp ${APP}/FileHashTask.cpp
    ${APP}/Queues.cpp ${APP}/Exporter.cpp ${APP}/virustotal.cpp ${APP}/updatecheck.cpp
    ${APP}/Report.cpp ${APP}/ReportUI.cpp ${APP}/ProgressText.cpp)
target_include_directories(CoreTests PRIVATE ${APP})
target_precompile_headers(CoreTests PRIVATE ${APP}/stdafx.h)
if(CMAKE_DISABLE_PRECOMPILE_HEADERS)
    target_compile_options(CoreTests PRIVATE "/FI${APP}/stdafx.h")
endif()
target_compile_definitions(CoreTests PRIVATE OHT_IO_TESTS UNICODE _UNICODE "CI_VERSION=\"${CI_VERSION}\""
    CI_VERSION_MAJOR=${CI_VERSION_MAJOR} CI_VERSION_MINOR=${CI_VERSION_MINOR} CI_VERSION_PATCH=${CI_VERSION_PATCH})
target_compile_options(CoreTests PRIVATE /EHsc)
target_link_libraries(CoreTests PRIVATE LegacyAlgorithms AlgorithmsDlls ctre tiny-json
    ntdll pathcch winhttp comctl32 shlwapi comdlg32 shell32 ole32 uuid)
add_executable(EncodingTests ../../tests/EncodingTests.cpp ${APP}/base64.cpp ../../Algorithms/crc64/crc64.cpp)
target_include_directories(EncodingTests PRIVATE ${APP} ../../Algorithms/crc64)
target_compile_options(EncodingTests PRIVATE /EHsc)
add_test(NAME core COMMAND CoreTests)
add_test(NAME encoding COMMAND EncodingTests)
add_executable(ReportTests ../../tests/ReportTests.cpp ${APP}/Report.cpp)
target_include_directories(ReportTests PRIVATE ${APP})
target_compile_options(ReportTests PRIVATE /EHsc)
add_test(NAME reports COMMAND ReportTests)
add_executable(BatchTests ../../tests/BatchTests.cpp ${APP}/BatchOperations.cpp ${APP}/Report.cpp
    ${APP}/SumFileParser.cpp ${APP}/utl.cpp ${APP}/base64.cpp ${APP}/Settings.cpp)
target_include_directories(BatchTests PRIVATE ${APP})
target_precompile_headers(BatchTests PRIVATE ${APP}/stdafx.h)
if(CMAKE_DISABLE_PRECOMPILE_HEADERS)
    target_compile_options(BatchTests PRIVATE "/FI${APP}/stdafx.h")
endif()
target_compile_definitions(BatchTests PRIVATE UNICODE _UNICODE)
target_compile_options(BatchTests PRIVATE /EHsc)
target_link_libraries(BatchTests PRIVATE LegacyAlgorithms AlgorithmsDlls ctre ntdll pathcch comctl32 shlwapi comdlg32 shell32 ole32 uuid)
add_custom_command(TARGET BatchTests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_RUNTIME_DLLS:BatchTests> $<TARGET_FILE_DIR:BatchTests>
    COMMAND_EXPAND_LISTS)
add_test(NAME batch COMMAND BatchTests)
set_tests_properties(batch PROPERTIES TIMEOUT 120)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME cli COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../../tests/CliTests.py --exe $<TARGET_FILE:OpenHashTabCLI>)
set_tests_properties(cli PROPERTIES TIMEOUT 180)
set_tests_properties(core PROPERTIES TIMEOUT 300)
set_tests_properties(encoding PROPERTIES TIMEOUT 180)
add_custom_command(TARGET CoreTests POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_RUNTIME_DLLS:CoreTests> $<TARGET_FILE_DIR:CoreTests>
    COMMAND_EXPAND_LISTS)
add_executable(ShellTests ../../tests/ShellTests.cpp)
target_include_directories(ShellTests PRIVATE ../../Algorithms)
target_compile_definitions(ShellTests PRIVATE UNICODE _UNICODE)
target_link_libraries(ShellTests PRIVATE ole32 shell32 comctl32 uuid urlmon)
add_test(NAME load-extension COMMAND ShellTests --load-only $<TARGET_FILE:OpenHashTab>)
add_test(NAME module-lock COMMAND ShellTests --module-lock $<TARGET_FILE:OpenHashTab>)
set_tests_properties(module-lock PROPERTIES TIMEOUT 30)
set_tests_properties(load-extension PROPERTIES TIMEOUT 30)
add_test(NAME windows-control COMMAND ShellTests --windows-control)
set_tests_properties(windows-control PROPERTIES TIMEOUT 30)

set_target_properties(CoreTests EncodingTests ShellTests ReportTests BatchTests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/Tests")
add_subdirectory(../../tests/portable "${CMAKE_BINARY_DIR}/PortableTests")
