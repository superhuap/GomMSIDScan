cmake_minimum_required(VERSION 3.16)

project(er2_gom_msid_scan_dll LANGUAGES CXX)

if(POLICY CMP0091)
  cmake_policy(SET CMP0091 NEW)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
  message(WARNING
    "This project targets Windows x64 (Unity 2020-2023). "
    "Configure with a Windows/MSVC or MinGW-w64 toolchain to build.")
endif()

set(ER2SCAN_DEFINITIONS
  WIN32_LEAN_AND_MEAN
  NOMINMAX
  UNICODE
  _UNICODE
  _CRT_SECURE_NO_WARNINGS)

add_library(Er2GomMsidScan SHARED
  src/GomMsidScanDll.cpp
  src/ScanCore.cpp
  src/ScanCore.h)

target_include_directories(Er2GomMsidScan PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_definitions(Er2GomMsidScan PRIVATE ${ER2SCAN_DEFINITIONS})

if(MSVC)
  target_compile_options(Er2GomMsidScan PRIVATE /W4 /utf-8 /EHsc)
  set_property(TARGET Er2GomMsidScan PROPERTY
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  target_compile_options(Er2GomMsidScan PRIVATE -Wall -Wextra)
  target_link_options(Er2GomMsidScan PRIVATE -static -static-libgcc -static-libstdc++)
endif()

set_target_properties(Er2GomMsidScan PROPERTIES
  OUTPUT_NAME "Er2GomMsidScan"
  PREFIX ""
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
  RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/bin"
  RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin"
  RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}/bin"
  RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}/bin"
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
  LIBRARY_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/bin"
  LIBRARY_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin"
  LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}/bin"
  LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}/bin")
