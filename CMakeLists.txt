cmake_minimum_required(VERSION 3.20)

project(
    wch_ble_analyzer_pro
    VERSION 1.0.0
    DESCRIPTION "Cross-platform capture tool for the WCH BLE Analyzer Pro"
    LANGUAGES C
)

include(CTest)
include(GNUInstallDirs)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Homebrew's pkg-config file contains a versioned Cellar path. Prefer the
# stable opt symlink so an ordinary `brew upgrade libusb` does not invalidate
# an existing CMake build directory.
if(APPLE)
    foreach(WCH_HOMEBREW_LIBUSB_PREFIX
            "/opt/homebrew/opt/libusb"
            "/usr/local/opt/libusb")
        if(EXISTS "${WCH_HOMEBREW_LIBUSB_PREFIX}/include/libusb-1.0/libusb.h"
                AND EXISTS "${WCH_HOMEBREW_LIBUSB_PREFIX}/lib/libusb-1.0.dylib")
            add_library(wch_libusb INTERFACE IMPORTED)
            set_target_properties(wch_libusb PROPERTIES
                INTERFACE_INCLUDE_DIRECTORIES
                    "${WCH_HOMEBREW_LIBUSB_PREFIX}/include/libusb-1.0"
                INTERFACE_LINK_LIBRARIES
                    "${WCH_HOMEBREW_LIBUSB_PREFIX}/lib/libusb-1.0.dylib"
            )
            set(WCH_LIBUSB_TARGET wch_libusb)
            break()
        endif()
    endforeach()
endif()

if(NOT WCH_LIBUSB_TARGET)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(LIBUSB QUIET IMPORTED_TARGET libusb-1.0)
    endif()

    if(TARGET PkgConfig::LIBUSB)
        set(WCH_LIBUSB_TARGET PkgConfig::LIBUSB)
    else()
        find_package(unofficial-libusb CONFIG QUIET)
        if(TARGET unofficial-libusb::libusb)
            set(WCH_LIBUSB_TARGET unofficial-libusb::libusb)
        endif()
    endif()
endif()

if(NOT WCH_LIBUSB_TARGET)
    find_path(WCH_LIBUSB_INCLUDE_DIR
        NAMES libusb.h
        PATH_SUFFIXES libusb-1.0
    )
    find_library(WCH_LIBUSB_LIBRARY
        NAMES usb-1.0 libusb-1.0 libusb
    )
    if(WCH_LIBUSB_INCLUDE_DIR AND WCH_LIBUSB_LIBRARY)
        add_library(wch_libusb UNKNOWN IMPORTED)
        set_target_properties(wch_libusb PROPERTIES
            IMPORTED_LOCATION "${WCH_LIBUSB_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${WCH_LIBUSB_INCLUDE_DIR}"
        )
        set(WCH_LIBUSB_TARGET wch_libusb)
    endif()
endif()

if(NOT WCH_LIBUSB_TARGET)
    message(FATAL_ERROR
        "libusb-1.0 was not found. Install libusb with apt/Homebrew, or use "
        "the supplied vcpkg.json manifest on Windows.")
endif()

add_library(wch_ble_analyzer STATIC
    wch_ble_analyzer.c
)
target_include_directories(wch_ble_analyzer PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)
target_link_libraries(wch_ble_analyzer PUBLIC ${WCH_LIBUSB_TARGET})

add_executable(wch_capture
    wch_capture.c
    wch_platform.c
)
target_link_libraries(wch_capture PRIVATE wch_ble_analyzer)

if(MSVC)
    target_compile_options(wch_ble_analyzer PRIVATE /W4 /utf-8)
    target_compile_options(wch_capture PRIVATE /W4 /utf-8)
    target_compile_definitions(wch_ble_analyzer PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(wch_capture PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(wch_ble_analyzer PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(wch_capture PRIVATE -Wall -Wextra -Wpedantic)
endif()

install(TARGETS wch_ble_analyzer wch_capture
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES wch_ble_analyzer.h
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)
set(WCH_UDEV_RULES_DIR "/etc/udev/rules.d" CACHE PATH
    "Linux udev rules directory")
option(WCH_INSTALL_UDEV_RULE "Install the Linux udev rule" ON)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND WCH_INSTALL_UDEV_RULE)
    install(FILES 99-wch-ble-analyzer.rules
        DESTINATION "${WCH_UDEV_RULES_DIR}"
    )
endif()

if(BUILD_TESTING)
    add_executable(wch_decoder_tests tests/test_decoder.c)
    target_link_libraries(wch_decoder_tests PRIVATE wch_ble_analyzer)
    if(MSVC)
        target_compile_options(wch_decoder_tests PRIVATE /W4 /utf-8)
    else()
        target_compile_options(wch_decoder_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME decoder COMMAND wch_decoder_tests)
endif()
