# Copyright (c) Microsoft Corporation. Licensed under the MIT license.

if(NOT TARGET symcrypt_posixusermode OR CMAKE_BUILD_TYPE MATCHES "Sanitize")
    return()
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)

set(EXPORTS_DEF ${SYMCRYPT_SOURCE_DIR}/unittest/module_windows/exports.def)
set(EXPORT_GENERATOR ${CMAKE_CURRENT_SOURCE_DIR}/gen_exports.py)
set(EXPORTS_VER ${CMAKE_CURRENT_BINARY_DIR}/exports.ver)
set(EXPORTS_OSX ${CMAKE_CURRENT_BINARY_DIR}/exports.osx)
# IEEE802_11SaeCustom.c is only built on Windows.
add_custom_command(
    OUTPUT ${EXPORTS_VER} ${EXPORTS_OSX}
    COMMAND ${Python3_EXECUTABLE} ${EXPORT_GENERATOR}
            --def ${EXPORTS_DEF}
            --out-ver ${EXPORTS_VER}
            --out-osx ${EXPORTS_OSX}
            --exclude-prefix SymCrypt802_11
    DEPENDS ${EXPORTS_DEF} ${EXPORT_GENERATOR}
    VERBATIM)

add_library(symcrypttestmodule SHARED ../lib/test_module.cpp ${EXPORTS_VER} ${EXPORTS_OSX})
target_compile_definitions(symcrypttestmodule PRIVATE
    INCLUDE_IMPL_CAPI=0 INCLUDE_IMPL_CNG=0 INCLUDE_IMPL_MSBIGNUM=0 INCLUDE_IMPL_RSA32=0)
target_link_libraries(symcrypttestmodule PRIVATE symcrypt_posixusermode Threads::Threads)
add_dependencies(symcrypttestmodule symcrypt_common symcrypt_plus)
set_property(TARGET symcrypttestmodule APPEND PROPERTY LINK_DEPENDS ${EXPORTS_VER} ${EXPORTS_OSX})

if(CMAKE_SYSTEM_NAME MATCHES "Darwin")
    find_library(SECURITY_FRAMEWORK Security REQUIRED)
    target_link_libraries(symcrypttestmodule PRIVATE ${SECURITY_FRAMEWORK})
    target_link_options(symcrypttestmodule PRIVATE
        "-Wl,-force_load,$<TARGET_FILE:symcrypt_common>"
        "-Wl,-force_load,$<TARGET_FILE:symcrypt_plus>"
        "-Wl,-exported_symbols_list,${EXPORTS_OSX}")
else()
    target_link_options(symcrypttestmodule PRIVATE
        "-Wl,--whole-archive"
        "$<TARGET_FILE:symcrypt_common>"
        "$<TARGET_FILE:symcrypt_plus>"
        "-Wl,--no-whole-archive"
        "-Wl,--version-script=${EXPORTS_VER}"
        "-Wl,-z,defs"
        "-Wl,-z,noexecstack")
endif()
