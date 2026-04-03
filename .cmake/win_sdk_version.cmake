if(NOT WIN32)
    message(FATAL_ERROR "This script is intended for Windows builds only.")
endif()

# This script sets the Windows SDK version and defines appropriate macros based on the version.
if(DEFINED CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION
    AND NOT "${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION}" STREQUAL "")
    set(_sdk_ver "${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION}")
else()
    set(_sdk_ver "${CMAKE_SYSTEM_VERSION}")
endif()

message(STATUS "Windows SDK target version: ${_sdk_ver}")

# Split the version string into major, minor, and build components
string(REPLACE "." ";" _sdk_ver_list "${_sdk_ver}")
list(GET _sdk_ver_list 0 _sdk_ver_major)
list(GET _sdk_ver_list 1 _sdk_ver_minor)
list(LENGTH _sdk_ver_list _sdk_ver_len)
if(_sdk_ver_len GREATER 2)
    list(GET _sdk_ver_list 2 _sdk_ver_build)
else()
    set(_sdk_ver_build 0)
endif()

# Define macros based on the SDK version
if(_sdk_ver_major EQUAL 5 AND _sdk_ver_minor EQUAL 1)
    add_compile_definitions(_SDK_TARGET_XP)
elseif(_sdk_ver_major EQUAL 5 AND _sdk_ver_minor EQUAL 2)
    add_compile_definitions(_SDK_TARGET_SERVER_2003)
elseif(_sdk_ver_major EQUAL 6 AND _sdk_ver_minor EQUAL 0)
    add_compile_definitions(_SDK_TARGET_VISTA)
elseif(_sdk_ver_major EQUAL 6 AND _sdk_ver_minor EQUAL 1)
    add_compile_definitions(_SDK_TARGET_WIN7)
elseif(_sdk_ver_major EQUAL 6 AND _sdk_ver_minor EQUAL 2)
    add_compile_definitions(_SDK_TARGET_WIN8)
elseif(_sdk_ver_major EQUAL 6 AND _sdk_ver_minor EQUAL 3)
    add_compile_definitions(_SDK_TARGET_WIN8_1)
elseif(_sdk_ver_major EQUAL 10)
    # Check build number for Windows 10 and later
    if(_sdk_ver_build GREATER_EQUAL 22000)
        add_compile_definitions(_SDK_TARGET_WIN11)
    else()
        add_compile_definitions(_SDK_TARGET_WIN10)
    endif()
else()
    add_compile_definitions(_SDK_TARGET_UNKNOWN)
    message(WARNING "Unknown Windows SDK version: ${_sdk_ver}")
endif()
