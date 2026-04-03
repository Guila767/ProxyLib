cmake_minimum_required(VERSION 3.20)
project(DllProxy LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Python3 REQUIRED COMPONENTS Interpreter)

include(.cmake/win_sdk_version.cmake)
include(tools/.cmake/pe_info.cmake)

add_subdirectory(thirdparty)

# --- Configs ---
set(PROXY_SOURCE_DLL "version.dll" CACHE STRING "Source DLL to proxy")
option(PROXY_STANDALONE_DLL "Build standalone DLL (Shared or Static build)" TRUE)
option(PROXY_ENABLE_CONSOLE "Attach console for logs" OFF)
option(PROXY_ENABLE_LOG "Enable logging" OFF)
option(PROXY_INIT_LAZY "Don't initialize payload at PROCESS_ATTACH (else: first call)" OFF)
option(PROXY_LINK_MAP "Emits link map file" OFF)
option(BUILD_LOADER "Build debugger loader executable" OFF)
option(BUILD_TESTS "Build tests (requires doctest)" OFF)

# --- Setup ---
set(PROXY_DLL_NAME ${PROXY_SOURCE_DLL})
# remove file extension
string(REPLACE ".dll" "" PROXY_DLL_NAME ${PROXY_DLL_NAME})

if (MSVC OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
  set(MSVC_LIKE TRUE)
else()
  set(MSVC_LIKE FALSE)
endif()

if (MSVC_LIKE)
  enable_language(ASM_MASM)
else()
  enable_language(ASM_NASM)
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(ARCH_STR "x64")
else()
  set(ARCH_STR "x86")
endif()

# Get the size of the target image
pe_info_size(REFLECT_SIZE_HEX "${PROXY_SOURCE_DLL}" "${ARCH_STR}")
if(NOT REFLECT_SIZE_HEX)
  message(FATAL_ERROR "Failed to calculate REFLECT_SIZE for ${PROXY_SOURCE_DLL}")
endif()
message(STATUS "REFLECT_SIZE=${REFLECT_SIZE_HEX}")

# Get the number of exports
pe_info_imgdir_json_get(PROXY_THUNK_COUNT ${PROXY_SOURCE_DLL} ${ARCH_STR} IMAGE_DIRECTORY_ENTRY_EXPORT JSON_PATH "struct;NumberOfFunctions;Value")
if(NOT PROXY_THUNK_COUNT)
  message(FATAL_ERROR "Failed to get NumberOfFunctions from ${PROXY_SOURCE_DLL}")
endif()
message(STATUS "Number of exported functions: ${PROXY_THUNK_COUNT}")

set(OUT_DEF  ${CMAKE_CURRENT_BINARY_DIR}/proxy_exports.def)
set(OUT_ASM  ${CMAKE_CURRENT_BINARY_DIR}/proxy_thunks.asm)
set(OUT_JSON ${CMAKE_CURRENT_BINARY_DIR}/proxy_map.json)

# Generate .def + .asm (stubs)
set(ASM_DIALECT $<IF:$<BOOL:${MSVC_LIKE}>,masm,nasm>)
add_custom_command(
  OUTPUT ${OUT_DEF} ${OUT_ASM} ${OUT_JSON}
  COMMAND ${CMAKE_COMMAND} -E env PYTHONUNBUFFERED=1
          ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/gen_def.py
            ${PROXY_SOURCE_DLL}
            ${OUT_DEF}
            --blob-symbol g_reflect_blob
            --libname ${PROXY_DLL_NAME}
            --out-asm ${OUT_ASM}
            --out-json ${OUT_JSON}
            "--asm-dialect" "${ASM_DIALECT}"
  DEPENDS ${CMAKE_SOURCE_DIR}/tools/gen_def.py
  COMMENT "Creating (.def) and thunks (.asm) from ${PROXY_SOURCE_DLL}..."
  VERBATIM
)

# Marks the generated files as "generated" for use as a source;
set_source_files_properties(${OUT_ASM} ${OUT_DEF} PROPERTIES GENERATED TRUE)

# Set the appropriate language and object format for the generated files
if (NOT MSVC_LIKE)
  if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_source_files_properties("${OUT_ASM}" PROPERTIES LANGUAGE ASM_NASM NASM_OBJ_FORMAT win64)
  else()
    set_source_files_properties("${OUT_ASM}" PROPERTIES LANGUAGE ASM_NASM NASM_OBJ_FORMAT win32)
  endif()
else()
  set_source_files_properties("${OUT_ASM}" PROPERTIES LANGUAGE ASM_MASM)
endif()

# --- Proxy Library ---
add_library(proxy_library SHARED
  # Main lib sources
  lib/src/proxy_lib.cpp
  lib/src/plib_log.cpp
  lib/src/reflect_section.c
  lib/src/thunk_interface.c
  
  # Resources
  lib/src/resources/resource.rc

  # PE lib
  lib/src/pe/pe_utils.cpp
  
  # Runtime loader
  lib/src/rl/rl_loader.cpp
  lib/src/rl/rl_tls.cpp

  # headers
  lib/include/wininternals.h
  lib/include/utils/ldr_utils.hpp

  # Generated files (thunks + exports)
  ${OUT_ASM}
)
target_compile_features(proxy_library PUBLIC cxx_std_20)
target_compile_definitions(proxy_library 
  PRIVATE 
    REFLECT_SIZE=${REFLECT_SIZE_HEX}
    PROXY_THUNK_SIZE=${PROXY_THUNK_COUNT}
    $<$<BOOL:${PROXY_ENABLE_LOG}>:PROXY_LOG_ENABLE=1>
    $<$<BOOL:${PROXY_ENABLE_CONSOLE}>:PROXY_LOG_TO_CONSOLE=1>
    $<$<BOOL:${PROXY_INIT_LAZY}>:PROXY_INIT_LAZY=1>
    PROXYLIB_EXPORTS
    WIN32_LEAN_AND_MEAN
  PUBLIC
    PROXY_DLL_TARGET="${PROXY_SOURCE_DLL}"
)
target_link_libraries(proxy_library 
  PRIVATE
    SimpleIni
    phnt::phnt
)
target_include_directories(proxy_library 
  PUBLIC 
    include
  PRIVATE
    lib/include
)

target_compile_options(proxy_library PRIVATE
  # C/C++ — MSVC-like
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<BOOL:${MSVC_LIKE}>,$<CONFIG:Debug>>:/Od /Zi>
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<BOOL:${MSVC_LIKE}>,$<CONFIG:Release>>:/O2>
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<BOOL:${MSVC_LIKE}>,$<CONFIG:RelWithDebInfo>>:/O2 /Zi>

  # C/C++ — GNU-like (MinGW/Clang posix)
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:Debug>>:-O0 -g>
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:Release>>:-O2>
  $<$<AND:$<OR:$<COMPILE_LANGUAGE:C>,$<COMPILE_LANGUAGE:CXX>>,$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:RelWithDebInfo>>:-O2 -g>

  # ASM — MASM (Debug)
  $<$<AND:$<COMPILE_LANGUAGE:ASM_MASM>,$<BOOL:${MSVC_LIKE}>,$<CONFIG:Debug>>:/Zi>

  # ASM — NASM (Debug)
  $<$<AND:$<COMPILE_LANGUAGE:ASM_NASM>,$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:Debug>>:-g>
)

target_link_options(proxy_library PRIVATE
  # MSVC-like
  $<$<AND:$<BOOL:${MSVC_LIKE}>,$<CONFIG:Release>>:/LTCG /DEBUG:FULL>
  $<$<AND:$<BOOL:${MSVC_LIKE}>,$<CONFIG:Debug>>:/DEBUG:FULL>

  # GNU-like (debug symbols)
  $<$<AND:$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:Debug>>:-g>
  $<$<AND:$<NOT:$<BOOL:${MSVC_LIKE}>>,$<CONFIG:RelWithDebInfo>>:-g>
)
if(PROXY_LINK_MAP)
  if(${MSVC_LIKE})
    target_link_options(proxy_library PRIVATE
      "/MAP:${CMAKE_CURRENT_BINARY_DIR}/${PROXY_DLL_NAME}.map" "/MAPINFO:EXPORTS"
    )
  else()
    target_link_options(proxy_library PRIVATE
      "-Wl,-Map,${CMAKE_CURRENT_BINARY_DIR}/${PROXY_DLL_NAME}.map"
    )
  endif()
endif()

# 3) Link flags
if(${MSVC_LIKE})
  target_link_options(proxy_library PRIVATE
    "/SECTION:.reflect,ERW"
    "/INCLUDE:g_reflect_blob"
    "/DEF:${OUT_DEF}"
  )
else()
  target_sources(proxy_library PRIVATE ${OUT_DEF})
  target_link_options(proxy_library PRIVATE
    "-Wl,--undefined=g_reflect_blob"
  )
endif()
set_property(TARGET proxy_library PROPERTY LINK_DEPENDS ${OUT_DEF})

# 4) asm includes
target_include_directories(proxy_library PRIVATE ${CMAKE_SOURCE_DIR}/tools)

# 5) output name
set_target_properties(proxy_library PROPERTIES OUTPUT_NAME ${PROXY_DLL_NAME})

if (BUILD_LOADER)
  add_subdirectory(lib/loader)
endif()

if (BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()