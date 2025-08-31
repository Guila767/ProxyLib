cmake_minimum_required(VERSION 3.20)
project(DllProxy LANGUAGES C CXX ASM_MASM)  # <— habilita MASM

set(CMAKE_CXX_STANDARD 20)
find_package(Python3 REQUIRED COMPONENTS Interpreter)

# --- Configs ---
set(PROXY_SOURCE_DLL "version.dll" CACHE STRING "DLL de origem")
set(PROXY_LOG_LEVEL "INFO" CACHE STRING "Log level [OFF,ERROR,WARN,INFO,DEBUG,TRACE]")
set_property(CACHE PROXY_LOG_LEVEL PROPERTY STRINGS OFF ERROR WARN INFO DEBUG TRACE)
option(EXPORT_DUMMY "Exportar DummyExport" OFF)
option(BUILD_LOADER "Build loader executable" OFF)
option(PROXY_ENABLE_CONSOLE "Attach console for logs" OFF)
option(PROXY_INIT_LAZY "Don't initialize payload at PROCESS_ATTACH (else: first call)" OFF)
option(PROXY_LINK_MAP "Emit link map file" OFF)

# --- Setup ---
set(PROXY_DLL_NAME ${PROXY_SOURCE_DLL})
# remove file extension
string(REPLACE ".dll" "" PROXY_DLL_NAME ${PROXY_DLL_NAME})
if (${BUILD_LOADER})
  set (EXPORT_DUMMY TRUE)
endif()

set(_LOG_NUM 3)
if(PROXY_LOG_LEVEL STREQUAL "OFF")
  set(_LOG_NUM 0)
elseif(PROXY_LOG_LEVEL STREQUAL "ERROR")
  set(_LOG_NUM 1)
elseif(PROXY_LOG_LEVEL STREQUAL "WARN")
  set(_LOG_NUM 2)
elseif(PROXY_LOG_LEVEL STREQUAL "INFO")
  set(_LOG_NUM 3)
elseif(PROXY_LOG_LEVEL STREQUAL "DEBUG")
  set(_LOG_NUM 4)
elseif(PROXY_LOG_LEVEL STREQUAL "TRACE")
  set(_LOG_NUM 5)
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(ARCH_STR "x64")
else()
  set(ARCH_STR "x86")
endif()

# Calc the REFLECT_SIZE
execute_process(
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/get_image_size.py
          ${PROXY_SOURCE_DLL} --arch ${ARCH_STR}
  OUTPUT_VARIABLE REFLECT_SIZE_HEX
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(NOT REFLECT_SIZE_HEX)
  message(FATAL_ERROR "Falhou calcular REFLECT_SIZE para ${PROXY_SOURCE_DLL}")
endif()
message(STATUS "REFLECT_SIZE=${REFLECT_SIZE_HEX}")

# --- loader lib ---
add_library(rl STATIC
  src/rl_loader.cpp
  src/rl_tls.cpp
)
target_include_directories(rl PUBLIC include)
target_compile_definitions(rl PRIVATE WIN32_LEAN_AND_MEAN)

set(OUT_DEF  ${CMAKE_CURRENT_BINARY_DIR}/proxy_exports.def)
set(OUT_ASM  ${CMAKE_CURRENT_BINARY_DIR}/proxy_thunks.asm)
set(OUT_JSON ${CMAKE_CURRENT_BINARY_DIR}/proxy_map.json)

# 1) Generate .def + .asm (stubs)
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
  DEPENDS ${CMAKE_SOURCE_DIR}/tools/gen_def.py
  COMMENT "Gerando exports (.def) e thunks (.asm) a partir de ${PROXY_SOURCE_DLL}..."
  VERBATIM
)

# 2) Marks the .asm as "generated" and uses it as a source; CMake calls MASM
set_source_files_properties(${OUT_ASM} PROPERTIES GENERATED TRUE)

add_library(proxy_library SHARED
  src/proxy_lib.cpp
  src/reflect_blob.c
  src/resources/resource.rc
  ${OUT_ASM}
)
target_compile_definitions(proxy_library 
  PRIVATE 
    REFLECT_SIZE=${REFLECT_SIZE_HEX}
    PROXY_LOG_LEVEL=${_LOG_NUM}
    $<$<BOOL:${PROXY_ENABLE_CONSOLE}>:PROXY_LOG_TO_CONSOLE=1>
    $<$<BOOL:${PROXY_INIT_EAGER}>:PROXY_INIT_EAGER=1>
    $<IF:$<BOOL:${EXPORT_DUMMY}>,__EXPORT_DUMMY,>
  PUBLIC
    PROXY_DLL_TARGET="${PROXY_SOURCE_DLL}"
)
target_link_libraries(proxy_library PRIVATE rl)

if(MSVC)
  target_compile_options(proxy_library PRIVATE 
    # C/C++
    $<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<CONFIG:Debug>>:/Od>
    $<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<CONFIG:Release>>:/O2>
    $<$<AND:$<COMPILE_LANGUAGE:C,CXX>,$<CONFIG:RelWithDebInfo>>:/O2 /Zi>
    # MASM
    $<$<AND:$<COMPILE_LANGUAGE:ASM_MASM>,$<CONFIG:Debug>>:/Zi>
  )
  target_link_options(proxy_library PRIVATE 
    $<$<CONFIG:Release>:/LTCG /DEBUG:FULL> 
    $<$<CONFIG:Debug>:/DEBUG:FULL>
  )
endif()

if(PROXY_LINK_MAP)
  target_link_options(proxy_library PRIVATE
    "/MAP:${CMAKE_CURRENT_BINARY_DIR}/${PROXY_DLL_NAME}.map" "/MAPINFO:SECTIONS"
  )
endif()

# 3) Link flags
target_link_options(proxy_library PRIVATE
  "/SECTION:.reflect,ERW"
  "/INCLUDE:g_reflect_blob"
  "/DEF:${OUT_DEF}"
)
set_property(TARGET proxy_library PROPERTY LINK_DEPENDS ${OUT_DEF})

# 4) masm includes
target_include_directories(proxy_library PRIVATE ${CMAKE_SOURCE_DIR}/tools)

# 5) output name
set_target_properties(proxy_library PROPERTIES OUTPUT_NAME ${PROXY_DLL_NAME})

if (BUILD_LOADER)
  add_executable(loader src/loader.cpp)
  target_compile_definitions(loader PRIVATE __EXPORT_DUMMY)
  target_link_libraries(loader PRIVATE proxy_library)
  target_include_directories(loader PRIVATE include)
endif()