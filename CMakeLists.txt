cmake_minimum_required(VERSION 3.20)
project(DllProxy LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Python3 REQUIRED COMPONENTS Interpreter)

# ---- Configuráveis ----
# Nome/caminho da DLL origem (pode ser "version.dll" ou caminho absoluto)
set(PROXY_SOURCE_DLL "version.dll" CACHE STRING "DLL de origem para carregar refletivamente")
option(BUILD_DEBUG "Debug build scripts" OFF)

if (CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(ARCH_STR "x64")
else()
  set(ARCH_STR "x86")
endif()

# Calcula REFLECT_SIZE chamando o script
execute_process(
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/get_image_size.py
          ${PROXY_SOURCE_DLL} --arch ${ARCH_STR}
  OUTPUT_VARIABLE REFLECT_SIZE_HEX
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_VARIABLE GETSIZE_ERR
)
if(GETSIZE_ERR)
  message(STATUS "get_image_size.py avisou: ${GETSIZE_ERR}")
endif()
if(NOT REFLECT_SIZE_HEX)
  message(FATAL_ERROR "Falhou calcular REFLECT_SIZE para ${PROXY_SOURCE_DLL}")
endif()
message(STATUS "REFLECT_SIZE=${REFLECT_SIZE_HEX} para ${PROXY_SOURCE_DLL} (${ARCH_STR})")

# ============ Libs ============
add_library(rl STATIC
  src/rl_loader.cpp
  src/rl_tls.cpp
)
target_include_directories(rl PUBLIC
  include
)
target_compile_definitions(rl PRIVATE
  WIN32_LEAN_AND_MEAN
)

# ============ Proxy DLL ============
set(SOURCES
  src/version_shim.cpp
  src/reflect_blob.c
  src/resources/resource.rc
)
# add_library(version_shim SHARED
#   ${SOURCES}
# )
# target_compile_definitions(version_shim PRIVATE REFLECT_SIZE=${REFLECT_SIZE_HEX})
# target_link_options(version_shim PRIVATE 
#   "/SECTION:.reflect,ERW"
#   "/INCLUDE:g_reflect_blob"
# )
# set_target_properties(version_shim PROPERTIES
# 	OUTPUT_NAME "version"
# )
# target_include_directories(version_shim PRIVATE
# 	include
# )
# target_link_libraries(version_shim PRIVATE
#   rl
# )

add_library(version_objs STATIC ${SOURCES})
target_compile_definitions(version_objs PRIVATE REFLECT_SIZE=${REFLECT_SIZE_HEX})
target_link_options(version_objs PRIVATE 
  "/SECTION:.reflect,ERW"
  "/INCLUDE:g_reflect_blob"
)
target_link_libraries(version_objs PRIVATE
  rl
)

add_custom_command(
  TARGET version_objs POST_BUILD
  BYPRODUCTS
    ${CMAKE_BINARY_DIR}/proxy_exports.def
    ${CMAKE_BINARY_DIR}/proxy_thunks.asm
    ${CMAKE_BINARY_DIR}/proxy_map.json
  COMMAND ${CMAKE_COMMAND} -E env PYTHONUNBUFFERED=1
          ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tools/gen_def.py $<$<BOOL:${BUILD_DEBUG}>:--debug>
            version.dll
            ${CMAKE_BINARY_DIR}/proxy_exports.def
            --blob-symbol g_reflect_blob
            --libname version_final.dll
            --out-asm ${CMAKE_BINARY_DIR}/proxy_thunks.asm
            --out-json ${CMAKE_BINARY_DIR}/proxy_map.json
  COMMENT "Gerando .def e stubs..."
)

# 6) Assemble stubs e relink (igual ao que montamos antes)
# 6.a Compila os stubs ASM -> OBJ
if (CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(ML ml64.exe)
else()
  set(ML ml.exe)
endif()
add_custom_command(
  OUTPUT ${CMAKE_BINARY_DIR}/proxy_thunks.obj
  DEPENDS ${CMAKE_BINARY_DIR}/proxy_thunks.asm
  COMMAND ${ML} /nologo /c /Fo ${CMAKE_BINARY_DIR}/proxy_thunks.obj ${CMAKE_BINARY_DIR}/proxy_thunks.asm
)

# 6.b Segundo link – usa .def + .obj dos stubs
add_custom_command(
  OUTPUT ${CMAKE_BINARY_DIR}/version_final.dll
  DEPENDS version_objs ${CMAKE_BINARY_DIR}/proxy_exports.def ${CMAKE_BINARY_DIR}/proxy_thunks.obj
  COMMAND ${CMAKE_LINKER}
      /DLL
      /DEF:${CMAKE_BINARY_DIR}/proxy_exports.def
      /OUT:${CMAKE_BINARY_DIR}/version_final.dll
      ${CMAKE_BINARY_DIR}/proxy_thunks.obj
      /LIBPATH:$<TARGET_FILE_DIR:version_objs>
      $<TARGET_FILE_NAME:version_objs>
      /WHOLEARCHIVE:$<TARGET_FILE_NAME:version_objs>
      /LIBPATH:$<TARGET_FILE_DIR:rl>
      $<TARGET_FILE_NAME:rl>
      /WHOLEARCHIVE:$<TARGET_FILE_NAME:rl>
      /DEFAULTLIB:KERNEL32.lib
      # Adicione .obj/.lib necessários do primeiro link se não forem puxados automaticamente
  COMMENT "Relink..."
)

add_custom_target(version_shim_final ALL
  DEPENDS ${CMAKE_BINARY_DIR}/version_final.dll
)