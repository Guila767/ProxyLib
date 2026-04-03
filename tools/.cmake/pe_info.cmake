cmake_minimum_required(VERSION 3.19)

if(NOT DEFINED PE_INFO_PY)
  set(PE_INFO_PY "${CMAKE_SOURCE_DIR}/tools/pe_info.py" CACHE FILEPATH "Path for pe_info.py")
endif()

find_package(Python3 COMPONENTS Interpreter REQUIRED)

# ---------------- helpers ----------------
function(_pe_info_run outvar)
  # Usage: _pe_info_run(outvar --arch x64 <dll> <subcmd> [args...])
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" "${PE_INFO_PY}" ${ARGN}
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "pe_info.py falhou (rc=${rc}): ${err}")
  endif()
  set(${outvar} "${out}" PARENT_SCOPE)
endfunction()

# ---------------- API ----------------
# SizeOfImage aligned (returns HEX by default, can convert to decimal)
function(pe_info_size outvar dll arch)
  set(one_value ALIGN FORMAT)  # FORMAT: HEX|DEC|DECIMAL
  cmake_parse_arguments(P "" "${one_value}" "" ${ARGN})

  set(_align_args "")
  if(P_ALIGN)
    set(_align_args --align "${P_ALIGN}")
  endif()

  _pe_info_run(_raw --arch "${arch}" "${dll}" size ${_align_args})

  if(P_FORMAT STREQUAL "DEC" OR P_FORMAT STREQUAL "DECIMAL")
    string(REGEX REPLACE "^0[xX]" "" _hex "${_raw}")
    string(TOUPPER "${_hex}" _hex)
    math(EXPR _dec "0x${_hex}")
    set(${outvar} "${_dec}" PARENT_SCOPE)
  else()
    set(${outvar} "${_raw}" PARENT_SCOPE)
  endif()
endfunction()

# VA and Size of an IMAGE_DIRECTORY (name or index, both accepted by the script)
function(pe_info_datadir out_va out_size dll arch dir)
  _pe_info_run(_va --arch "${arch}" "${dll}" datadir --dir "${dir}" --field va)
  _pe_info_run(_sz --arch "${arch}" "${dll}" datadir --dir "${dir}" --field size)
  set(${out_va}   "${_va}" PARENT_SCOPE)
  set(${out_size} "${_sz}" PARENT_SCOPE)
endfunction()

# JSON of image directory entry (IMPORT, EXPORT, etc). Requires CMake 3.19+ for string(JSON)
function(pe_info_imgdir_json outvar dll arch dir)
  _pe_info_run(_json --arch "${arch}" "${dll}" imgdir --dir "${dir}" --format json)
  set(${outvar} "${_json}" PARENT_SCOPE)
endfunction()

# Access a field from the imgdir JSON directly in CMake:
#   pe_info_imgdir_json_get(OUT <dll> <arch> <dir> JSON_PATH "a;b;c" [LENGTH|MEMBERS])
function(pe_info_imgdir_json_get outvar dll arch dir)
  set(options LENGTH MEMBERS)
  set(multi_value JSON_PATH)
  cmake_parse_arguments(P "${options}" "" "${multi_value}" ${ARGN})

  pe_info_imgdir_json(__json "${dll}" "${arch}" "${dir}")

  if(P_LENGTH)
    if(P_JSON_PATH)
      string(JSON _val LENGTH "${__json}" ${P_JSON_PATH})
    else()
      string(JSON _val LENGTH "${__json}")
    endif()
  elseif(P_MEMBERS)
    if(P_JSON_PATH)
      string(JSON _val MEMBERS "${__json}" ${P_JSON_PATH})
    else()
      string(JSON _val MEMBERS "${__json}")
    endif()
  else()
    if(P_JSON_PATH)
      string(JSON _val GET "${__json}" ${P_JSON_PATH})
    else()
      set(_val "${__json}")
    endif()
  endif()

  set(${outvar} "${_val}" PARENT_SCOPE)
endfunction()
