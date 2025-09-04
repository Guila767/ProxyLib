if(POLICY CMP0135)
	cmake_policy(SET CMP0135 NEW)
endif()
message(STATUS "Fetching doctest (v2.4.12)...")
FetchContent_Declare(doctest
	GIT_REPOSITORY
		https://github.com/doctest/doctest.git
	GIT_TAG
		v2.4.12
)
FetchContent_MakeAvailable(doctest)

file(GLOB TEST_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/*cpp"
)

set(TEST_LIBRARIES
    doctest::doctest
    proxy_library
)

foreach(test_file IN LISTS TEST_SOURCES)
    get_filename_component(test_name "${test_file}" NAME_WE)
    # check if test_name starts with "test_"
    if(NOT (test_name MATCHES "^test_"))
        set(test_name "test_${test_name}")
    endif()
    message(STATUS "Configuring individual test: ${test_name} -> ${test_file}")
    add_executable(${test_name} ${test_file})
    target_link_libraries(${test_name} 
        PRIVATE 
            ${TEST_LIBRARIES}            
    )
    add_test(NAME ${test_name} COMMAND ${test_name})

    add_custom_command(TARGET ${test_name} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy 
            $<TARGET_FILE:proxy_library> 
            $<TARGET_FILE_DIR:${test_name}>
    )

    foreach(fixture_sample_file IN LISTS TEST_FIXTURES_SAMPLES)
        get_filename_component(sample_name "${fixture_sample_file}" NAME_WE)
        set(sample_name "${sample_name}_sample")
        target_compile_definitions(${test_name}
            PRIVATE
                ${sample_name}="$<TARGET_FILE:${sample_name}>"
        )
        add_dependencies(${test_name} ${sample_name})
    endforeach()
endforeach()