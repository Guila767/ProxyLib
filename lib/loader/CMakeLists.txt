add_executable(loader src/main.cpp)
target_link_libraries(loader PRIVATE proxy_library)

# copy proxy_library to loader output directory
add_custom_command(TARGET loader POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:proxy_library> $<TARGET_FILE_DIR:loader>
)