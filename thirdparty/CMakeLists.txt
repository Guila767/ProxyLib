include(FetchContent)

# Fix warnings about DOWNLOAD_EXTRACT_TIMESTAMP
if(POLICY CMP0135)
	cmake_policy(SET CMP0135 NEW)
endif()
message(STATUS "Fetching SimpleIni (09c21bda1dc1b578fa55f4a005d79b0afd481296)...")
FetchContent_Declare(SimpleIni
	GIT_REPOSITORY
		"https://github.com/brofield/simpleini.git"
	GIT_TAG
		09c21bda1dc1b578fa55f4a005d79b0afd481296
)
FetchContent_MakeAvailable(SimpleIni)
