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

set(phnt_TAG "v1.4-ed73b907")
message(STATUS "Fetching phnt (${phnt_TAG})...")
FetchContent_Declare(phnt
    URL "https://github.com/mrexodia/phnt-single-header/releases/download/${phnt_TAG}/phnt.zip"
    URL_HASH "SHA256=a41def8d91204dc8c1d322a9d20b5fa107f99138ed0ad8bf52d6353137000dd5"
)
FetchContent_MakeAvailable(phnt)