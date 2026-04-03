#ifndef PHNT_VERSION

#if defined(_SDK_TARGET_WINXP)
#define PHNT_VERSION PHNT_WINDOWS_XP // Windows XP
#elif defined(_SDK_TARGET_WIN2003)
#define PHNT_VERSION PHNT_WINDOWS_SERVER_2003 // Windows Server 2003
#elif defined(_SDK_TARGET_VISTA)
#define PHNT_VERSION PHNT_WINDOWS_VISTA // Windows Vista
#elif defined(_SDK_TARGET_WIN7)
#define PHNT_VERSION PHNT_WINDOWS_7 // Windows 7
#elif defined(_SDK_TARGET_WIN8)
#define PHNT_VERSION PHNT_WINDOWS_8 // Windows 8
#elif defined(_SDK_TARGET_WIN8_1)
#define PHNT_VERSION PHNT_WINDOWS_8_1 // Windows 8.1
#elif defined(_SDK_TARGET_WIN10)
#define PHNT_VERSION PHNT_WINDOWS_10 // Windows 10
#elif defined(_SDK_TARGET_WIN11)
#define PHNT_VERSION PHNT_WINDOWS_11 // Windows 11
#else
#error "Unsupported Windows SDK version" ## _SDK_TARGET_UNKNOWN
#endif // Define the PHNT version based on the SDK target

#endif // PHNT_VERSION

#include <phnt.h>