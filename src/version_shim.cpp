#include <Windows.h>

#include <stdio.h>

#include <rl/rl_loader.h>

extern "C" unsigned char g_reflect_blob[];
extern "C" int REFLECT_SIZE_COMPILED;

static RL_IMAGE img;
void InitializeReflectiveLoader();
void InitConsole();
void NtStatusToString(NTSTATUS status);

BOOL WINAPI DllMain(
    HINSTANCE hinstDLL, 
    DWORD fdwReason,
    LPVOID lpvReserved) 
{
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        InitConsole();
        InitializeReflectiveLoader();
        break;
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
        // Cleanup
        break;
    }
    return TRUE;
}

void InitializeReflectiveLoader() {
    RlZero(&img);

    NTSTATUS status = RlLoadKnownDll("version.dll", &img);
    if (!NT_SUCCESS(status)) { 
        printf("Failed to load version.dll\n"); 
        NtStatusToString(status);
        return; 
    }

    memset(g_reflect_blob, 0xCC, REFLECT_SIZE_COMPILED);

    status = RlMapImageAt(&img, g_reflect_blob);
    if (!NT_SUCCESS(status)) { printf("Failed to map image\n"); goto clean_up; }

    status = RlApplyRelocations(&img);
    if (!NT_SUCCESS(status)) { printf("Failed to apply relocations\n"); goto clean_up; }

    status = RlBuildImportTable(&img);
    if (!NT_SUCCESS(status)) { printf("Failed to build import table\n"); goto clean_up; }

    status = RlInitTlsAndCallbacks(&img);
    if (!NT_SUCCESS(status)) { printf("Failed to initialize TLS and callbacks\n"); goto clean_up; }

    status = RlApplyFinalProtections(&img);
    if (!NT_SUCCESS(status)) { printf("Failed to apply final protections\n"); goto clean_up; }

    status = RlRegisterUnwindInfo(&img);
    if (!NT_SUCCESS(status)) { printf("Failed to register unwind info\n"); goto clean_up; }

    status = RlCallDllMain(&img, DLL_PROCESS_ATTACH);
    if (!NT_SUCCESS(status)) { printf("Failed to call DllMain\n"); goto clean_up; }

    clean_up:
    NtStatusToString(status);
    RlFreeLoadedImage(&img);
}

void InitConsole() {
    AllocConsole();
    FILE* fp;
    freopen_s(&fp, "CONOUT$", "w", stdout);
    freopen_s(&fp, "CONOUT$", "w", stderr);
    freopen_s(&fp, "CONIN$", "r", stdin);
}

void NtStatusToString(NTSTATUS status) {
    switch (status) {
    case STATUS_SUCCESS:
        printf("STATUS_SUCCESS\n");
        break;
    case STATUS_UNSUCCESSFUL:
        printf("STATUS_UNSUCCESSFUL\n");
        break;
    // Adicione mais casos conforme necessário
    default:
        printf("Unknown NTSTATUS: 0x%08X\n", status);
        break;
    }
}