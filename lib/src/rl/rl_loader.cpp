
#include <plib/proxy_lib.hpp>
#include <plib/rl/rl_loader.h>
#include <plib/rl/rl_tls.h>

#include "plib_log.hpp"

#include <memory>
#include <cstring>
#include <string>
#include <string_view>
#include <algorithm>

constexpr BYTE _rl_canary_pattern[16] = {
    0xBA, 0xBE, 0xBA, 0xBE,
    0xBA, 0xBE, 0xBA, 0xBE,
    0xBA, 0xBE, 0xBA, 0xBE,
    0xBA, 0xBE, 0xBA, 0xBE
};
constexpr unsigned long _prime = 0xD4AEFD35;
constexpr unsigned short _rl_magic = 0x4C52;
constexpr DWORD RL_DELAY_IMPORT_ATTR_RVA = 0x1;

typedef struct _RlAllocCanary {
    unsigned short magic;
    BYTE    canary[16];
    BYTE    _padding[6];
    unsigned long long canary_ck;
    void*   ptr;
} RlAllocCanary;

typedef struct _RL_DELAY_IMPORT_DESCRIPTOR {
    DWORD Attributes;
    DWORD Name;
    DWORD ModuleHandleRVA;
    DWORD DelayImportAddressTable;
    DWORD DelayImportNameTable;
    DWORD BoundDelayImportTable;
    DWORD UnloadDelayImportTable;
    DWORD TimeStamp;
} RL_DELAY_IMPORT_DESCRIPTOR;

static void RlInitAllocCanary(RlAllocCanary* canary, void* ptr) {
    if (!canary) return;
    std::memset(canary, 0, sizeof(*canary));
    canary->magic = _rl_magic;
    std::memcpy(canary->canary, _rl_canary_pattern, sizeof(_rl_canary_pattern));
    canary->canary_ck = (_prime * ((unsigned long long)(uintptr_t)ptr)) ^ ((uintptr_t)ptr & ~(1ULL << (sizeof(uintptr_t) * 4)));
    canary->ptr = ptr;
}

static bool RlCheckAllocCanary(const RlAllocCanary* canary, void* ptr) {
    if (!canary) return false;
    bool check;
    
    check = (canary->magic == _rl_magic);
    if (!check) return false;

    check = std::memcmp(canary->canary, _rl_canary_pattern, sizeof(_rl_canary_pattern)) == 0;
    if (!check) return false;

    const auto new_ck = (_prime * ((unsigned long long)(uintptr_t)ptr)) ^ ((uintptr_t)ptr & ~(1ULL << (sizeof(uintptr_t) * 4)));
    check = (canary->canary_ck == new_ck);
    if (!check) return false;

    return canary->ptr == ptr;
}

static inline PIMAGE_NT_HEADERS RlPeNtHeaders(BYTE* base) {
    if (!base) return nullptr;
    auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;
    return nt;
}

static std::string Sys32Path(std::string_view name) {
    char sysdir[MAX_PATH] {0};
    GetSystemDirectoryA(sysdir, MAX_PATH);
    return std::string(sysdir) + "\\" + std::string(name);
}

static inline SIZE_T AlignUp(SIZE_T v, SIZE_T a) { return (v + (a - 1)) & ~(a - 1); }

static BYTE* RlDelayAddrToPtr(RL_IMAGE* img, DWORD value, BOOL isRva)
{
    if (!value) return nullptr;
    return isRva ? (img->base + value) : reinterpret_cast<BYTE*>(static_cast<ULONG_PTR>(value));
}

static NTSTATUS RlSnapThunkRange(HMODULE h,
                                 PIMAGE_THUNK_DATA lookup,
                                 PIMAGE_THUNK_DATA iat,
                                 BYTE *imageBase)
{
    RL_RETURN_IF_NOT(h && iat && imageBase, STATUS_INVALID_PARAMETER);

    auto src = lookup ? lookup : iat;
    for (; src->u1.AddressOfData; ++src, ++iat)
    {
#ifdef _WIN64
        if (IMAGE_SNAP_BY_ORDINAL64(src->u1.Ordinal))
        {
            WORD ordinal = IMAGE_ORDINAL64(src->u1.Ordinal);
            FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(ordinal));
            if (!p)
                return STATUS_PROCEDURE_NOT_FOUND;
            iat->u1.Function = reinterpret_cast<ULONGLONG>(p);
        }
        else
        {
            auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(imageBase + src->u1.AddressOfData);
            FARPROC p = GetProcAddress(h, reinterpret_cast<LPCSTR>(ibn->Name));
            if (!p)
                return STATUS_PROCEDURE_NOT_FOUND;
            iat->u1.Function = reinterpret_cast<ULONGLONG>(p);
        }
#else
        if (IMAGE_SNAP_BY_ORDINAL32(src->u1.Ordinal))
        {
            WORD ordinal = IMAGE_ORDINAL32(src->u1.Ordinal);
            FARPROC p = GetProcAddress(h, MAKEINTRESOURCEA(ordinal));
            if (!p)
                return STATUS_PROCEDURE_NOT_FOUND;
            iat->u1.Function = reinterpret_cast<ULONG>(p);
        }
        else
        {
            auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(imageBase + src->u1.AddressOfData);
            FARPROC p = GetProcAddress(h, reinterpret_cast<LPCSTR>(ibn->Name));
            if (!p)
                return STATUS_PROCEDURE_NOT_FOUND;
            iat->u1.Function = reinterpret_cast<ULONG>(p);
        }
#endif
    }
    return STATUS_SUCCESS;
}

static bool RlImageHasCfgInstrumentation(RL_IMAGE* img)
{
    if (!img || !img->nt)
        return false;

    const auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!dd.VirtualAddress || !dd.Size)
        return false;

#ifdef _WIN64
    auto lc = reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY64>(img->base + dd.VirtualAddress);
#else
    auto lc = reinterpret_cast<PIMAGE_LOAD_CONFIG_DIRECTORY32>(img->base + dd.VirtualAddress);
#endif

    const bool dllGuard = (img->nt->OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
    const bool lcGuard = (lc->GuardFlags & IMAGE_GUARD_CF_INSTRUMENTED) != 0;
    return dllGuard || lcGuard;
}

static HMODULE RlLoadDependencyModuleA(LPCSTR dllName)
{
    HMODULE h = LoadLibraryExA(dllName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h)
        h = LoadLibraryA(dllName);
    return h;
}

#ifdef _DEBUG
#define RL_ASSERT(expr) do { if (!(expr)) { LOGE("Assertion failed: " #expr); __debugbreak(); abort(); } } while (0)
#else
#define RL_ASSERT(expr) do { if (!(expr)) { abort(); } } while (0)
#endif

void RlZero(RL_IMAGE* img) {
    if (!img) return;
    std::memset(img, 0, sizeof(*img));
}

void RlFreeLoadedImage(RL_IMAGE* img) {
    if (!img || !img->src_image.base.raw) return;
    if (img->src_image.is_image) {
        FreeLibrary(img->src_image.base.image);
        img->src_image.base.image = nullptr;
    } else {
        VirtualFree(img->src_image.base.raw, 0, MEM_RELEASE);
        img->src_image.base.raw = nullptr;
    }
    img->src_image.info.size = 0;
    img->src_image.info.reserved_size = 0;
}

NTSTATUS RlInitImageFromFileA(LPCSTR path, RL_IMAGE* img_out) {
    RL_RETURN_IF_NOT(path && img_out, STATUS_INVALID_PARAMETER);
    RlZero(img_out);

    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return STATUS_NOT_FOUND;

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(h, &li) || li.QuadPart <= 0 || li.QuadPart > SIZE_MAX) {
        CloseHandle(h);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    SIZE_T size = static_cast<SIZE_T>(li.QuadPart);
    BYTE* buf = (BYTE*)VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!buf) { CloseHandle(h); return STATUS_INSUFFICIENT_RESOURCES; }

    DWORD rd = 0, total = 0;
    BOOL ok = TRUE;
    while (total < size && ok) {
        ok = ReadFile(h, buf + total, static_cast<DWORD>(std::min<SIZE_T>(size - total, 1u<<20)), &rd, nullptr);
        total += rd;
    }
    CloseHandle(h);
    if (!ok || total != size) { VirtualFree(buf, 0, MEM_RELEASE); return STATUS_UNSUCCESSFUL; }

    auto nt = RlPeNtHeaders(buf);
    if (!nt) { VirtualFree(buf, 0, MEM_RELEASE); return STATUS_INVALID_IMAGE_FORMAT; }

    auto& src_image = img_out->src_image;

    src_image.is_image              = false;
    src_image.base.raw              = buf;
    src_image.dos                   = reinterpret_cast<PIMAGE_DOS_HEADER>(buf);
    src_image.nt                    = nt;
    src_image.info.size             = nt->OptionalHeader.SizeOfImage;
    src_image.info.reserved_size    = size;
    src_image.info._reserved        = nullptr;
    return STATUS_SUCCESS;
}

NTSTATUS RlInitImageFromKnownDll(LPCSTR dllName, RL_IMAGE* img_out) {
    RL_RETURN_IF_NOT(dllName && img_out, STATUS_INVALID_PARAMETER);
    RlZero(img_out);
    auto abs_path = Sys32Path(std::string_view(dllName));
    return RlInitImageFromFileA(abs_path.c_str(), img_out);
}

NTSTATUS RlMapImageAt(RL_IMAGE* img, void* target_base, size_t target_size) {
    RL_RETURN_IF_NOT(img && img->src_image.nt && target_base, STATUS_INVALID_PARAMETER);

    const BYTE* const src_bytes = img->src_image.base.raw;
    if (!src_bytes) return STATUS_INVALID_PARAMETER;

    const auto& src_img = img->src_image;

    BYTE* dst_base = reinterpret_cast<BYTE*>(target_base);
    const SIZE_T size_image = src_img.nt->OptionalHeader.SizeOfImage;
    const SIZE_T size_headers = src_img.nt->OptionalHeader.SizeOfHeaders;
    const SIZE_T file_align = src_img.nt->OptionalHeader.FileAlignment;

    if (target_size < size_image) return STATUS_BUFFER_TOO_SMALL;

    // headers
    std::memcpy(dst_base, src_bytes, size_headers);

    // sections
    auto sec = IMAGE_FIRST_SECTION(src_img.nt);
    for (WORD i = 0; i < src_img.nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const DWORD va = sec->VirtualAddress;
        const DWORD raw = sec->SizeOfRawData;
        const DWORD virt = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : raw;

        RL_ASSERT((SIZE_T)va + (SIZE_T)virt <= size_image);

        BYTE*       dst         = dst_base + va;
        const BYTE* src         = nullptr;
        SIZE_T      ncopy_bytes = 0;

        if (src_img.is_image)
        {
            src = src_bytes + va;
            SIZE_T raw_aligned = AlignUp((SIZE_T)raw, (SIZE_T)file_align);
            ncopy_bytes = raw ? std::min<SIZE_T>(virt, raw_aligned) : 0;
        }
        else
        {
            src = (raw && sec->PointerToRawData)
                      ? (src_bytes + sec->PointerToRawData)
                      : nullptr;
            ncopy_bytes = (src ? std::min<SIZE_T>(raw, virt) : 0);
        }

        if (ncopy_bytes) std::memcpy(dst, src, ncopy_bytes);
        if (virt > ncopy_bytes) std::memset(dst + ncopy_bytes, 0, virt - ncopy_bytes);
    }

    img->base = dst_base;
    ULONG_PTR ref_base = src_img.is_image
        ? (ULONG_PTR)src_bytes
        : (ULONG_PTR)img->src_image.nt->OptionalHeader.ImageBase;
    img->delta = (ULONG_PTR)img->base - ref_base;
    img->dos = reinterpret_cast<PIMAGE_DOS_HEADER>(img->base);
    img->nt = RlPeNtHeaders(img->base);
    img->info.size = size_image;
    img->info.reserved_size = target_size;

    if (!img->nt) return STATUS_INVALID_IMAGE_FORMAT;

    return STATUS_SUCCESS;
}

NTSTATUS RlApplyRelocations(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    ULONG_PTR delta = img->delta;
    if (!delta) return STATUS_SUCCESS;

    auto& opt = img->nt->OptionalHeader;
    if (!opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress ||
        !opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        return STATUS_CONFLICTING_ADDRESSES;
    }

    BYTE* reloc_base = img->base + opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    BYTE* reloc_end  = reloc_base + opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

    while (reloc_base < reloc_end) {
        auto block = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reloc_base);
        if (!block->SizeOfBlock) break;
        UINT count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto entries = reinterpret_cast<PWORD>(reloc_base + sizeof(IMAGE_BASE_RELOCATION));
        for (UINT i = 0; i < count; ++i) {
            WORD typeoff = entries[i];
            WORD type = (typeoff >> 12);
            WORD off  = (typeoff & 0x0FFF);
            BYTE* fix = img->base + block->VirtualAddress + off;
            switch (type) {
                case IMAGE_REL_BASED_ABSOLUTE:
                    break;
                case IMAGE_REL_BASED_HIGH: {
                    auto p = reinterpret_cast<PUSHORT>(fix);
                    *p = HIWORD(MAKELONG(0, *p) + (delta & 0xFFFFFFFF));
                } break;
                case IMAGE_REL_BASED_LOW: {
                    auto p = reinterpret_cast<PUSHORT>(fix);
                    *p = *p + LOWORD(delta & 0xFFFF);
                } break;
                case IMAGE_REL_BASED_HIGHLOW: {
                    auto p = reinterpret_cast<ULONG*>(fix);
                    *p = *p + (delta & 0xFFFFFFFF);
                } break;
                case IMAGE_REL_BASED_DIR64: {
                    auto p = reinterpret_cast<ULONG_PTR*>(fix);
                    *p = *p + delta;
                } break;
                case IMAGE_REL_BASED_HIGHADJ: {
                    if (i + 1 >= count) return STATUS_INVALID_IMAGE_FORMAT;
                    SHORT addend = (SHORT)(entries[++i] & 0x0FFF); // addend 16-bit, *signed*
                    auto p = reinterpret_cast<PUSHORT>(fix);
                    DWORD v = (DWORD(*p) << 16);
                    v += (DWORD)delta + (LONG)addend;
                    *p = USHORT(v >> 16);
                } break;
                case IMAGE_REL_BASED_MIPS_JMPADDR:
                default:
                    return STATUS_NOT_SUPPORTED;
            }
        }
        reloc_base += block->SizeOfBlock;
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlProcessLoadConfig(RL_IMAGE* img)
{
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);

    const auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!dd.VirtualAddress || !dd.Size)
        return STATUS_SUCCESS;

    if (img->src_image.is_image && RlImageHasCfgInstrumentation(img)) {
        LOGE("CFG-instrumented images loaded from a live mapped source are not supported");
        return STATUS_NOT_SUPPORTED;
    }

    if (RlImageHasCfgInstrumentation(img)) {
        LOGD("CFG metadata detected in load-config; relying on raw-file mapping path");
    }

    return STATUS_SUCCESS;
}

NTSTATUS RlBuildImportTable(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dd.VirtualAddress || !dd.Size) return STATUS_SUCCESS;

    auto desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(img->base + dd.VirtualAddress);
    for (; desc->Name; ++desc) {
        LPCSTR dllName = reinterpret_cast<LPCSTR>(img->base + desc->Name);
        HMODULE h = RlLoadDependencyModuleA(dllName);
        if (!h)
            return STATUS_NOT_FOUND;

        auto lookup = (desc->OriginalFirstThunk)
            ? reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->OriginalFirstThunk)
            : reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->FirstThunk);

        auto iat = reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->FirstThunk);
        NTSTATUS status = RlSnapThunkRange(h, lookup, iat, img->base);
        if (!NT_SUCCESS(status))
            return status;
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlBuildDelayImportTable(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);

    auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!dd.VirtualAddress || !dd.Size)
        return STATUS_SUCCESS;

    auto desc = reinterpret_cast<RL_DELAY_IMPORT_DESCRIPTOR*>(img->base + dd.VirtualAddress);
    for (; desc->Name; ++desc) {
        const BOOL attrsAreRva = (desc->Attributes & RL_DELAY_IMPORT_ATTR_RVA) != 0;
        auto dllName = reinterpret_cast<LPCSTR>(RlDelayAddrToPtr(img, desc->Name, attrsAreRva));
        if (!dllName || !*dllName)
            break;

        HMODULE h = RlLoadDependencyModuleA(dllName);
        if (!h)
            return STATUS_NOT_FOUND;

        auto lookup = reinterpret_cast<PIMAGE_THUNK_DATA>(RlDelayAddrToPtr(img, desc->DelayImportNameTable, attrsAreRva));
        auto iat    = reinterpret_cast<PIMAGE_THUNK_DATA>(RlDelayAddrToPtr(img, desc->DelayImportAddressTable, attrsAreRva));
        if (!iat)
            return STATUS_INVALID_IMAGE_FORMAT;
        if (!lookup)
            lookup = iat;

        NTSTATUS status = RlSnapThunkRange(h, lookup, iat, img->base);
        if (!NT_SUCCESS(status))
            return status;

        auto phmod = reinterpret_cast<HMODULE*>(RlDelayAddrToPtr(img, desc->ModuleHandleRVA, attrsAreRva));
        if (phmod)
            *phmod = h;
    }

    return STATUS_SUCCESS;
}

NTSTATUS RlInitTlsAndCallbacks(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);

    NTSTATUS status = RlTlsDiscover(img);
    if (!NT_SUCCESS(status)) return status;

    return RlTlsProcessAttach(img);
}

NTSTATUS RlApplyFinalProtections(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    auto sec = IMAGE_FIRST_SECTION(img->nt);
    for (WORD i = 0; i < img->nt->FileHeader.NumberOfSections; ++i, ++sec) {
        DWORD prot = PAGE_READONLY;
        const auto ch = sec->Characteristics;
        const bool exec = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
        const bool write= (ch & IMAGE_SCN_MEM_WRITE)   != 0;
        if (exec && write) prot = PAGE_EXECUTE_READWRITE;
        else if (exec)     prot = PAGE_EXECUTE_READ;
        else if (write)    prot = PAGE_READWRITE;
        DWORD old = 0;
        if (sec->Misc.VirtualSize) {
            VirtualProtect(img->base + sec->VirtualAddress, sec->Misc.VirtualSize, prot, &old);
        }
    }
    FlushInstructionCache(GetCurrentProcess(), img->base, img->nt->OptionalHeader.SizeOfImage);
    return STATUS_SUCCESS;
}

NTSTATUS RlRegisterUnwindInfo(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
#ifdef _WIN64
    if (img->unwind.registered)
        return STATUS_SUCCESS;

    auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!dd.VirtualAddress || !dd.Size)
        return STATUS_SUCCESS;

    auto table = reinterpret_cast<PRUNTIME_FUNCTION>(img->base + dd.VirtualAddress);
    DWORD count = dd.Size / sizeof(RUNTIME_FUNCTION);
    if (!count)
        return STATUS_SUCCESS;

    if (!RtlAddFunctionTable(table, count, reinterpret_cast<DWORD64>(img->base)))
        return STATUS_UNSUCCESSFUL;

    img->unwind.table = table;
    img->unwind.count = count;
    img->unwind.registered = TRUE;
#else
    UNREFERENCED_PARAMETER(img);
#endif
    return STATUS_SUCCESS;
}

NTSTATUS RlUnregisterUnwindInfo(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
#ifdef _WIN64
    if (img->unwind.registered && img->unwind.table) {
        if (!RtlDeleteFunctionTable(img->unwind.table))
            return STATUS_UNSUCCESSFUL;
    }
    img->unwind.table = nullptr;
    img->unwind.count = 0;
    img->unwind.registered = FALSE;
#else
    UNREFERENCED_PARAMETER(img);
#endif
    return STATUS_SUCCESS;
}

NTSTATUS RlCallDllMain(RL_IMAGE *img, DWORD reason)
{
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    if (!img->nt->OptionalHeader.AddressOfEntryPoint)
        return STATUS_SUCCESS;
    auto dllMain = reinterpret_cast<RL_DLLMAIN>(img->base + img->nt->OptionalHeader.AddressOfEntryPoint);
    if (!dllMain((HINSTANCE)img->base, reason, nullptr))
        return STATUS_DLL_INIT_FAILED;
    if (reason == DLL_PROCESS_ATTACH)
        img->dllmain_called = TRUE;
    else if (reason == DLL_PROCESS_DETACH)
        img->dllmain_called = FALSE;
    return STATUS_SUCCESS;
}

NTSTATUS RlLoadLibrary(_In_ RL_IMAGE *img, _In_opt_ void *target_base, _In_opt_ const RL_OPTIONS *options)
{
    RL_RETURN_IF_NOT(img && img->src_image.nt, STATUS_INVALID_PARAMETER);

    const RL_OPTIONS default_options = { TRUE, TRUE, TRUE };
    const RL_OPTIONS* opt = options ? options : &default_options;
    NTSTATUS status = STATUS_SUCCESS;

    if (!target_base)
    {
        const auto alloc_size = img->src_image.info.size + sizeof(RlAllocCanary);
        target_base = VirtualAlloc(nullptr, alloc_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!target_base)
            return STATUS_NO_MEMORY;
        void* end_of_image = (BYTE*)target_base + img->src_image.info.size;
        RlAllocCanary *canary_ptr = (RlAllocCanary*)end_of_image;
        RlInitAllocCanary(canary_ptr, target_base);
        if (!RlCheckAllocCanary(canary_ptr, target_base))
        {
            VirtualFree(target_base, 0, MEM_RELEASE);
            return STATUS_NO_MEMORY;
        }
        status = RlMapImageAt(img, target_base, alloc_size);
        img->info._reserved = end_of_image;
    }
    else
    {
        status = RlMapImageAt(img, target_base, img->src_image.info.size);
    }

    if (!NT_SUCCESS(status)) { LOGE("RlMapImageAt failed 0x%08X", status); goto fail; }

    status = RlApplyRelocations(img);
    if (!NT_SUCCESS(status)) { LOGE("Relocs failed 0x%08X", status); goto fail; }

    status = RlProcessLoadConfig(img);
    if (!NT_SUCCESS(status)) { LOGE("LoadConfig failed 0x%08X", status); goto fail; }

    status = RlBuildImportTable(img);
    if (!NT_SUCCESS(status)) { LOGE("IAT failed 0x%08X", status); goto fail; }

    if (opt->eager_delay_imports) {
        status = RlBuildDelayImportTable(img);
        if (!NT_SUCCESS(status)) { LOGE("Delay-IAT failed 0x%08X", status); goto fail; }
    }

    status = RlInitTlsAndCallbacks(img);
    if (!NT_SUCCESS(status)) { LOGE("TLS init failed 0x%08X", status); goto fail; }

    if (opt->protect_final) {
        status = RlApplyFinalProtections(img);
        if (!NT_SUCCESS(status)) { LOGE("Prot failed 0x%08X", status); goto fail; }
    }

    if (opt->register_unwind) {
        status = RlRegisterUnwindInfo(img);
        if (!NT_SUCCESS(status)) { LOGE("Unwind reg failed 0x%08X", status); goto fail; }
    }

    status = RlCallDllMain(img, DLL_PROCESS_ATTACH);
    if (!NT_SUCCESS(status)) { LOGE("Payload DllMain attach failed 0x%08X", status); goto fail; }

    return STATUS_SUCCESS;

fail:
    RlUnloadLibrary(img);
    return status;
}

NTSTATUS RlUnloadLibrary(__in RL_IMAGE *img)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);

    if (img->base && img->nt && img->dllmain_called) {
        NTSTATUS st = RlCallDllMain(img, DLL_PROCESS_DETACH);
        if (!NT_SUCCESS(st)) {
            LOGE("Payload DllMain detach failed 0x%08X", st);
        }
    }

    if (img->base && img->nt) {
        NTSTATUS st = RlTlsProcessDetach(img);
        if (!NT_SUCCESS(st)) {
            LOGE("TLS detach failed 0x%08X", st);
        }

        st = RlUnregisterUnwindInfo(img);
        if (!NT_SUCCESS(st)) {
            LOGE("Unwind unregister failed 0x%08X", st);
        }
    }

    const void* ptr = img->info._reserved;
    const RlAllocCanary *const canary = (const RlAllocCanary *)(ptr);
    if (img->base && ptr &&
        *(const unsigned short *)ptr == _rl_magic &&
        RlCheckAllocCanary(canary, img->base))
    {
        if (!VirtualFree((void *)img->base, 0, MEM_RELEASE))
        {
            LOGE("VirtualFree failed 0x%08X", GetLastError());
        }
    }

    img->base = nullptr;
    img->nt = nullptr;
    img->dos = nullptr;
    img->delta = 0;
    img->dllmain_called = FALSE;
    ZeroMemory(&img->info, sizeof(RL_IMG_INFO));
    ZeroMemory(&img->tls, sizeof(RL_TLS_STATE));
    img->tls.tls_index = TLS_OUT_OF_INDEXES;
    ZeroMemory(&img->unwind, sizeof(RL_UNWIND_STATE));

    return STATUS_SUCCESS;
}