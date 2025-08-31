#include <rl/rl_loader.h>
#include <rl/rl_tls.h>

#include <memory>
#include <cstring>
#include <string>
#include <string_view>
#include <algorithm>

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

#ifdef _DEBUG
#define RL_ASSERT(expr) do { if (!(expr)) { __debugbreak(); } } while (0)
#else
#define RL_ASSERT(expr) do { if (!(expr)) { /* handle assertion failure */ } } while (0)
#endif

void RlZero(RL_IMAGE* img) {
    if (!img) return;
    std::memset(img, 0, sizeof(*img));
}

void RlFreeLoadedImage(RL_IMAGE* img) {
    if (!img) return;
    if (img->src_is_image) {
        FreeLibrary(img->src_image.image);
        img->src_image.image = nullptr;
    } else {
        VirtualFree(img->src_image.buffer, 0, MEM_RELEASE);
        img->src_image.buffer = nullptr;
    }
    img->src_size = 0;
}

NTSTATUS RlLoadImageFromFileA(LPCSTR path, RL_IMAGE* img_out) {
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

    img_out->src_image.buffer  = buf;
    img_out->src_is_image       = false;
    img_out->src_size           = size;
    img_out->dos                = reinterpret_cast<PIMAGE_DOS_HEADER>(buf);
    img_out->nt                 = nt;
    img_out->reserve_size       = nt->OptionalHeader.SizeOfImage;
    img_out->delta              = 0;
    img_out->base               = nullptr;
    return STATUS_SUCCESS;
}

NTSTATUS RlLoadKnownDll(LPCSTR dllName, RL_IMAGE* img_out) {
    RL_RETURN_IF_NOT(dllName && img_out, STATUS_INVALID_PARAMETER);
    RlZero(img_out);

    auto abs_path = Sys32Path(std::string_view(dllName));
    HMODULE mod = LoadLibraryExA(
        abs_path.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_SYSTEM32 | DONT_RESOLVE_DLL_REFERENCES
    );
    if (!mod) return STATUS_NOT_FOUND;

    auto base = reinterpret_cast<BYTE*>(mod);
    auto dos  = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { FreeLibrary(mod); return STATUS_INVALID_IMAGE_FORMAT; }
    auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { FreeLibrary(mod); return STATUS_INVALID_IMAGE_FORMAT; }

    img_out->src_image.image = mod;           // será liberado por FreeLibrary
    img_out->src_is_image     = true;
    img_out->src_size         = nt->OptionalHeader.SizeOfImage;
    img_out->dos              = dos;
    img_out->nt               = nt;
    img_out->reserve_size     = nt->OptionalHeader.SizeOfImage;
    img_out->delta            = 0;
    img_out->base             = nullptr;
    return STATUS_SUCCESS;
}

// ---- Phase 1: map/copy into target_base ----
NTSTATUS RlMapImageAt(RL_IMAGE* img, void* target_base, size_t target_size) {
    RL_RETURN_IF_NOT(img && img->nt && target_base, STATUS_INVALID_PARAMETER);

    // Base da origem (única)
    const BYTE* src_bytes = img->src_is_image
        ? reinterpret_cast<const BYTE*>(img->src_image.image)  // SEC_IMAGE
        : img->src_image.buffer;                                // bytes crus
    if (!src_bytes) return STATUS_INVALID_PARAMETER;

    BYTE* dst_base = reinterpret_cast<BYTE*>(target_base);
    const SIZE_T size_image = img->nt->OptionalHeader.SizeOfImage;
    const SIZE_T size_headers = img->nt->OptionalHeader.SizeOfHeaders;
    const SIZE_T file_align = img->nt->OptionalHeader.FileAlignment;

    // 0) o blob precisa caber a imagem inteira
    if (target_size < size_image) return STATUS_BUFFER_TOO_SMALL;

    // 1) headers
    std::memcpy(dst_base, src_bytes, size_headers);

    // 2) seções
    auto sec = IMAGE_FIRST_SECTION(img->nt);
    for (WORD i = 0; i < img->nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const DWORD va = sec->VirtualAddress;
        const DWORD raw = sec->SizeOfRawData;
        const DWORD virt = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : raw;

        // bound por imagem (não por blob; o blob já foi validado)
        RL_ASSERT((SIZE_T)va + (SIZE_T)virt <= size_image);

        BYTE* dst = dst_base + va;
        const BYTE* src = nullptr;
        SIZE_T      to_copy = 0;

        if (img->src_is_image) {
            // origem em layout de imagem (VA)
            src = src_bytes + va;  // <<< usa a base correta
            SIZE_T raw_aligned = AlignUp((SIZE_T)raw, (SIZE_T)file_align);
            to_copy = raw ? std::min<SIZE_T>(virt, raw_aligned) : 0;
        }
        else {
            // origem em layout de arquivo (RAW)
            src = (raw && sec->PointerToRawData) ? (src_bytes + sec->PointerToRawData) : nullptr;
            to_copy = (src ? std::min<SIZE_T>(raw, virt) : 0);
        }

        if (to_copy) std::memcpy(dst, src, to_copy);
        if (virt > to_copy) std::memset(dst + to_copy, 0, virt - to_copy);
    }

    // 3) base/delta
    img->base = dst_base;
    ULONG_PTR ref_base = img->src_is_image
        ? (ULONG_PTR)src_bytes          // base real da imagem-fonte (já relocada)
        : (ULONG_PTR)img->nt->OptionalHeader.ImageBase;
    img->delta = (ULONG_PTR)img->base - ref_base;

    return STATUS_SUCCESS;
}

// ---- Phase 2: relocations ----
NTSTATUS RlApplyRelocations(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    ULONG_PTR delta = img->delta;
    if (!delta) return STATUS_SUCCESS; // nothing to do

    auto& opt = img->nt->OptionalHeader;
    if (!opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress ||
        !opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        // No relocations present but we need to move -> fail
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
                    SHORT addend = (SHORT)(entries[++i] & 0x0FFF);  // addend 16-bit, *signed*
                    auto p = reinterpret_cast<PUSHORT>(fix);
                    // forma típica: ((HIGH<<16) + addend + delta32) >> 16
                    DWORD v = (DWORD(*p) << 16);
                    v += (DWORD)delta + (LONG)addend;
                    *p = USHORT(v >> 16);
                } break;
                case IMAGE_REL_BASED_MIPS_JMPADDR:
                default: return STATUS_NOT_SUPPORTED;
            }
        }
        reloc_base += block->SizeOfBlock;
    }
    return STATUS_SUCCESS;
}

// ---- Phase 3: imports ----
static FARPROC RlSnapOne(HMODULE h, IMAGE_THUNK_DATA* orig, BYTE* baseAddress) {
    if (orig->u1.Ordinal & IMAGE_ORDINAL_FLAG) {
        WORD ordinal = (WORD)(orig->u1.Ordinal & 0xFFFF);
        return GetProcAddress(h, MAKEINTRESOURCEA(ordinal));
    } else {
        // auto ibn = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(((BYTE*)first) + (orig->u1.AddressOfData - first->u1.AddressOfData));
        PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)(baseAddress + orig->u1.AddressOfData);
        return GetProcAddress(h, (LPCSTR)importByName->Name);
    }
}

NTSTATUS RlBuildImportTable(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    auto& dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dd.VirtualAddress || !dd.Size) return STATUS_SUCCESS; // nothing

    auto desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(img->base + dd.VirtualAddress);
    for (; desc->Name; ++desc) {
        LPCSTR dllName = reinterpret_cast<LPCSTR>(img->base + desc->Name);
        HMODULE h = LoadLibraryExA(dllName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!h) h = LoadLibraryA(dllName);
        if (!h) return STATUS_NOT_FOUND;

        auto orig  = (desc->OriginalFirstThunk)
            ? reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->OriginalFirstThunk)
            : reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->FirstThunk);

        auto iat = reinterpret_cast<PIMAGE_THUNK_DATA>(img->base + desc->FirstThunk);

        DWORD oldProt = 0;
        // VirtualProtect(first, sizeof(void*) * 4096, PAGE_READWRITE, &oldProt); // over-shoot a page; simple POC
        for (; orig->u1.AddressOfData; ++orig, ++iat) {
            FARPROC p = RlSnapOne(h, orig, img->base); // helper
            if (!p) return STATUS_PROCEDURE_NOT_FOUND;
            iat->u1.Function = reinterpret_cast<ULONGLONG>(p);
        }
        // VirtualProtect(iat, sizeof(void*) * 4096, oldProt, &oldProt);
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlBuildDelayImportTable(RL_IMAGE* img) {
    // TODO: walk IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT like normal imports and fill the delay-IAT.
    // For a POC you can return STATUS_SUCCESS if you don't need delay-load yet.
    return STATUS_SUCCESS;
}

// ---- Phase 4: TLS ----
NTSTATUS RlInitTlsAndCallbacks(RL_IMAGE* img) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    if (!img->tls) img->tls = new RL_TLS_STATE;

    // 1) Inicializar estado TLS
    NTSTATUS status = RlTlsDiscover(img, img->tls);
    if (!NT_SUCCESS(status)) return status;

    // 2) Chamar callbacks TLS com o motivo fornecido
    return RlTlsProcessAttach(img, img->tls);
}

// ---- Phase 5: protections & unwind ----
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

NTSTATUS RlRegisterUnwindInfo(RL_IMAGE* /*img*/) {
#ifdef _WIN64
    // TODO: Build and register a function table with RtlAddFunctionTable for reliable unwinding.
#endif
    return STATUS_SUCCESS;
}

NTSTATUS RlUnregisterUnwindInfo(RL_IMAGE* /*img*/) {
#ifdef _WIN64
    // TODO: Call RtlDeleteFunctionTable if you registered one.
#endif
    return STATUS_SUCCESS;
}

// ---- Phase 6: entrypoint ----
NTSTATUS RlCallDllMain(RL_IMAGE* img, DWORD reason) {
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    if (!img->nt->OptionalHeader.AddressOfEntryPoint) return STATUS_SUCCESS;
    auto dllMain = reinterpret_cast<RL_DLLMAIN>(img->base + img->nt->OptionalHeader.AddressOfEntryPoint);
    if (!dllMain((HINSTANCE)img->base, reason, nullptr)) return STATUS_DLL_INIT_FAILED;
    return STATUS_SUCCESS;
}
