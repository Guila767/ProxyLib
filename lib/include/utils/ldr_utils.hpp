#ifndef PLIB_UTILS_LDR_UTILS_H
#define PLIB_UTILS_LDR_UTILS_H

#include <cstdio>
#include <vector>
#include <algorithm>
#include <cstdint>

#include "wininternals.h"

// get stack limits for current thread: prefer GetCurrentThreadStackLimits, fallback to TEB
static void GetStackLimitsCurrentThread(uintptr_t &stackLow, uintptr_t &stackHigh)
{
    stackLow = stackHigh = 0;
    // Try Windows API (Win8.1+)
    typedef void(WINAPI * pGetCurrentThreadStackLimits)(PULONG_PTR, PULONG_PTR);
    HMODULE hK = GetModuleHandleW(L"kernel32.dll");
    if (hK)
    {
        pGetCurrentThreadStackLimits fn = (pGetCurrentThreadStackLimits)GetProcAddress(hK, "GetCurrentThreadStackLimits");
        if (fn)
        {
            ULONG_PTR low = 0, high = 0;
            fn(&low, &high);
            stackLow = (uintptr_t)low;
            stackHigh = (uintptr_t)high;
            return;
        }
    }

    // Fallback: read TEB->NtTib.StackBase and StackLimit
#if defined(_M_X64) || defined(__x86_64__)
    // On x64, TEB is at GS:[0]
    PNT_TIB tib = (PNT_TIB)__readgsqword(0x30); // __readgsqword from <intrin.h> or compiler intrinsic
    if (tib)
    {
        stackHigh = (uintptr_t)tib->StackBase;
        stackLow = (uintptr_t)tib->StackLimit;
    }
#else
    // x86 fallback (rare for x64 build) - omitted
#endif
}

// Build module ranges by walking PEB->Ldr->InLoadOrderModuleList
static bool BuildModuleRangesFromPEB(std::vector<std::pair<uintptr_t, uintptr_t>> &outRanges)
{
    outRanges.clear();

    PPEB peb = (PPEB)NtCurrentTeb()->ProcessEnvironmentBlock;
    if (!peb)
        return false;
    PEB_LDR_DATA *ldr = (PEB_LDR_DATA *)peb->Ldr;
    if (!ldr)
        return false;

    LIST_ENTRY *head = &ldr->InLoadOrderModuleList;
    LIST_ENTRY *cur = head->Flink;
    int safety = 0;
    while (cur != head && cur && safety++ < 65536)
    {
        // The LIST_ENTRY is embedded at start of LDR_DATA_TABLE_ENTRY
        LDR_DATA_TABLE_ENTRY ent = CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        uintptr_t base = (uintptr_t)ent->DllBase;
        uintptr_t end = base + (uintptr_t)ent->SizeOfImage;
        if (base != 0 && end > base)
        {
            outRanges.emplace_back(base, end);
        }
        cur = cur->Flink;
    }
    // sort for binary search
    std::sort(outRanges.begin(), outRanges.end());
    return true;
}

static bool AddrInRanges(const std::vector<std::pair<uintptr_t, uintptr_t>> &ranges, uintptr_t addr)
{
    size_t l = 0, r = ranges.size();
    while (l < r)
    {
        size_t m = (l + r) >> 1;
        if (addr < ranges[m].first)
            r = m;
        else if (addr >= ranges[m].second)
            l = m + 1;
        else
            return true;
    }
    return false;
}

static bool IsExecutableMemory(uintptr_t addr)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == 0)
        return false;
    DWORD prot = mbi.Protect;
    if ((prot & PAGE_EXECUTE) || (prot & PAGE_EXECUTE_READ) || (prot & PAGE_EXECUTE_READWRITE) || (prot & PAGE_EXECUTE_WRITECOPY))
        return true;
    // Some mapped images report PAGE_READONLY but are MEM_IMAGE; check type
    if (mbi.Type == MEM_IMAGE)
        return true;
    return false;
}

int ScanCurrentThreadStackUsingPEB(bool verbose = true)
{
    uintptr_t stackLow = 0, stackHigh = 0;
    GetStackLimitsCurrentThread(stackLow, stackHigh);
    if (stackLow == 0 || stackHigh == 0)
    {
        if (verbose)
            printf("Falha ao obter limites da pilha\n");
        return -1;
    }

    // build module ranges via PEB
    std::vector<std::pair<uintptr_t, uintptr_t>> modRanges;
    if (!BuildModuleRangesFromPEB(modRanges))
    {
        if (verbose)
            printf("Falha ao ler PEB->Ldr\n");
        return -1;
    }

    // current rsp (address of a local var)
    volatile uint8_t local;
    uintptr_t rsp = (uintptr_t)&local;

    // ensure we scan within [stackLow, stackHigh)
    uintptr_t scanStart = rsp;
    if (scanStart < stackLow)
        scanStart = stackLow;
    uintptr_t scanEnd = stackHigh;
    const size_t step = sizeof(uintptr_t);

    int suspicious = 0;
    const int MAX_REPORT = 64;
    for (uintptr_t p = scanStart; p + step <= scanEnd; p += step)
    {
        uintptr_t val = *(uintptr_t *)p;
        if (val == 0)
            continue;
        // skip pointers into stack region (not code)
        if (val >= stackLow && val < stackHigh)
            continue;
        // check it's in executable memory
        if (!IsExecutableMemory(val))
            continue;
        // if not in PEB module ranges -> suspicious
        if (!AddrInRanges(modRanges, val))
        {
            suspicious++;
            if (verbose && suspicious <= MAX_REPORT)
            {
                printf("[SUS] stack @ %p -> exec at %p\n", (void *)p, (void *)val);
            }
            else if (suspicious == MAX_REPORT + 1)
            {
                printf("... mais ocorrencias omitidas ...\n");
            }
        }
    }

    if (verbose)
        printf("Scan done. suspeitos=%d\n", suspicious);
    return suspicious;
}

#endif // PLIB_UTILS_LDR_UTILS_H