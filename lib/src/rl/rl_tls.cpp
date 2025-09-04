#include <plib/rl/rl_loader.h>
#include <plib/rl/rl_tls.h>

static volatile LONG g_tlsReentry = 0;

NTSTATUS RlTlsDiscover(RL_IMAGE *img)
{
    RL_RETURN_IF_NOT(img && img->base && img->nt, STATUS_INVALID_PARAMETER);
    ZeroMemory(&img->tls, sizeof(img->tls));

    RL_TLS_STATE* const out = &img->tls;

    // 1) Localizar diretório TLS
    auto &dd = img->nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!dd.VirtualAddress || !dd.Size)
    {
        out->has_tls = FALSE;
        return STATUS_SUCCESS; // nada a fazer
    }
    out->has_tls = TRUE;

    // 2) Ler IMAGE_TLS_DIRECTORY (endereços já estão relocados, pois você já aplicou relocs)
#ifdef _WIN64
    auto tls = reinterpret_cast<PIMAGE_TLS_DIRECTORY64>(img->base + dd.VirtualAddress);
#else
    auto tls = reinterpret_cast<PIMAGE_TLS_DIRECTORY32>(img->base + dd.VirtualAddress);
#endif

    out->raw_start_va = reinterpret_cast<PVOID>(tls->StartAddressOfRawData);
    out->raw_end_va = reinterpret_cast<PVOID>(tls->EndAddressOfRawData);
    out->zero_fill = static_cast<SIZE_T>(tls->SizeOfZeroFill);
    out->p_index_va = reinterpret_cast<PVOID *>(tls->AddressOfIndex);
    out->callbacks_va = reinterpret_cast<PVOID *>(tls->AddressOfCallBacks);

    // 3) Tamanho do template (+ zero fill) e alinhamento (use algo seguro, p.ex. 16 em x64)s
    SIZE_T tpl = 0;
    if (out->raw_end_va >= out->raw_start_va)
    {
        tpl = (SIZE_T)((BYTE *)out->raw_end_va - (BYTE *)out->raw_start_va);
    }
    out->template_size = tpl + out->zero_fill;
    out->align = sizeof(void *) >= 8 ? 16 : 8; // ajuste se quiser ler de Characteristics/section

    return STATUS_SUCCESS;
}

NTSTATUS RlTlsProcessAttach(RL_IMAGE *img)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
    if (!img->tls.has_tls)
        return STATUS_SUCCESS;

    RL_TLS_STATE* const st = &img->tls;

    // 1) Alocar índice TLS do Windows
    DWORD idx = TlsAlloc();
    if (idx == TLS_OUT_OF_INDEXES)
        return STATUS_INSUFFICIENT_RESOURCES;
    st->tls_index = idx;

    // 2) Escrever índice em AddressOfIndex (é um DWORD mesmo em x64)
    DWORD oldProt = 0;
    if (st->p_index_va)
    {
        VirtualProtect(st->p_index_va, sizeof(DWORD), PAGE_READWRITE, &oldProt);
        *reinterpret_cast<DWORD *>(st->p_index_va) = idx;
        VirtualProtect(st->p_index_va, sizeof(DWORD), oldProt, &oldProt);
    }

    // 3) Criar bloco TLS para o THREAD ATUAL e setar no slot
    if (st->template_size)
    {
        SIZE_T size = st->template_size;
        // Alocar com alinhamento desejado (pode ser HeapAlloc simples; alinhe manualmente se precisar)
        BYTE *block = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + st->align);
        if (!block)
            return STATUS_INSUFFICIENT_RESOURCES;

        // Copiar template se existir
        SIZE_T tpl = (SIZE_T)((BYTE *)st->raw_end_va - (BYTE *)st->raw_start_va);
        if (tpl && st->raw_start_va)
        {
            memcpy(block, st->raw_start_va, tpl);
            // resto já está zerado pelo HEAP_ZERO_MEMORY
        }
        if (!TlsSetValue(idx, block))
        {
            HeapFree(GetProcessHeap(), 0, block);
            return STATUS_UNSUCCESSFUL;
        }
    }

    // 4) Callbacks TLS com DLL_PROCESS_ATTACH
    if (st->callbacks_va)
    {
        for (auto p = reinterpret_cast<PIMAGE_TLS_CALLBACK *>(st->callbacks_va); *p; ++p)
        {
            // PIMAGE_TLS_CALLBACK = void (*)(PVOID DllHandle, DWORD Reason, PVOID Reserved);
            (*p)((PVOID)img->base, DLL_PROCESS_ATTACH, nullptr);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlTlsThreadAttach(RL_IMAGE* img)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
    if (!img->tls.has_tls || img->tls.tls_index == TLS_OUT_OF_INDEXES)
        return STATUS_SUCCESS;

    const RL_TLS_STATE* const st = &img->tls;

    // 1) Alocar + copiar template para ESTE thread
    BYTE *block = nullptr;
    if (st->template_size)
    {
        block = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, st->template_size + st->align);
        if (!block)
            return STATUS_INSUFFICIENT_RESOURCES;

        SIZE_T tpl = (SIZE_T)((BYTE *)st->raw_end_va - (BYTE *)st->raw_start_va);
        if (tpl && st->raw_start_va)
            memcpy(block, st->raw_start_va, tpl);
    }
    if (!TlsSetValue(st->tls_index, block))
    {
        if (block)
            HeapFree(GetProcessHeap(), 0, block);
        return STATUS_UNSUCCESSFUL;
    }

    // 2) Callbacks TLS com DLL_THREAD_ATTACH
    if (st->callbacks_va)
    {
        for (auto p = reinterpret_cast<PIMAGE_TLS_CALLBACK *>(st->callbacks_va); *p; ++p)
        {
            (*p)(nullptr, DLL_THREAD_ATTACH, nullptr);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlTlsThreadDetach(RL_IMAGE *img)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
    if (!img->tls.has_tls || img->tls.tls_index == TLS_OUT_OF_INDEXES)
        return STATUS_SUCCESS;

    const RL_TLS_STATE* const st = &img->tls;

    // 1) Callbacks TLS com DLL_THREAD_DETACH
    if (st->callbacks_va)
    {
        for (auto p = reinterpret_cast<PIMAGE_TLS_CALLBACK *>(st->callbacks_va); *p; ++p)
        {
            (*p)(nullptr, DLL_THREAD_DETACH, nullptr);
        }
    }

    // 2) Liberar bloco TLS do thread (se houver) e limpar o slot
    void *block = TlsGetValue(st->tls_index); // ok mesmo se falhar; ERROR_INVALID_INDEX não se aplica
    if (block)
        HeapFree(GetProcessHeap(), 0, block);
    TlsSetValue(st->tls_index, nullptr);
    return STATUS_SUCCESS;
}

NTSTATUS RlTlsProcessDetach(RL_IMAGE *img)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
    if (!img->tls.has_tls)
        return STATUS_SUCCESS;

    RL_TLS_STATE* const st = &img->tls;

    // 1) Callbacks TLS com DLL_PROCESS_DETACH
    if (st->callbacks_va)
    {
        for (auto p = reinterpret_cast<PIMAGE_TLS_CALLBACK *>(st->callbacks_va); *p; ++p)
        {
            (*p)((PVOID)img->base, DLL_PROCESS_DETACH, nullptr);
        }
    }

    // 2) Liberar índice TLS
    if (st->tls_index != TLS_OUT_OF_INDEXES)
    {
        // (Qualquer bloco remanescente por thread deveria ter sido limpo em ThreadDetach)
        TlsFree(st->tls_index);
        st->tls_index = TLS_OUT_OF_INDEXES;
    }
    return STATUS_SUCCESS;
}

NTSTATUS RlTlsInvokeCallbacks(const RL_IMAGE *img,
                              DWORD reason)
{
    RL_RETURN_IF_NOT(img, STATUS_INVALID_PARAMETER);
    
    const RL_TLS_STATE *st = &img->tls;
    
    if (!st->has_tls)
        return STATUS_SUCCESS;

    if (InterlockedCompareExchange(&g_tlsReentry, 1, 0) != 0)
        return STATUS_SUCCESS;

    auto list = reinterpret_cast<PIMAGE_TLS_CALLBACK const *>(st->callbacks_va);
    for (auto p = list; *p; ++p)
    {
        __try
        {
            (*p)((PVOID)img->base, reason, nullptr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            InterlockedExchange(&g_tlsReentry, 0);
            return STATUS_UNSUCCESSFUL;
        }
    }
    InterlockedExchange(&g_tlsReentry, 0);
    return STATUS_SUCCESS;
}