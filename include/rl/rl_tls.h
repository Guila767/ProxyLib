// rl/include/rl/rl_tls.h
#pragma once
#include <windows.h>
#include "rl_status.h"
#include "rl_loader.h"   // RL_IMAGE

#ifdef __cplusplus
extern "C" {
#endif

// Estado de TLS por imagem mapeada
typedef struct RL_TLS_STATE {
    BOOL        has_tls;          // existe diretório TLS?
    DWORD       tls_index;        // índice alocado via TlsAlloc (process-scope)
    SIZE_T      template_size;    // (End - Start) + SizeOfZeroFill
    SIZE_T      align;            // alinhamento desejado (opcional: >= 8/16)
    PVOID       raw_start_va;     // VA (relocado) StartAddressOfRawData
    PVOID       raw_end_va;       // VA EndAddressOfRawData
    SIZE_T      zero_fill;        // SizeOfZeroFill
    PVOID*      p_index_va;       // VA onde escrever o índice (AddressOfIndex)
    PVOID*      callbacks_va;     // VA do array NULL-terminated de callbacks
} RL_TLS_STATE;

// 0) Descoberta: parse do TLS directory e preenchimento do RL_TLS_STATE
NTSTATUS RlTlsDiscover(RL_IMAGE* img, RL_TLS_STATE* out);

// 1) Processo: ligar o módulo ao TLS global do Windows
NTSTATUS RlTlsProcessAttach(RL_IMAGE* img, RL_TLS_STATE* st);

// 2) Thread: preparar/desmontar bloco TLS deste módulo para threads que usarão a DLL
NTSTATUS RlTlsThreadAttach(RL_IMAGE* img, const RL_TLS_STATE* st);
NTSTATUS RlTlsThreadDetach(RL_IMAGE* img, const RL_TLS_STATE* st);

// 3) Processo: detach final (callbacks + liberar índice)
NTSTATUS RlTlsProcessDetach(RL_IMAGE* img, RL_TLS_STATE* st);

NTSTATUS RlTlsInvokeCallbacks(const RL_IMAGE* img,
                              DWORD reason);

#ifdef __cplusplus
}
#endif
