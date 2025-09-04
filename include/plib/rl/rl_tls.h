// rl/include/rl/rl_tls.h
#pragma once
#include <windows.h>
#include "rl_loader.h"

#ifdef __cplusplus
extern "C" {
#endif


// 0) Descoberta: parse do TLS directory e preenchimento do RL_TLS_STATE
NTSTATUS RlTlsDiscover(RL_IMAGE* img);

// 1) Processo: ligar o módulo ao TLS global do Windows
NTSTATUS RlTlsProcessAttach(RL_IMAGE* img);

// 2) Thread: preparar/desmontar bloco TLS deste módulo para threads que usarão a DLL
NTSTATUS RlTlsThreadAttach(RL_IMAGE* img);
NTSTATUS RlTlsThreadDetach(RL_IMAGE* img);

// 3) Processo: detach final (callbacks + liberar índice)
NTSTATUS RlTlsProcessDetach(RL_IMAGE* img);

NTSTATUS RlTlsInvokeCallbacks(const RL_IMAGE* img,
                              DWORD reason);

#ifdef __cplusplus
}
#endif
