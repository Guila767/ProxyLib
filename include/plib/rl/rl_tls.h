// rl/include/rl/rl_tls.h
#pragma once
#include <windows.h>
#include "rl_loader.h"

#ifdef __cplusplus
extern "C" {
#endif


// 0) Discovery: parse TLS directory and fill RL_TLS_STATE
NTSTATUS RlTlsDiscover(RL_IMAGE* img);

// 1) Process: link module to Windows global TLS
NTSTATUS RlTlsProcessAttach(RL_IMAGE* img);

// 2) Thread: prepare/dismantle TLS block of this module for threads that will use the DLL
NTSTATUS RlTlsThreadAttach(RL_IMAGE* img);
NTSTATUS RlTlsThreadDetach(RL_IMAGE* img);

// 3) Process: final detach (callbacks + free index)
NTSTATUS RlTlsProcessDetach(RL_IMAGE* img);

NTSTATUS RlTlsInvokeCallbacks(const RL_IMAGE* img,
                              DWORD reason);

#ifdef __cplusplus
}
#endif
