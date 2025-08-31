; -----------------------------------------------------------------------------
; thunk_macros_nasm.inc — macros para gerar thunks estáveis (x64/x86)
; Conversão 1:1 do seu thunk_macros.inc (MASM) para NASM.
; -----------------------------------------------------------------------------

%ifndef THUNK_MACROS_NASM_INC
%define THUNK_MACROS_NASM_INC 1

; ------------------------------------------------------------------
; Declarações externas (iguais ao MASM)
; ------------------------------------------------------------------
extern g_reflect_blob

%ifdef PROXY_INIT_LAZY
  extern g_reflect_ready
  extern __rl_init_once
%endif

; -----------------------------------------------------------------------------
; x64 helpers (ativa quando montado com -f win64)
; -----------------------------------------------------------------------------
%if __BITS__ = 64

; Convenções (Windows x64):
; - Caller garante 16B alignment antes do CALL; ao entrar no callee, RSP%16==8.
; - Callee realinha (sub 8 mod 16) antes de chamar alguém.
; - Shadow space: 32 bytes (4 slots) antes de qualquer call.

%assign SHADOW_SPACE   0x20    ; 32
%assign SAVE_GP_SIZE   0x20    ; RCX,RDX,R8,R9 (4 * 8)
%assign SAVE_XMM_SIZE  0x60    ; XMM0..XMM5 (6 * 16)
%assign ALIGN_PAD      0x08    ; para RSP%16==0 antes do CALL
%assign FRAME_SIZE     (SHADOW_SPACE + SAVE_GP_SIZE + SAVE_XMM_SIZE + ALIGN_PAD) ; 0xA8

; salva RCX,RDX,R8,R9 e XMM0..XMM5, e realinha a pilha
%macro SAVE_VOLATILES_X64 0
    sub     rsp, FRAME_SIZE
    ; salva GP voláteis
    mov     [rsp+0x20], rcx
    mov     [rsp+0x28], rdx
    mov     [rsp+0x30], r8
    mov     [rsp+0x38], r9
    ; salva XMM voláteis
    movdqu  [rsp+0x40], xmm0
    movdqu  [rsp+0x50], xmm1
    movdqu  [rsp+0x60], xmm2
    movdqu  [rsp+0x70], xmm3
    movdqu  [rsp+0x80], xmm4
    movdqu  [rsp+0x90], xmm5
%endmacro

%macro RESTORE_VOLATILES_X64 0
    movdqu  xmm0, [rsp+0x40]
    movdqu  xmm1, [rsp+0x50]
    movdqu  xmm2, [rsp+0x60]
    movdqu  xmm3, [rsp+0x70]
    movdqu  xmm4, [rsp+0x80]
    movdqu  xmm5, [rsp+0x90]
    mov     rcx,  [rsp+0x20]
    mov     rdx,  [rsp+0x28]
    mov     r8,   [rsp+0x30]
    mov     r9,   [rsp+0x38]
    add     rsp,  FRAME_SIZE
%endmacro

%macro CALL_INIT_IF_NEEDED_X64 0
%ifdef PROXY_INIT_LAZY
    cmp     byte [rel g_reflect_ready], 0
    jne     %%after_init
      SAVE_VOLATILES_X64
      call    __rl_init_once
      RESTORE_VOLATILES_X64
%%after_init:
%endif
%endmacro

%else ; __BITS__ != 64
; -----------------------------------------------------------------------------
; x86 helpers (NASM -f win32)
; -----------------------------------------------------------------------------

%macro SAVE_VOLATILES_X86 0
    push    ecx
    push    edx
%endmacro

%macro RESTORE_VOLATILES_X86 0
    pop     edx
    pop     ecx
%endmacro

%macro CALL_INIT_IF_NEEDED_X86 0
%ifdef PROXY_INIT_LAZY
    cmp     byte [g_reflect_ready], 0
    jne     %%after_init32
      SAVE_VOLATILES_X86
      call    __rl_init_once
      RESTORE_VOLATILES_X86
%%after_init32:
%endif
%endmacro

%endif ; __BITS__

; -----------------------------------------------------------------------------
; THUNK principal
; Uso (mesma assinatura do MASM):
;   THUNK symbol_name, rva[, blob_symbol]
; blob_symbol é opcional; default: g_reflect_blob
; -----------------------------------------------------------------------------
%macro THUNK 2-3
    ; parâmetros:
    ;   %1 = name
    ;   %2 = rva (hex/dec aceito)
    ;   %3 = blob (opcional)
%if %0 = 2
  %define __blob g_reflect_blob
%else
  %define __blob %3
%endif

    global %1
    align 16
%1:
%if __BITS__ = 64
    CALL_INIT_IF_NEEDED_X64
    ; rax = &blob + rva ; usar RIP-relative para compat/MSVC/LLD/MinGW
    lea     rax, [rel __blob]
    add     rax, %2
    jmp     rax
%else
    CALL_INIT_IF_NEEDED_X86
    mov     eax, __blob
    add     eax, %2
    jmp     eax
%endif

  %undef __blob
%endmacro

%endif ; THUNK_MACROS_NASM_INC