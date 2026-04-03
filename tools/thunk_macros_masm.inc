; -----------------------------------------------------------------------------
; thunk_macros.inc  —  macros para gerar thunks estáveis (x64/x86)
; -----------------------------------------------------------------------------
OPTION PROLOGUE:NONE
OPTION EPILOGUE:NONE

EXTERN g_reflect_blob:BYTE

; Apenas quando o lazy-init estiver ativo, expomos as dependências de init
IFDEF PROXY_INIT_LAZY
  EXTERN g_reflect_ready:BYTE
  EXTERN __rl_init_once:PROC
ENDIF

; ========================================
; x64 helpers
; ========================================
IFDEF RAX          ; detecta ml64 (x64)

; Convenções (Windows x64):
; - Caller garante 16B alignment antes do CALL; na entrada do callee, RSP%16==8.
; - Callee precisa realinhar (subtrair 8 mod 16) para chamar alguém.
; - Shadow space: 32 bytes (4 slots) antes de qualquer call.

SHADOW_SPACE     EQU 020h
SAVE_GP_SIZE     EQU 020h    ; RCX,RDX,R8,R9 (4 * 8)
SAVE_XMM_SIZE    EQU 060h    ; XMM0..XMM5 (6 * 16)
ALIGN_PAD        EQU 008h    ; para RSP%16==0 antes do CALL
FRAME_SIZE       EQU (SHADOW_SPACE + SAVE_GP_SIZE + SAVE_XMM_SIZE + ALIGN_PAD) ; = 0A8h

SAVE_VOLATILES_X64 MACRO
    sub     rsp, FRAME_SIZE
    ; salva GP voláteis
    mov     [rsp+20h], rcx
    mov     [rsp+28h], rdx
    mov     [rsp+30h], r8
    mov     [rsp+38h], r9
    ; salva XMM voláteis
    movdqu  [rsp+40h], xmm0
    movdqu  [rsp+50h], xmm1
    movdqu  [rsp+60h], xmm2
    movdqu  [rsp+70h], xmm3
    movdqu  [rsp+80h], xmm4
    movdqu  [rsp+90h], xmm5
ENDM

RESTORE_VOLATILES_X64 MACRO
    movdqu  xmm0, [rsp+40h]
    movdqu  xmm1, [rsp+50h]
    movdqu  xmm2, [rsp+60h]
    movdqu  xmm3, [rsp+70h]
    movdqu  xmm4, [rsp+80h]
    movdqu  xmm5, [rsp+90h]
    mov     rcx,  [rsp+20h]
    mov     rdx,  [rsp+28h]
    mov     r8,   [rsp+30h]
    mov     r9,   [rsp+38h]
    add     rsp,  FRAME_SIZE
ENDM

CALL_ENSURE_PROXY_INIT_X64 MACRO
  LOCAL after_init
  cmp     byte ptr [g_reflect_ready], 0
  jne     after_init
    SAVE_VOLATILES_X64
    call    __rl_init_once
    RESTORE_VOLATILES_X64
after_init:
ENDM

CALL_INIT_THUNK_X64 MACRO
  SAVE_VOLATILES_X64

  IFDEF PROXY_INIT_LAZY
    call    CALL_ENSURE_PROXY_INIT_X64
  ENDIF

  nop
    
  RESTORE_VOLATILES_X64
ENDM

ELSE  
; ========================================
; x86 helpers (ml)
; ========================================

SAVE_VOLATILES_X86 MACRO
    push    ecx
    push    edx
ENDM

RESTORE_VOLATILES_X86 MACRO
    pop     edx
    pop     ecx
ENDM

CALL_ENSURE_PROXY_INIT_X86 MACRO
  LOCAL after_init32
  cmp     byte ptr [g_reflect_ready], 0
  jne     after_init32
    SAVE_VOLATILES_X86
    call    __rl_init_once
    RESTORE_VOLATILES_X86
after_init32:
ENDM

CALL_INIT_THUNK_X86 MACRO
  SAVE_VOLATILES_X86

  IFDEF PROXY_INIT_LAZY
    CALL_ENSURE_PROXY_INIT_X86
  ENDIF

  nop

  RESTORE_VOLATILES_X86
ENDM

ENDIF ; RAX

; ========================================
; THUNK principal
; Uso: THUNK symbol_name, rva[, blob_symbol]
; ========================================
THUNK MACRO name:req, rva:req, blob:=<g_reflect_blob>
    PUBLIC name
name PROC
IFDEF RAX
    CALL_INIT_THUNK_X64
    lea     rax, blob
    add     rax, rva
    jmp     rax
ELSE
    CALL_INIT_THUNK_X86
    mov     eax, OFFSET blob
    add     eax, rva
    jmp     eax
ENDIF
name ENDP
ENDM