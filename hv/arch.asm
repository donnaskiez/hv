title  "Arch"

; Module Name:
;
;   arch.asm
;
; Abstract:
;
;	Implements a variety of Intel x86 specific functions, ranging from custom intrinsic
;	functions to core vmx operations such as exit handling, vmx initiation and vmx 
;	termination.
;

;	The list of custom instrinsic functions. These are required if the Microsoft included
;	intrin.h file does not provide an equivalent intrinsic.

PUBLIC __readcs
PUBLIC __readds
PUBLIC __reades
PUBLIC __readss
PUBLIC __readfs
PUBLIC __readgs
PUBLIC __readldtr
PUBLIC __readtr
PUBLIC __writemsr
PUBLIC __lgdt
PUBLIC __lar
PUBLIC __sgdt

; Wrapper function for the vmcall instruction. 

PUBLIC __vmx_vmcall

; Core vmx handler functions, which include the initiation of vmx operation, handling of 
; vm-exits and termination of vmx operation.

PUBLIC HvArchVirtualiseCoreStub
PUBLIC HvArchVmExitHandler
PUBLIC HvArchRestoreState

; External functions required to be linked against this file.

EXTERN HvDispHandleVmExit:PROC
EXTERN HvVmxVirtualiseCore:PROC
EXTERN HvVmxGuestReadRip:PROC
EXTERN HvVmxGetVcpu:PROC
EXTERN HvDispDebugLoadRootRegState:PROC
EXTERN HvDispDebugStoreRootRegState:PROC

VMX_VCPU_STATE_OFF			EQU 0
VMX_VCPU_STATE_RUNNING		EQU 1
VMX_VCPU_STATE_TERMINATING	EQU 2
VMX_VCPU_STATE_TERMINATED	EQU 3

GUEST_CONTEXT_GS_DR7		EQU 60h
GUEST_CONTEXT_GS_RFLAGS		EQU 68h
GUEST_CONTEXT_GS_RSP		EQU 70h
GUEST_CONTEXT_PAD0			EQU 118h

.code _text

;
;	Reserve the 32 byte shadow space
;

RESERVE_SHADOW_SPACE macro

	sub rsp, 20h

endm

;
;	Release the shadow space previously reserved via RESERVE_SHADOW_SPACE.
;

RELEASE_SHADOW_SPACE macro

	add rsp, 20h

endm

; 
;	Save general purpose registers to the stack, matching our GUEST_CONTEXT structure
;

SAVE_GP macro

	push r15
	push r14
	push r13
	push r12
	push r11
	push r10
	push r9
	push r8        
	push rdi
	push rsi
	push rbp
	push rbx
	push rdx
	push rcx
	push rax

endm

; 
;	Restores general purpose registers, previously saved via the SAVE_GP macro
;

RESTORE_GP macro

	pop rax
	pop rcx
	pop rdx
	pop rbx
	pop rbp
	pop rsi
	pop rdi 
	pop r8
	pop r9
	pop r10
	pop r11
	pop r12
	pop r13
	pop r14
	pop r15

endm

;
;	Save the floating point registers to the stack
;
;   NB: Requires a 16 byte aligned rsp
;

SAVE_FP macro

	sub     rsp, 96
	movups  xmmword ptr [rsp +  0h], xmm0
	movups  xmmword ptr [rsp + 10h], xmm1
	movups  xmmword ptr [rsp + 20h], xmm2
	movups  xmmword ptr [rsp + 30h], xmm3
	movups  xmmword ptr [rsp + 40h], xmm4
	movups  xmmword ptr [rsp + 50h], xmm5

endm

;
;	Restore the previously saved floating point registers.
;

RESTORE_FP macro

	movups  xmm0, xmmword ptr [rsp +  0h]
	movups  xmm1, xmmword ptr [rsp + 10h]
	movups  xmm2, xmmword ptr [rsp + 20h]
	movups  xmm3, xmmword ptr [rsp + 30h]
	movups  xmm4, xmmword ptr [rsp + 40h]
	movups  xmm5, xmmword ptr [rsp + 50h]
	add     rsp, 96

endm

;
;	Saves the debug registers
;

SAVE_DEBUG macro

	mov rax, dr6
	push rax
	mov rax, dr3
	push rax
	mov rax, dr2
	push rax
	mov rax, dr1
	push rax
	mov rax, dr0
	push rax

endm

;
;	Restore the debug registers
;

RESTORE_DEBUG macro

	pop rax
	mov dr0, rax
	pop rax
	mov dr1, rax
	pop rax
	mov dr2, rax
	pop rax
	mov dr3, rax
	pop rax
	mov dr6, rax

endm

;++
;
; VOID
; HvArchVmExitHandler ()
;
; Routine Description:
;
;	This routine is jumped to by the CPU on a vm-exit. It handles the saving of
;	guest state, handling of the vm-exit and restoring the guest state. It also 
;	optionally exits vmx operation.
;
; Arguments:
;
;	None.
;
; Return Value:
;
;   None.
;
;--

HvArchVmExitHandler PROC

	; pad0 for 16 byte alignment
	sub rsp, 8

	SAVE_GP
	SAVE_DEBUG

	; gs.rsp
	sub rsp, 8

	;gs.rflags
	sub rsp, 8

	; gs.dr7
	sub rsp, 8

	SAVE_FP

	; Load the saved root debug register state after saving the guest 
	; debug register state. This ensures 2 things:
	;
	;	1. The guest does not receive leaked root values
	;	2. The continuous debug state remains valid across vmexits
	;	   and entries. (mostly)
	;
	; Its important to note that this assumes that ExitControls->SaveDebugControls
	; and EntryControls->LoadDebugControls are both TRUE as we only save dr0-dr7 reg
	; state and not the msr for the guest.
	;
	; To ensure correct debugging, only once we have loaded the root debug state
	; can debugging function correctly.

	RESERVE_SHADOW_SPACE
	call HvDispDebugLoadRootRegState
	RELEASE_SHADOW_SPACE

	; first argument for our exit handler is the guest register state, 
	; so store the base of the stack in rcx

	mov rcx, rsp
	RESERVE_SHADOW_SPACE
	call HvDispHandleVmExit		
	RELEASE_SHADOW_SPACE

	; check if the return value from our exit dispatcher is 1 (true)

	cmp al, 1			
	je ExitVmx	
	
	; Store the final values of the root debug register state before we restore
	; the guests debug register state. This will allow us to reload the root
	; debug state on the next vmexit.

	RESERVE_SHADOW_SPACE
	call HvDispDebugStoreRootRegState
	RELEASE_SHADOW_SPACE

	RESTORE_FP
	
	; dr7
	add rsp, 8

	; flags
	add rsp, 8

	; rsp
	add rsp, 8

	RESTORE_DEBUG
	RESTORE_GP

	; pad0
	add rsp, 8

	vmresume					
	
HvArchVmExitHandler ENDP

;++
;
; VOID
; ExitVmx ()
;
; Routine Description:
;
;	Routine is invoked by our exit handler if we are to exit vmx operation.
;
; Arguments:
;
;	None.
;
; Return Value:
;
;   None.
;
;--

ExitVmx PROC

	RESERVE_SHADOW_SPACE
	call HvVmxGetVcpu
	RELEASE_SHADOW_SPACE
	mov dword ptr [rax], VMX_VCPU_STATE_TERMINATED

	RESERVE_SHADOW_SPACE
	call HvVmxGuestReadRip
	RELEASE_SHADOW_SPACE

	; write back guest rsp, flags and dr7 at the
	; top of the guest stack since we won't be
	; running vmresume

	mov rcx, [rsp + GUEST_CONTEXT_GS_RSP]
	sub rcx, 18h
	mov [rcx + 10h], rax ; guest rip
	mov rax, [rsp + GUEST_CONTEXT_GS_RFLAGS]
	mov [rcx + 8], rax
	mov rax, [rsp + GUEST_CONTEXT_GS_DR7]
	mov [rcx], rax

	; store the now prepared guest stack into pad0
	; so we can pop it into rsp after we restore GPs

	mov [rsp + GUEST_CONTEXT_PAD0], rcx

	RESTORE_FP

	; we've already copied any state previously
	; set by the processor by vmresume onto
	; the guests stack

	add rsp, 18h

	RESTORE_DEBUG
	RESTORE_GP
	
	; pop pad0 into rsp, we are now on the
	; guests stack

	pop rsp

	; we can't write directly to dr7 from memory, so
	; use rax as a temporary store

	xchg rax, [rsp]
	mov dr7, rax
	pop rax
	popfq
	ret

ExitVmx ENDP

;++
;
; VOID
; HvArchVirtualiseCoreStub ()
;
; Routine Description:
;
;	Store the guests current state and call HvVmxVirtualiseCore, which will
;	initiate vmx operation on the current core. This routine is executed
;	at IRQL = IPI_LEVEL.
;
; Arguments:
;
;	None.
;
; Return Value:
;
;   None.
;
;--

HvArchVirtualiseCoreStub PROC PUBLIC

	SAVE_GP
	SAVE_DEBUG

	sub rsp, 28h
	mov rdx, rsp
	call HvVmxVirtualiseCore	

	; We should never reach this ret instruction. If we do, HvVmxVirtualiseCore will
	; log the error and set the vcpu's vmm_state->state to terminated.

	ret

HvArchVirtualiseCoreStub ENDP 

;++
;
; VOID
; HvArchRestoreState ()
;
; Routine Description:
;
;	Restores the initial guest state previously saved via 
;	HvArchVirtualiseCoreStub. At this point we are executing as the guest.
;
; Arguments:
;
;	None.
;
; Return Value:
;
;   None.
;
;--

HvArchRestoreState PROC

	call HvVmxGetVcpu
	mov [rax], dword ptr VMX_VCPU_STATE_RUNNING
	add rsp, 28h

	RESTORE_DEBUG
	RESTORE_GP
	ret
	
HvArchRestoreState ENDP

;++
;
; UINT64
; __readcs ()
;
; Routine Description:
;
;   Reads the value of the CS (Code Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   rax - The value of the CS register.
;
;--

__readcs PROC

    mov rax, cs        
    ret                

__readcs ENDP

;++
;
; UINT64
; __readds ()
;
; Routine Description:
;
;   Reads the value of the DS (Data Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   rax - The value of the DS register.
;
;--

__readds PROC

    mov rax, ds        
    ret                

__readds ENDP

;++
;
; UINT64
; __reades ()
;
; Routine Description:
;
;   Reads the value of the ES (Extra Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;	rax - The value of the ES register.
;
;--

__reades PROC

    mov rax, es     
    ret                

__reades ENDP

;++
;
; UINT64
; __readss ()
;
; Routine Description:
;
;   Reads the value of the SS (Stack Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   The value of the SS register.
;
;--

__readss PROC

    mov rax, ss        
    ret                

__readss ENDP

;++
;
; UINT64
; __readfs ()
;
; Routine Description:
;
;   Reads the value of the FS (FS Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   The value of the FS register.
;
;--

__readfs PROC

    mov rax, fs        
    ret               

__readfs ENDP

;++
;
; UINT64
; __readgs ()
;
; Routine Description:
;
;   Reads the value of the GS (GS Segment) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   The value of the GS register.
;
;--

__readgs PROC

    mov rax, gs        
    ret               

__readgs ENDP

;++
;
; UINT64
; __readldtr ()
;
; Routine Description:
;
;   Reads the value of the LDTR (Local Descriptor Table Register) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   The value of the LDTR register.
;
;--

__readldtr PROC

    sldt rax            ; Load the value of the LDTR register into RAX
    ret                ; Return to the caller

__readldtr ENDP

;++
;
; UINT64
; __readtr ()
;
; Routine Description:
;
;   Reads the value of the TR (Task Register) register.
;
; Arguments:
;
;   None.
;
; Return Value:
;
;   The value of the TR register.
;
;--

__readtr PROC

    str rax            
    ret                

__readtr ENDP

;++
;
; VOID
; __writemsr (IN UINT64 Value)
;
; Routine Description:
;
;   Writes the value specified in RDX:RAX to the specified Model-Specific 
;	Register (MSR).
;
; Arguments:
;
;   Value - The value to write to the MSR.
;
; Return Value:
;
;   None.
;
;--

__writemsr PROC

    mov rax, rdx        
    shr rdx, 32        
    wrmsr               
    ret                 

__writemsr ENDP

;++
;
; VOID
; __lgdt (IN PVOID BaseAddress)
;
; Routine Description:
;
;   Loads the Global Descriptor Table (GDT) register with the descriptor table 
;	located at the specified address.
;
; Arguments:
;
;   BaseAddress - The address of the GDT descriptor table.
;
; Return Value:
;
;   None.
;
;--

__lgdt PROC

    lgdt fword ptr [rcx]    
    ret                    

__lgdt ENDP


;++
;
; HVSTATUS INLINE
; __vmx_vmcall(_In_ UINT64 HypercallId,
;              _In_ UINT64 OptionalParam1,
;              _In_ UINT64 OptionalParam2,
;              _In_ UINT64 OptionalParam3);
;
; Routine Description:
;
;   Executes a VM call instruction (VMCALL) to transition from VMX non-root operation 
;	to VMX root operation.
;
; Arguments:
;
;   HypercallId   - The number specifying the hypercall id.
;   OptionalParam1 - The first optional parameter for the VM call.
;   OptionalParam2 - The second optional parameter for the VM call.
;   OptionalParam3 - The third optional parameter for the VM call.
;
; Return Value:
;
;   HV_STATUS - The status of the VM call execution.
;
;--

__vmx_vmcall PROC
    
    pushfq      
    vmcall      
    popfq      
    ret         

__vmx_vmcall ENDP

;++
;
; UINT64
; __lar (IN UINT64 Selector)
;
; Routine Description:
;
;   Loads Access Rights byte (AR byte) of a segment descriptor into RAX based 
;	on the selector in RCX.
;
; Arguments:
;
;   Selector - The segment selector to load the access rights rom
;
; Return Value:
;
;   The AR byte of the segment descriptor.
;
;--

__lar PROC

    lar rax, rcx     
    ret              

__lar ENDP

;++
;
; VOID
; __sgdt (IN PVOID BaseAddress)
;
; Routine Description:
;
;   Stores the contents of the Global Descriptor Table (GDT) register at the 
;	specified address.
;
; Arguments:
;
;   BaseAddress - The address where the GDT contents will be stored.
;
; Return Value:
;
;   None.
;
;--

__sgdt PROC
    
    sgdt [rcx]   
    ret           

__sgdt ENDP


END