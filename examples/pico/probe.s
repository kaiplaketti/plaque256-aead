.syntax unified
.cpu cortex-m0plus
.thumb
.section .time_critical.probe,"ax",%progbits
.balign 4
.global probe
.type probe, %function
.thumb_func
@ int probe(action f, packet *p, void *aligned_top);
@ Untimed, single-core stack watermark. Keep interrupt frames off the test stack.
probe:
    push {r4-r6,lr}
    mov r4,sp
    mrs r5,PRIMASK
    cpsid i
    mov sp,r2
    mov r3,r0
    mov r0,r1
    blx r3
    mov sp,r4
    msr PRIMASK,r5
    pop {r4-r6,pc}
.size probe,.-probe
.section .note.GNU-stack,"",%progbits
