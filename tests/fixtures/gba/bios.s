@ BIOS calls, as the usual libraries wrap them: one SWI and a return.
        .cpu    arm7tdmi
        .syntax unified
        .text
        .thumb
        .macro  bios name, number
        .global \name
        .type   \name, %function
        .thumb_func
\name:  svc     \number
        bx      lr
        .size   \name, . - \name
        .endm

        bios    bios_vblank_wait, 0x05
        bios    bios_div, 0x06
        bios    bios_sqrt, 0x08
        bios    bios_cpu_set, 0x0b
        bios    bios_lz77_vram, 0x12

        .arm
        .global bios_div_arm
        .type   bios_div_arm, %function
bios_div_arm:
        push    {r4, lr}
        mov     r4, r1
        svc     0x060000
        add     r0, r0, r4
        pop     {r4, lr}
        bx      lr
        .size   bios_div_arm, . - bios_div_arm
