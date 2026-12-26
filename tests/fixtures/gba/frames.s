@ The "frames" image: far jumps in functions with large frames, veneers to
@ work RAM, calls under a condition, loads that are not aligned, and functions
@ no call or pointer leads to. Written for zword's tests; the code follows
@ what GCC and the GNU linker write, and nothing is derived from an existing
@ ROM.
        .cpu    arm7tdmi
        .syntax unified

        .macro  thumb_fn name
        .thumb
        .align  2
        .type   \name, %function
        .thumb_func
\name:
        .endm
        .macro  arm_fn name
        .arm
        .align  2
        .type   \name, %function
\name:
        .endm

        .section .start, "ax", %progbits
        .arm
        .global _start
        .type   _start, %function
_start: b       boot
        .space  156, 0                          @ boot logo: left blank on purpose
        .ascii  "ZWORDFRAMES\0"                @ title
        .ascii  "ZWFE"                          @ game code
        .ascii  "ZW"                            @ maker code
        .byte   0x96, 0, 0                      @ fixed value, unit, device
        .space  7, 0
        .byte   3                               @ software version
        .byte   0                               @ complement, set by build.sh
        .space  2, 0
        .size   _start, . - _start
        .space  32, 0                           @ 0x080000c4: the GPIO port

        .text

arm_fn boot
        ldr     sp, =0x03007f00
        ldr     r0, =__iwram_lma                @ copy the overlay to IWRAM
        ldr     r1, =__iwram_start
        ldr     r2, =__iwram_words
        swi     0x0b0000                        @ CpuSet
        adr     r0, thumb_main + 1
        bx      r0
        .pool

thumb_fn thumb_main
        bl      large_frame
        bl      pool_frame
        bl      frame_pointer
        bl      reloaded_switch
        bl      calls_near_endless
        bl      rotated_word
        bl      rotated_half
        bl      rotated_signed
        bl      calls_work_ram
        ldr     r3, =arm_part
        bl      call_r3
        b       thumb_main
call_r3: bx     r3
        .pool

@ -O2 with a frame ADD SP, #n does not release. B would reach the end, but
@ GCC counts four bytes for some instructions that take two.
thumb_fn large_frame
        push    {r4, r5, r6, r7, lr}
        ldr     r4, =-812
        add     sp, r4
        movs    r4, r0
        cmp     r0, #9
        bne     1f
        bl      large_end
1:      str     r4, [sp, #4]
        b       2f
        .pool
2:      .rept   900
        adds    r4, #3
        .endr
        ldr     r0, [sp, #4]
        adds    r4, r4, r0
large_end:
        lsls    r0, r4, #1
        movs    r3, #203
        lsls    r3, r3, #2
        add     sp, r3
        pop     {r4, r5, r6, r7}
        pop     {r1}
        bx      r1

@ The same with the size in the literal pool.
thumb_fn pool_frame
        push    {r4, lr}
        ldr     r3, =-4096
        add     sp, r3
        movs    r4, r0
        cmp     r0, #9
        bne     1f
        bl      pool_end
1:      str     r4, [sp, #4]
        b       2f
        .pool
2:      .rept   1100
        adds    r4, #3
        .endr
        ldr     r0, [sp, #4]
        adds    r4, r4, r0
pool_end:
        lsls    r0, r4, #1
        ldr     r3, =4096
        add     sp, r3
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool

@ -O0: R7 is the frame pointer.
thumb_fn frame_pointer
        push    {r7, lr}
        sub     sp, #16
        add     r7, sp, #0
        str     r0, [r7, #4]
        cmp     r0, #9
        bne     1f
        movs    r0, #1
        bl      pointer_end
1:      ldr     r0, [r7, #4]
        .rept   1100
        adds    r0, #3
        .endr
pointer_end:
        mov     sp, r7
        add     sp, #16
        pop     {r7}
        pop     {r1}
        bx      r1

@ -O0 again: the case is loaded once for the check and once for the jump,
@ which no rule follows. The cases are not functions.
thumb_fn reloaded_switch
        push    {r7, lr}
        sub     sp, #8
        add     r7, sp, #0
        str     r0, [r7, #4]
        ldr     r3, [r7, #4]
        cmp     r3, #2
        bhi     5f
        ldr     r3, [r7, #4]
        lsls    r2, r3, #2
        ldr     r3, =cases
        adds    r3, r2, r3
        ldr     r3, [r3]
        mov     pc, r3
2:      movs    r3, #3
        b       6f
3:      movs    r3, #5
        b       6f
4:      movs    r3, #7
        b       6f
5:      movs    r3, #0
6:      movs    r0, r3
        mov     sp, r7
        add     sp, #8
        pop     {r7}
        pop     {r1}
        bx      r1
        .pool
cases:  .word   2b, 3b, 4b

@ A callee B could reach that neither returns nor pops: nothing says that it
@ is no part of its caller.
thumb_fn calls_near_endless
        push    {r4, lr}
        movs    r4, r0
        bl      near_endless
        ldr     r1, =0x02000400
        str     r4, [r1]
        pop     {r4}
        pop     {r1}
        bx      r1
        .pool
thumb_fn between
        .rept   700
        adds    r0, #3
        .endr
        bx      lr
thumb_fn near_endless
        adds    r4, #1
        b       near_endless

@ LDR and LDRH rotate what the aligned address holds; LDRSH at an odd address
@ is LDRSB.
thumb_fn rotated_word
        ldr     r1, =numbers + 1
        ldr     r0, [r1]
        bx      lr
thumb_fn rotated_half
        ldr     r1, =numbers + 1
        ldrh    r0, [r1]
        bx      lr
thumb_fn rotated_signed
        ldr     r1, =numbers + 1
        movs    r2, #0
        ldrsh   r0, [r1, r2]
        bx      lr
        .pool
        .align  2
numbers: .word  0x89abcdef, 0x01234567

@ The linker's veneers to code B does not reach.
thumb_fn calls_work_ram
        push    {r4, lr}
        movs    r4, r0
        bl      thumb_veneer
        adds    r0, r0, r4
        pop     {r4}
        pop     {r1}
        bx      r1
        .align  2
thumb_fn thumb_veneer
        bx      pc
        nop
        .arm
        ldr     pc, [pc, #-4]
        .word   work_ram_sum

arm_fn arm_part
        push    {r4, lr}
        mov     r4, r0
        bl      arm_veneer
        add     r0, r0, r4
        pop     {r4, lr}
        bx      lr
arm_fn arm_veneer
        ldr     pc, [pc, #-4]
        .word   work_ram_twice

@ Nothing leads to what follows: `if (callback) callback(value);`.
arm_fn call_if
        push    {r4, lr}
        cmp     r1, #0
        mov     r4, r0
        movne   lr, pc
        bxne    r1
        add     r0, r4, #1
        pop     {r4, lr}
        bx      lr
arm_fn call_if_loaded
        push    {r4, lr}
        ldr     r3, [r1]
        cmp     r3, #0
        mov     r4, r0
        moveq   r0, #0
        movne   lr, pc
        ldrne   pc, [r1]
        add     r0, r0, r4
        pop     {r4, lr}
        bx      lr
@ Entered in the middle of its loop.
arm_fn wait_equal
        ldr     r3, =20000
        add     r0, r0, #0x0e000000
        b       2f
1:      subs    r3, r3, #1
        beq     3f
2:      ldrb    r2, [r0]
        cmp     r2, r1
        bne     1b
        mov     r0, #0
        bx      lr
3:      mvn     r0, #0
        bx      lr
        .pool
@ Its PUSH is not its first instruction.
arm_fn late_push
        ldr     r3, =0x02000410
        push    {r4, lr}
        mov     r1, #3
        ldr     r3, [r3, #16]
        mov     lr, pc
        bx      r3
        pop     {r4, lr}
        lsl     r0, r0, #1
        bx      lr
        .pool

        .ascii  "NO FUNCTION ENDS HERE"
        .align  2
        .word   0x03000088
@ A return before the PUSH, after data.
arm_fn early_return
        add     r1, r1, #0x0e000000
        add     r2, r1, r2
        cmp     r1, r2
        mov     r12, r1
        beq     4f
        push    {lr}
        b       2f
1:      cmp     r3, r2
        mov     r12, r3
        beq     3f
2:      mov     r3, r12
        ldrb    lr, [r0], #1
        ldrb    r1, [r3], #1
        cmp     lr, r1
        beq     1b
        sub     r0, r2, r12
        pop     {lr}
        bx      lr
3:      mov     r0, #0
        pop     {lr}
        bx      lr
4:      mov     r0, #0
        bx      lr

        .section .overlay, "ax", %progbits
arm_fn work_ram_sum
        add     r0, r0, r1
        bx      lr
arm_fn work_ram_twice
        lsl     r0, r0, #1
        bx      lr
