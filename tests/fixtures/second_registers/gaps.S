@ Calls that pass 8 bytes in r2 and r3 behind one word in r0. The convention
@ leaves r1 empty there, and what is in it is whatever the caller had.
    .syntax unified
    .text
#ifdef THUMB
    .thumb
#else
    .arm
#endif
    .macro func name
    .align 2
    .type \name, %function
#ifdef THUMB
    .thumb_func
#endif
\name:
    .endm
    .macro done name
    .size \name, . - \name
    .endm

    @ int NAME(struct table *t, int64_t key)
    func writes_first       @ the start of luaH_getint in Lua 5.4
    subs r1, r2, #1
    sbc r3, r3, #0
    ldr r0, [r0, #8]
    add r0, r0, r1
    add r0, r0, r3
    bx lr
    done writes_first
    func writes_on_each_path
    cmp r3, #0
    beq 1f
    mov r1, r3
    b 2f
1:  mov r1, r2
2:  str r1, [r0]
    bx lr
    done writes_on_each_path
    func never_names_it
    str r2, [r0, #8]
    str r3, [r0, #12]
    bx lr
    done never_names_it
    func jumps_to_it        @ with r1 as its caller left it
    add r0, r0, #8
    b never_names_it
    done jumps_to_it

    @ int NAME(struct table *t, int n, int64_t key)
    func reads_it
    add r1, r1, r2
    add r1, r1, r3
    str r1, [r0]
    bx lr
    done reads_it
    func reads_on_one_path
    cmp r2, #0
    beq 1f
    mov r1, r3
1:  str r1, [r0]
    bx lr
    done reads_on_one_path
    func jumps_to_a_reader
    add r0, r0, #8
    b reads_it
    done jumps_to_a_reader
    func reads_behind_a_call    @ of a function that leaves r1 alone
    push {r4, lr}
    bl never_names_it
    str r1, [r0]
    pop {r4, pc}
    done reads_behind_a_call

    @ int kept_NAME(struct table *t, int n) { return NAME(t, t->count + 1); }
    @ In r1 is what the function had there, or a value it left behind: the
    @ call of luaH_getint in luaH_getn.
    .macro kept name
    .globl kept_\name
    func kept_\name
    push {r4, lr}
    ldr r4, [r0, #8]
    cmp r4, #0
    beq 1f
    mvn r1, #0xf0000000
    ldr r4, [r0, #12]
    cmp r4, r1
    bhs 2f
1:  adds r2, r4, #1
    mov r3, #0
    bl \name
2:  pop {r4, pc}
    done kept_\name
    .endm
    @ int wide_NAME(struct table *t, int n) { return NAME(t, n); }
    @ The parameter in r1 is the low half of the key, and still in r1.
    .macro wide name
    .globl wide_\name
    func wide_\name
    push {r4, lr}
    mov r2, r1
    asr r3, r1, #31
    bl \name
    add r0, r0, #1
    pop {r4, pc}
    done wide_\name
    .endm
    @ int used_NAME(struct table *t, int n) { t->old = t->key; return NAME(t, t->key) + 1; }
    @ The 8 bytes are stored before the call, and nothing touches r1.
    .macro used name
    .globl used_\name
    func used_\name
    push {r4, lr}
    ldr r2, [r0, #16]
    ldr r3, [r0, #20]
    str r2, [r0, #24]
    str r3, [r0, #28]
    bl \name
    add r0, r0, #1
    pop {r4, pc}
    done used_\name
    .endm
    .macro callers name
    kept \name
    wide \name
    used \name
    .endm

    callers writes_first
    callers writes_on_each_path
    callers never_names_it
    callers jumps_to_it
    callers reads_it
    callers reads_on_one_path
    callers jumps_to_a_reader
    callers reads_behind_a_call
    callers unheard_of      @ an import nobody declares
