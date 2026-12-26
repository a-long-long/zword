# Stand-ins for the import sections of an RPX, so that the program links.
# A section holds two header words, the module's name, and gives one symbol
# to each import.
        .macro import name, type, at
        .globl \name
        .type \name, @\type
        .set \name, . + \at
        .endm

        .section .fimport_coreinit,"ax",@progbits
        import OSReport, function, 8
        import OSGetTick, function, 16
        import OSFatal, function, 24
        .long 3, 0
        .asciz "coreinit"
        .zero 15

        .section .fimport_nsysdemo,"ax",@progbits
        import memcpy_s, function, 8
        .long 1, 0
        .asciz "nsysdemo"
        .zero 7

        .section .dimport_coreinit,"a",@progbits
        import MEMAllocFromDefaultHeap, object, 8
        .long 1, 0
        .asciz "coreinit"
        .zero 7

        .section .note.GNU-stack,"",@progbits
