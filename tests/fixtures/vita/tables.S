/* Import stubs and the module's tables, after sections 2.3.2 to 2.3.4 and
   2.4.1 of the PS Vita Open SDK Specification 1.1. */
    .syntax unified
    .section .text.stubs, "ax", %progbits
    .balign 16
    .arm
    .global sceImportArm
    .type sceImportArm, %function
sceImportArm:
    mvn r0, #0
    bx lr
    mov r0, r0
    .balign 16
    .thumb
    .global sceImportThumb
    .type sceImportThumb, %function
    .thumb_func
sceImportThumb:
    mvn.w r0, #0
    bx lr
    nop
    nop.w
/* An imported variable has no address in the module: the linker puts its
   stub at 0, as VitaSDK's linker script does. */
    .section .vstubs, "", %progbits
    .global imported_counter
imported_counter: .word 0, 0xCAE9ACE6, 0x0BADF00D

    .section .sceMeta, "a", %progbits
    .balign 4
    .global module_info
module_info:
    .short 0, 0x0101
    .ascii "zword_test_module"
    .space 27 - 17
    .byte 0
    .word 0
    .word o_export_top, o_export_end
    .word o_import_top, o_import_end
    .word 0xdeadbeef
    .word 0, 0, 0
    .word start_offset
#ifdef TOOL
    .word 0xffffffff
#else
    .word stop_offset
#endif
    .word o_exidx_start, o_exidx_end
    .word 0, 0
    .global export_top, export_end, import_top, import_end
export_top:
#ifdef TOOL
    .short 0x20, 0, 0x8000, 1
    .word 2, 0, 0
#else
    .short 0x20, 1, 0x8000, 2
    .word 1, 0, 0
#endif
    .word 0, main_nids, main_entries
    .short 0x20, 1, 1, 2
    .word 1, 0, 0x11223344
    .word export_name, lib_nids, lib_entries
export_end:
import_top:
#ifdef ROWS24
    .short 0x24, 1, 0, 1, 1, 0
    .word 0xCAE9ACE6, kernel_name, kernel_nids, kernel_stubs, var_nids, var_entries
    .short 0x24, 1, 0, 1, 0, 0
    .word 0x55667788, other_name, other_nids, other_stubs, 0, 0
#else
    .short 0x34, 1, 0, 1, 1, 0
    .word 0, 0xCAE9ACE6, kernel_name, 0
    .word kernel_nids, kernel_stubs, var_nids, var_entries, 0, 0
    .short 0x34, 1, 0, 1, 0, 0
    .word 0, 0x55667788, other_name, 0
    .word other_nids, other_stubs, 0, 0, 0, 0
#endif
import_end:
#ifdef TOOL
main_nids: .word 0x935CD196, 0x6C2224BA, 0x70FBA1E7
main_entries: .word module_start, module_info, process_param
process_param: .word 0x34, 0x32505350, 6
#else
main_nids: .word 0x935CD196, 0x79F8E492, 0x6C2224BA
main_entries: .word module_start, module_stop, module_info
#endif
lib_nids: .word 0xA0000001, 0xA0000002, 0xA0000003
lib_entries: .word exported_arm, classify, counter
kernel_nids: .word 0x12345678
kernel_stubs: .word sceImportArm
var_nids: .word 0x0BADF00D
/* Not where a loader writes the address: a list, which mkvita.py fills in,
   of the places that use it. */
var_entries: .word var_block
    .global var_block
var_block: .space 4 + 2 * 8 + 12
other_nids: .word 0x87654321
other_stubs: .word sceImportThumb
export_name: .asciz "ZwordTest"
kernel_name: .asciz "SceLibKernel"
other_name: .asciz "SceOther"
