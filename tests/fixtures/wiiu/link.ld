ENTRY(start)
SECTIONS
{
  .text 0x02000000 : { *(.text .text.*) }
  .fimport_coreinit ALIGN(0x100) : { *(.fimport_coreinit) }
  .fimport_nsysdemo : { *(.fimport_nsysdemo) }
  .rodata 0x10000000 : { *(.rodata .rodata.*) }
  .sdata2 : { _SDA2_BASE_ = . + 0x8000; *(.sdata2 .sdata2.*) }
  .data ALIGN(0x100) : { *(.data .data.*) }
  .sdata : { _SDA_BASE_ = . + 0x8000; *(.sdata .sdata.*) }
  .sbss : { *(.sbss .sbss.*) }
  .bss : { *(.bss .bss.* COMMON) }
  .dimport_coreinit ALIGN(0x100) : { *(.dimport_coreinit) }
  /DISCARD/ : { *(.comment .gnu.attributes .eh_frame .note.*) }
}
