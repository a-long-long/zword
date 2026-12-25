/* A flat cartridge: ROM at 0x08000000, code copied to IWRAM at start-up. */
ENTRY(_start)
MEMORY
{
    rom   (rx)  : ORIGIN = 0x08000000, LENGTH = 32M
    iwram (rwx) : ORIGIN = 0x03000000, LENGTH = 32K
    ewram (rwx) : ORIGIN = 0x02000000, LENGTH = 256K
}
SECTIONS
{
    .text   : { *(.start) *(.text .text.* .glue_7 .glue_7t .v4_bx) } > rom
    .rodata : { *(.rodata .rodata.*) . = ALIGN(4); } > rom
    .ARM.exidx : { *(.ARM.exidx*) } > rom
    .iwram  : { __iwram_start = .; *(.iwram .iwram.*) . = ALIGN(4); __iwram_end = .; } > iwram AT > rom
    __iwram_lma = LOADADDR(.iwram);
    .data   : { __data_start = .; *(.data .data.*) . = ALIGN(4); __data_end = .; } > iwram AT > rom
    __data_lma = LOADADDR(.data);
    .bss (NOLOAD) : { __bss_start = .; *(.bss .bss.* COMMON) . = ALIGN(4); __bss_end = .; } > iwram
    .ewram (NOLOAD) : { *(.ewram .ewram.*) } > ewram
    /DISCARD/ : { *(.ARM.attributes) *(.comment) *(.note*) }
}
