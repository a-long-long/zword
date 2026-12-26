/* The "asm" cartridge: ROM, and an overlay copied to EWRAM. */
ENTRY(_start)
MEMORY
{
    rom   (rx)  : ORIGIN = 0x08000000, LENGTH = 32M
    ewram (rwx) : ORIGIN = 0x02000000, LENGTH = 256K
}
SECTIONS
{
    .text    : { *(.start) *(.text) } > rom
    .rodata  : { *(.rodata) . = ALIGN(4); } > rom
    .overlay : { __ewram_start = .; *(.overlay) . = ALIGN(32); __ewram_end = .; } > ewram AT > rom
    __ewram_lma = LOADADDR(.overlay);
    __ewram_words = (__ewram_end - __ewram_start) / 4;
    /DISCARD/ : { *(.ARM.attributes) }
}
