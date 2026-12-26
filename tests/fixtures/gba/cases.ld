/* The "cases" cartridge: ROM, and an overlay copied to IWRAM. */
ENTRY(_start)
MEMORY
{
    rom   (rx)  : ORIGIN = 0x08000000, LENGTH = 32M
    iwram (rwx) : ORIGIN = 0x03000000, LENGTH = 32K
}
SECTIONS
{
    .text    : { *(.start) *(.text) . = ALIGN(4); } > rom
    .overlay : { __iwram_start = .; *(.overlay) . = ALIGN(4); __iwram_end = .; } > iwram AT > rom
    __iwram_lma = LOADADDR(.overlay);
    __iwram_words = (__iwram_end - __iwram_start) / 2;
    /DISCARD/ : { *(.ARM.attributes) }
}
