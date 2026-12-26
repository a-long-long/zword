ENTRY(module_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x81000000;
  __seg0 = .;
  .text : { *(.text .text.*) *(.rodata .rodata.*) } :text
  .ARM.extab : { *(.ARM.extab*) } :text
  __exidx_start = .;
  .ARM.exidx : { *(.ARM.exidx*) } :text
  __exidx_end = .;
  .sceMeta : { *(.sceMeta) } :text
  o_export_top = ABSOLUTE(export_top - __seg0);
  o_export_end = ABSOLUTE(export_end - __seg0);
  o_import_top = ABSOLUTE(import_top - __seg0);
  o_import_end = ABSOLUTE(import_end - __seg0);
  o_exidx_start = ABSOLUTE(__exidx_start - __seg0);
  o_exidx_end = ABSOLUTE(__exidx_end - __seg0);
  start_offset = ABSOLUTE(module_start - __seg0 + 1);
  stop_offset = ABSOLUTE(module_stop - __seg0 + 1);
  . = ALIGN(0x1000);
  .data : { *(.data .data.*) } :data
  .bss : { *(.bss .bss.* COMMON) } :data
  .vstubs 0 (INFO) : { *(.vstubs) }
}
