# Intel HEX and S-record files

Written by `arm-none-eabi-objcopy` from the ELF files in `../arm32_modes`; see
`build.sh`. `tests/firmware_records.rs` compares what they hold with those files.
Their lines end in CRLF, as objcopy writes them; `.gitattributes` keeps that.
