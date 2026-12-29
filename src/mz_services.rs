//! The documented services of `int 21h`, for the text of a DOS program.
//!
//! A service is named only where AH is a proven constant. DOS gives back
//! every register except those a service is documented to return something
//! in; the table says which. AX, the flags and memory are taken to change at
//! each of them. A service that is not here changes every register but BP, SP
//! and SS; `exec` and the extended error change BP too.

use Register::*;

/// A register a service reads or changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Register {
    Bx,
    Cx,
    Dx,
    Si,
    Di,
    Ds,
    Es,
}

impl Register {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Bx => "dos_bx",
            Cx => "dos_cx",
            Dx => "dos_dx",
            Si => "dos_si",
            Di => "dos_di",
            Ds => "dos_ds",
            Es => "dos_es",
        }
    }
}

/// A service of DOS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Service {
    pub ah: u8,
    pub name: &'static str,
    /// The registers it takes something in, besides AX.
    pub reads: &'static [Register],
    /// The registers it returns something in, besides AX.
    pub changes: &'static [Register],
}

const fn row(
    ah: u8,
    name: &'static str,
    reads: &'static [Register],
    changes: &'static [Register],
) -> Service {
    Service {
        ah,
        name,
        reads,
        changes,
    }
}

/// Sorted by AH.
const SERVICES: &[Service] = &[
    row(0x01, "read_char_echo", &[], &[]),
    row(0x02, "write_char", &[Dx], &[]),
    row(0x05, "print_char", &[Dx], &[]),
    row(0x06, "direct_console_io", &[Dx], &[]),
    row(0x07, "read_char_raw", &[], &[]),
    row(0x08, "read_char", &[], &[]),
    row(0x09, "write_string", &[Dx, Ds], &[]),
    row(0x0a, "read_line", &[Dx, Ds], &[]),
    row(0x0b, "input_status", &[], &[]),
    row(0x0c, "flush_and_read", &[Dx, Ds], &[]),
    row(0x0d, "reset_disk", &[], &[]),
    row(0x0e, "select_drive", &[Dx], &[]),
    row(0x19, "current_drive", &[], &[]),
    row(0x1a, "set_dta", &[Dx, Ds], &[]),
    row(0x25, "set_vector", &[Dx, Ds], &[]),
    row(0x2a, "get_date", &[], &[Cx, Dx]),
    row(0x2b, "set_date", &[Cx, Dx], &[]),
    row(0x2c, "get_time", &[], &[Cx, Dx]),
    row(0x2d, "set_time", &[Cx, Dx], &[]),
    row(0x2e, "set_verify", &[Dx], &[]),
    row(0x2f, "get_dta", &[], &[Bx, Es]),
    row(0x30, "get_version", &[], &[Bx, Cx]),
    row(0x34, "get_indos", &[], &[Bx, Es]),
    row(0x35, "get_vector", &[], &[Bx, Es]),
    row(0x36, "get_free_space", &[Dx], &[Bx, Cx, Dx]),
    row(0x39, "mkdir", &[Dx, Ds], &[]),
    row(0x3a, "rmdir", &[Dx, Ds], &[]),
    row(0x3b, "chdir", &[Dx, Ds], &[]),
    row(0x3c, "create", &[Cx, Dx, Ds], &[]),
    row(0x3d, "open", &[Cx, Dx, Ds], &[]),
    row(0x3e, "close", &[Bx], &[]),
    row(0x3f, "read", &[Bx, Cx, Dx, Ds], &[]),
    row(0x40, "write", &[Bx, Cx, Dx, Ds], &[]),
    row(0x41, "unlink", &[Cx, Dx, Ds], &[]),
    row(0x42, "lseek", &[Bx, Cx, Dx], &[Dx]),
    row(0x43, "file_attributes", &[Cx, Dx, Ds], &[Cx]),
    row(0x45, "dup", &[Bx], &[]),
    row(0x46, "dup2", &[Bx, Cx], &[]),
    row(0x47, "getcwd", &[Dx, Si, Ds], &[]),
    row(0x48, "allocate", &[Bx], &[Bx]),
    row(0x49, "free", &[Es], &[]),
    row(0x4a, "resize", &[Bx, Es], &[Bx]),
    row(0x4d, "get_return_code", &[], &[]),
    row(0x4e, "find_first", &[Cx, Dx, Ds], &[]),
    row(0x4f, "find_next", &[], &[]),
    row(0x50, "set_psp", &[Bx], &[]),
    row(0x51, "get_psp", &[], &[Bx]),
    row(0x54, "get_verify", &[], &[]),
    row(0x56, "rename", &[Cx, Dx, Di, Ds, Es], &[]),
    row(0x57, "file_time", &[Bx, Cx, Dx], &[Cx, Dx]),
    row(0x5a, "create_temporary", &[Cx, Dx, Ds], &[]),
    row(0x5b, "create_new", &[Cx, Dx, Ds], &[]),
    row(0x5c, "lock", &[Bx, Cx, Dx, Si, Di], &[]),
    row(0x62, "get_psp", &[], &[Bx]),
    row(0x68, "commit", &[Bx], &[]),
];

/// The names of the services that end the program.
const EXITS: &[(u8, &str)] = &[(0x00, "terminate"), (0x31, "stay_resident"), (0x4c, "exit")];

pub(crate) fn service(ah: u8) -> Option<&'static Service> {
    SERVICES
        .binary_search_by_key(&ah, |service| service.ah)
        .ok()
        .map(|index| &SERVICES[index])
}

/// The name of service `ah`, also of one that ends the program.
pub(crate) fn name(ah: u8) -> Option<&'static str> {
    EXITS
        .iter()
        .find(|&&(exit, _)| exit == ah)
        .map(|&(_, name)| name)
        .or_else(|| service(ah).map(|service| service.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_sorted_and_no_exit_is_in_it() {
        assert!(SERVICES.windows(2).all(|pair| pair[0].ah < pair[1].ah));
        for &(ah, name) in EXITS {
            assert!(service(ah).is_none());
            assert_eq!(super::name(ah), Some(name));
        }
        // These leave more undefined than their results.
        for ah in [0x44, 0x4b, 0x59] {
            assert!(service(ah).is_none(), "{ah:#x}");
        }
        assert_eq!(name(0x3d), Some("open"));
    }
}
