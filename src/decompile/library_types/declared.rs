//! Documented declarations of system library functions the prototype
//! database has no row for, read by the use-types layer
//! (`PassSet::USE_TYPES`) only: their parameter count fixes a call's
//! arguments (`calls::SignatureEvidence::DocumentedDeclaration`) and their
//! types type the arguments and the result as a database row's would.
//!
//! A row applies only to a call bound to the library that declares it: an
//! import of that library, or (for a Windows DLL's own exports) a function
//! the image's export directory or symbol table names. Every row was
//! written for zword from the source named beside its table, in our own
//! words; nothing is copied from a header file.

use super::known::{FnSig, K, To};

const fn sig(name: &'static str, ret: Option<K>, params: &'static [(&'static str, K)]) -> FnSig {
    FnSig {
        name,
        ret,
        params,
        variadic: false,
    }
}

// --- ntdll.dll --------------------------------------------------------------
//
// System Informer's native API headers (phnt, `ntrtl.h`, MIT licence):
// `NTSTATUS RtlTlsSetValue(ULONG TlsIndex, PVOID TlsData)`,
// `NTSTATUS RtlTlsAlloc(PULONG TlsIndex)`, `NTSTATUS RtlTlsFree(ULONG
// TlsIndex)`, `VOID RtlSetLastWin32Error(LONG Win32Error)`, `VOID
// RtlRestoreLastWin32Error(LONG Win32Error)` and `LONG
// RtlGetLastWin32Error(VOID)`. Kernel32's `SetLastError(DWORD)`, which
// Microsoft documents, forwards to `RtlRestoreLastWin32Error`.

const LONG: K = K::S("LONG", 4);
const ULONG: K = K::U("ULONG", 4);
const NTSTATUS: K = K::S("NTSTATUS", 4);
const PVOID: K = K::P("PVOID", To::Opaque(""));
const PULONG: K = K::P("PULONG", To::Type(&ULONG));

pub static NTDLL: [FnSig; 6] = [
    sig(
        "RtlTlsSetValue",
        Some(NTSTATUS),
        &[("TlsIndex", ULONG), ("TlsData", PVOID)],
    ),
    sig("RtlTlsAlloc", Some(NTSTATUS), &[("TlsIndex", PULONG)]),
    sig("RtlTlsFree", Some(NTSTATUS), &[("TlsIndex", ULONG)]),
    sig("RtlSetLastWin32Error", None, &[("Win32Error", LONG)]),
    sig("RtlRestoreLastWin32Error", None, &[("Win32Error", LONG)]),
    sig("RtlGetLastWin32Error", Some(LONG), &[]),
];

// --- Darwin -----------------------------------------------------------------
//
// Apple Developer Documentation: "CFStringCompare" (Core Foundation,
// `CFComparisonResult CFStringCompare(CFStringRef theString1, CFStringRef
// theString2, CFStringCompareFlags compareOptions)`; `CFComparisonResult`
// is a `CFIndex`, a signed long, and `CFStringCompareFlags` a
// `CFOptionFlags`, an unsigned long) and "os_log_create" (`os_log_t
// os_log_create(const char *subsystem, const char *category)`; `os_log_t`
// is a pointer to the opaque `struct os_log_s`).

const CFSTRING_REF: K = K::P("CFStringRef", To::Opaque("__CFString"));
const CONST_CHAR_P: K = K::P("const char *", To::Type(&K::S("char", 1)));

// Apple Developer Documentation, Core Foundation (the page of each
// function, and "CFBase" for the base types): `CFTypeRef` is a `const void
// *`, `CFIndex` a signed long, `CFTypeID` an unsigned long, `UInt8` an
// unsigned char, and each `...Ref` a pointer to the opaque structure named
// here.
//   `CFTypeRef CFRetain(CFTypeRef cf)`, `void CFRelease(CFTypeRef cf)`,
//   `CFAllocatorRef CFGetAllocator(CFTypeRef cf)`,
//   `CFTypeID CFGetTypeID(CFTypeRef cf)`,
//   `CFDataRef CFDataCreate(CFAllocatorRef allocator, const UInt8 *bytes,
//   CFIndex length)`, `CFIndex CFDataGetLength(CFDataRef theData)`,
//   `const UInt8 *CFDataGetBytePtr(CFDataRef theData)`,
//   `CFMutableDictionaryRef CFDictionaryCreateMutable(CFAllocatorRef
//   allocator, CFIndex capacity, const CFDictionaryKeyCallBacks
//   *keyCallBacks, const CFDictionaryValueCallBacks *valueCallBacks)`,
//   `void CFDictionarySetValue(CFMutableDictionaryRef theDict, const void
//   *key, const void *value)`, `const void *CFDictionaryGetValue(
//   CFDictionaryRef theDict, const void *key)`,
//   `CFIndex CFArrayGetCount(CFArrayRef theArray)` and `const void
//   *CFArrayGetValueAtIndex(CFArrayRef theArray, CFIndex idx)`.
//
// Apple Developer Documentation, IOKit: "IOPMAssertionRelease" (`IOReturn
// IOPMAssertionRelease(IOPMAssertionID AssertionID)`; `IOReturn` is a
// `kern_return_t`, an int, and `IOPMAssertionID` a `uint32_t`),
// "IORegistryEntryCreateCFProperty" (`CFTypeRef
// IORegistryEntryCreateCFProperty(io_registry_entry_t entry, CFStringRef
// key, CFAllocatorRef allocator, IOOptionBits options)`; an
// `io_registry_entry_t` is a Mach port name, an unsigned int, and
// `IOOptionBits` a `UInt32`) and "IOObjectRelease" (`kern_return_t
// IOObjectRelease(io_object_t object)`).

const CFTYPE_REF: K = K::P("CFTypeRef", To::Opaque(""));
const CFINDEX: K = K::S("CFIndex", 8);
const CFALLOCATOR_REF: K = K::P("CFAllocatorRef", To::Opaque("__CFAllocator"));
const CFDATA_REF: K = K::P("CFDataRef", To::Opaque("__CFData"));
const CFARRAY_REF: K = K::P("CFArrayRef", To::Opaque("__CFArray"));
const CFDICTIONARY_REF: K = K::P("CFDictionaryRef", To::Opaque("__CFDictionary"));
const CFMUTABLE_DICTIONARY_REF: K = K::P("CFMutableDictionaryRef", To::Opaque("__CFDictionary"));
const CONST_UINT8_P: K = K::P("const UInt8 *", To::Type(&K::U("UInt8", 1)));
const CONST_VOID_P: K = K::P("const void *", To::Opaque(""));

pub static DARWIN_FRAMEWORKS: [FnSig; 15] = [
    sig("CFRetain", Some(CFTYPE_REF), &[("cf", CFTYPE_REF)]),
    sig("CFRelease", None, &[("cf", CFTYPE_REF)]),
    sig(
        "CFGetAllocator",
        Some(CFALLOCATOR_REF),
        &[("cf", CFTYPE_REF)],
    ),
    sig(
        "CFGetTypeID",
        Some(K::U("CFTypeID", 8)),
        &[("cf", CFTYPE_REF)],
    ),
    sig(
        "CFDataCreate",
        Some(CFDATA_REF),
        &[
            ("allocator", CFALLOCATOR_REF),
            ("bytes", CONST_UINT8_P),
            ("length", CFINDEX),
        ],
    ),
    sig("CFDataGetLength", Some(CFINDEX), &[("theData", CFDATA_REF)]),
    sig(
        "CFDataGetBytePtr",
        Some(CONST_UINT8_P),
        &[("theData", CFDATA_REF)],
    ),
    sig(
        "CFDictionaryCreateMutable",
        Some(CFMUTABLE_DICTIONARY_REF),
        &[
            ("allocator", CFALLOCATOR_REF),
            ("capacity", CFINDEX),
            (
                "keyCallBacks",
                K::P(
                    "const CFDictionaryKeyCallBacks *",
                    To::Opaque("CFDictionaryKeyCallBacks"),
                ),
            ),
            (
                "valueCallBacks",
                K::P(
                    "const CFDictionaryValueCallBacks *",
                    To::Opaque("CFDictionaryValueCallBacks"),
                ),
            ),
        ],
    ),
    sig(
        "CFDictionarySetValue",
        None,
        &[
            ("theDict", CFMUTABLE_DICTIONARY_REF),
            ("key", CONST_VOID_P),
            ("value", CONST_VOID_P),
        ],
    ),
    sig(
        "CFDictionaryGetValue",
        Some(CONST_VOID_P),
        &[("theDict", CFDICTIONARY_REF), ("key", CONST_VOID_P)],
    ),
    sig(
        "CFArrayGetCount",
        Some(CFINDEX),
        &[("theArray", CFARRAY_REF)],
    ),
    sig(
        "CFArrayGetValueAtIndex",
        Some(CONST_VOID_P),
        &[("theArray", CFARRAY_REF), ("idx", CFINDEX)],
    ),
    sig(
        "IOPMAssertionRelease",
        Some(K::S("IOReturn", 4)),
        &[("AssertionID", K::U("IOPMAssertionID", 4))],
    ),
    sig(
        "IORegistryEntryCreateCFProperty",
        Some(CFTYPE_REF),
        &[
            ("entry", K::U("io_registry_entry_t", 4)),
            ("key", CFSTRING_REF),
            ("allocator", CFALLOCATOR_REF),
            ("options", K::U("IOOptionBits", 4)),
        ],
    ),
    sig(
        "IOObjectRelease",
        Some(K::S("kern_return_t", 4)),
        &[("object", K::U("io_object_t", 4))],
    ),
];

pub static DARWIN: [FnSig; 2] = [
    sig(
        "CFStringCompare",
        Some(K::S("CFComparisonResult", 8)),
        &[
            ("theString1", CFSTRING_REF),
            ("theString2", CFSTRING_REF),
            ("compareOptions", K::U("CFStringCompareFlags", 8)),
        ],
    ),
    sig(
        "os_log_create",
        Some(K::P("os_log_t", To::Opaque("os_log_s"))),
        &[("subsystem", CONST_CHAR_P), ("category", CONST_CHAR_P)],
    ),
];

/// The row declaring `name` for an image of `format` on a 64-bit target.
pub fn row(format: &str, name: &str) -> Option<&'static FnSig> {
    let table: &'static [FnSig] = match format {
        "pe" => &NTDLL,
        "macho" => {
            return DARWIN
                .iter()
                .chain(DARWIN_FRAMEWORKS.iter())
                .find(|row| row.name == name);
        }
        _ => return None,
    };
    table.iter().find(|row| row.name == name)
}

/// Whether `library`, the import's library as the image names it, is the
/// library that declares the rows of `format`.
pub fn declaring_library(format: &str, library: &str) -> bool {
    match format {
        "pe" => library.eq_ignore_ascii_case("ntdll.dll") || library.eq_ignore_ascii_case("ntdll"),
        "macho" => matches!(
            library,
            "/usr/lib/libSystem.B.dylib"
                | "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
                | "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
        ),
        _ => false,
    }
}

/// The row declaring the import a Mach-O image binds to `symbol` of the
/// library with the install name `library`, both as the image spells them:
/// the symbol with the underscore of a C name, the library by the whole path
/// of its load command. macOS records the versioned path of a framework, iOS
/// the one without a version. No other path is taken, however alike, and a
/// function only from the library that declares it.
pub fn import_row(library: &str, symbol: &str) -> Option<&'static FnSig> {
    let name = symbol.strip_prefix('_')?;
    let declares = match library {
        "/usr/lib/libSystem.B.dylib" => name == "os_log_create",
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
        | "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation" => {
            name.starts_with("CF")
        }
        "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
        | "/System/Library/Frameworks/IOKit.framework/IOKit" => name.starts_with("IO"),
        _ => false,
    };
    declares.then(|| row("macho", name)).flatten()
}

/// The row of `name` in any table: the tables declare no name twice.
pub fn by_name(name: &str) -> Option<&'static FnSig> {
    all().find(|row| row.name == name)
}

/// Every row, for the replay type shim.
pub fn all() -> impl Iterator<Item = &'static FnSig> {
    NTDLL
        .iter()
        .chain(DARWIN.iter())
        .chain(DARWIN_FRAMEWORKS.iter())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_import_is_declared_by_its_exact_library_alone() {
        const CF: &str = "/System/Library/Frameworks/CoreFoundation.framework";
        const IO: &str = "/System/Library/Frameworks/IOKit.framework";
        let named = |library: &str, symbol: &str| import_row(library, symbol).map(|row| row.name);
        for (library, symbol) in [
            (format!("{CF}/Versions/A/CoreFoundation"), "_CFRelease"),
            (format!("{CF}/CoreFoundation"), "_CFRelease"),
            (format!("{CF}/CoreFoundation"), "_CFStringCompare"),
            (format!("{IO}/Versions/A/IOKit"), "_IOObjectRelease"),
            (format!("{IO}/IOKit"), "_IOObjectRelease"),
            ("/usr/lib/libSystem.B.dylib".into(), "_os_log_create"),
        ] {
            assert_eq!(named(&library, symbol), Some(&symbol[1..]), "{library}");
            // The image's spelling of a C name has the underscore.
            assert_eq!(named(&library, &symbol[1..]), None, "{library}");
            assert_eq!(named(&library, &format!("_{symbol}")), None, "{library}");
            assert_eq!(named(&library, "_CFNotDeclaredHere"), None, "{library}");
        }
        for library in [
            "",
            "CoreFoundation",
            "/System/Library/Frameworks/CoreFoundation.framework/Versions/B/CoreFoundation",
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation/",
            "/System/Library/Frameworks/CoreFoundation.framework/corefoundation",
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation2",
            "/tmp/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "@rpath/CoreFoundation.framework/CoreFoundation",
            "/System/Library/PrivateFrameworks/CoreFoundation.framework/CoreFoundation",
            "/System/Library/Frameworks/IOKit.framework/IOKit",
            "/usr/lib/libSystem.B.dylib",
        ] {
            assert_eq!(named(library, "_CFRelease"), None, "{library}");
        }
        assert_eq!(
            named(&format!("{CF}/CoreFoundation"), "_IOObjectRelease"),
            None
        );
        assert_eq!(
            named(&format!("{CF}/CoreFoundation"), "_os_log_create"),
            None
        );
    }
}
