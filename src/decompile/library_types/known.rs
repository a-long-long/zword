//! Built-in declarations the library typing pass knows besides the
//! prototype database: the entry signatures of Windows kernel drivers and
//! UEFI images, the layouts of the structures they receive (64-bit images
//! only), and a few OpenSSL `BIO` functions.
//!
//! Every row here was written for zword from the public documentation
//! named beside it, in our own words; nothing is copied from a header
//! file. The documentation fixes the field order, the field types and the
//! function signatures; the x86-64 / AArch64 offsets follow from those by
//! the C layout rules of the LLP64 and LP64 data models (8-byte pointers,
//! natural alignment) and were checked against the documented structure
//! sizes where the documentation states one (`DRIVER_OBJECT` is 0x150
//! bytes on 64-bit Windows).
//!
//! Sources:
//! - Microsoft Learn, "DRIVER_OBJECT structure (wdm.h)", "DRIVER_EXTENSION
//!   structure (wdm.h)", "UNICODE_STRING structure (ntdef.h)", "DriverEntry
//!   for WDM drivers", "IRP Major Function Codes" and "DRIVER_DISPATCH
//!   callback function (wdm.h)".
//! - UEFI Specification 2.10, section 4 ("EFI System Table": the image
//!   entry point, `EFI_TABLE_HEADER`, `EFI_SYSTEM_TABLE`,
//!   `EFI_BOOT_SERVICES`, `EFI_RUNTIME_SERVICES`), section 7 (the boot
//!   services' prototypes), section 8 (the runtime services' prototypes)
//!   and section 12.4 (`EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL`).
//! - OpenSSL 3 manual pages BIO_printf(3), BIO_read(3), BIO_new(3),
//!   BIO_s_mem(3), BIO_ctrl(3), BIO_dump(3) and ASN1_parse_dump (in
//!   ASN1_item_d2i_bio(3) / `asn1.h` documentation): `BIO` is the
//!   documented opaque type `struct bio_st`.

/// A type in these tables.
#[derive(Debug, Clone, Copy)]
pub enum K {
    /// An unsigned integer: its spelling and size in bytes.
    U(&'static str, u8),
    /// A signed integer.
    S(&'static str, u8),
    /// A pointer, spelled as the documentation spells the parameter or
    /// field type, to what it points to.
    P(&'static str, To),
}

#[derive(Debug, Clone, Copy)]
pub enum To {
    /// Not described (`VOID *`, a handle, a structure not laid out here).
    /// The text names the structure tag for a tagged one.
    Opaque(&'static str),
    Struct(&'static Layout),
    Fn(&'static FnSig),
    Type(&'static K),
}

#[derive(Debug, Clone, Copy)]
pub struct Field {
    pub offset: u32,
    pub name: &'static str,
    pub ty: K,
    /// Elements of an array field; 1 for a scalar.
    pub count: u32,
    /// Names of the array's indexes (`IRP_MJ_CREATE`), when documented.
    pub index: &'static [&'static str],
}

#[derive(Debug)]
pub struct Layout {
    /// The structure tag (`_DRIVER_OBJECT`).
    pub tag: &'static str,
    pub size: u32,
    pub fields: &'static [Field],
}

impl PartialEq for Layout {
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag
    }
}

impl Eq for Layout {}

#[derive(Debug)]
pub struct FnSig {
    /// The function or function-pointer type name.
    pub name: &'static str,
    pub ret: Option<K>,
    pub params: &'static [(&'static str, K)],
    pub variadic: bool,
}

impl PartialEq for FnSig {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for FnSig {}

const fn field(offset: u32, name: &'static str, ty: K) -> Field {
    Field {
        offset,
        name,
        ty,
        count: 1,
        index: &[],
    }
}

const fn sig(name: &'static str, ret: Option<K>, params: &'static [(&'static str, K)]) -> FnSig {
    FnSig {
        name,
        ret,
        params,
        variadic: false,
    }
}

// --- Windows kernel ---------------------------------------------------------

const USHORT: K = K::U("USHORT", 2);
const ULONG: K = K::U("ULONG", 4);
const NTSTATUS: K = K::S("NTSTATUS", 4);
const PVOID: K = K::P("PVOID", To::Opaque(""));
const PWSTR: K = K::P("PWSTR", To::Type(&K::U("WCHAR", 2)));

pub static UNICODE_STRING: Layout = Layout {
    tag: "_UNICODE_STRING",
    size: 16,
    fields: &[
        field(0, "Length", USHORT),
        field(2, "MaximumLength", USHORT),
        field(8, "Buffer", PWSTR),
    ],
};

const PUNICODE_STRING: K = K::P("PUNICODE_STRING", To::Struct(&UNICODE_STRING));
const PDEVICE_OBJECT: K = K::P("PDEVICE_OBJECT", To::Opaque("_DEVICE_OBJECT"));
const PIRP: K = K::P("PIRP", To::Opaque("_IRP"));
/// A macro, not a constant: the statics that use it refer to each other.
macro_rules! pdriver_object {
    () => {
        K::P("PDRIVER_OBJECT", To::Struct(&DRIVER_OBJECT))
    };
}

/// `NTSTATUS DRIVER_DISPATCH(PDEVICE_OBJECT DeviceObject, PIRP Irp)`.
pub static DRIVER_DISPATCH: FnSig = sig(
    "PDRIVER_DISPATCH",
    Some(NTSTATUS),
    &[("DeviceObject", PDEVICE_OBJECT), ("Irp", PIRP)],
);
/// `VOID DRIVER_UNLOAD(PDRIVER_OBJECT DriverObject)`.
pub static DRIVER_UNLOAD: FnSig = sig(
    "PDRIVER_UNLOAD",
    None,
    &[("DriverObject", pdriver_object!())],
);
/// `NTSTATUS DRIVER_ADD_DEVICE(PDRIVER_OBJECT, PDEVICE_OBJECT)`.
pub static DRIVER_ADD_DEVICE: FnSig = sig(
    "PDRIVER_ADD_DEVICE",
    Some(NTSTATUS),
    &[
        ("DriverObject", pdriver_object!()),
        ("PhysicalDeviceObject", PDEVICE_OBJECT),
    ],
);
/// `VOID DRIVER_STARTIO(PDEVICE_OBJECT, PIRP)`.
pub static DRIVER_STARTIO: FnSig = sig(
    "PDRIVER_STARTIO",
    None,
    &[("DeviceObject", PDEVICE_OBJECT), ("Irp", PIRP)],
);

pub static DRIVER_EXTENSION: Layout = Layout {
    tag: "_DRIVER_EXTENSION",
    size: 0x28,
    fields: &[
        field(0, "DriverObject", pdriver_object!()),
        field(
            8,
            "AddDevice",
            K::P("PDRIVER_ADD_DEVICE", To::Fn(&DRIVER_ADD_DEVICE)),
        ),
        field(0x10, "Count", ULONG),
        field(0x18, "ServiceKeyName.Length", USHORT),
        field(0x1a, "ServiceKeyName.MaximumLength", USHORT),
        field(0x20, "ServiceKeyName.Buffer", PWSTR),
    ],
};

/// The IRP major function codes 0 to 0x1b, the indexes of
/// `DRIVER_OBJECT::MajorFunction` (`IRP_MJ_MAXIMUM_FUNCTION` is 0x1b).
pub static IRP_MJ: [&str; 28] = [
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
];

/// `DRIVER_OBJECT` on 64-bit Windows (0x150 bytes).
pub static DRIVER_OBJECT: Layout = Layout {
    tag: "_DRIVER_OBJECT",
    size: 0x150,
    fields: &[
        field(0, "Type", K::S("CSHORT", 2)),
        field(2, "Size", K::S("CSHORT", 2)),
        field(8, "DeviceObject", PDEVICE_OBJECT),
        field(0x10, "Flags", ULONG),
        field(0x18, "DriverStart", PVOID),
        field(0x20, "DriverSize", ULONG),
        field(0x28, "DriverSection", PVOID),
        field(
            0x30,
            "DriverExtension",
            K::P("PDRIVER_EXTENSION", To::Struct(&DRIVER_EXTENSION)),
        ),
        field(0x38, "DriverName.Length", USHORT),
        field(0x3a, "DriverName.MaximumLength", USHORT),
        field(0x40, "DriverName.Buffer", PWSTR),
        field(0x48, "HardwareDatabase", PUNICODE_STRING),
        field(
            0x50,
            "FastIoDispatch",
            K::P("PFAST_IO_DISPATCH", To::Opaque("_FAST_IO_DISPATCH")),
        ),
        field(
            0x58,
            "DriverInit",
            K::P("PDRIVER_INITIALIZE", To::Fn(&DRIVER_ENTRY)),
        ),
        field(
            0x60,
            "DriverStartIo",
            K::P("PDRIVER_STARTIO", To::Fn(&DRIVER_STARTIO)),
        ),
        field(
            0x68,
            "DriverUnload",
            K::P("PDRIVER_UNLOAD", To::Fn(&DRIVER_UNLOAD)),
        ),
        Field {
            offset: 0x70,
            name: "MajorFunction",
            ty: K::P("PDRIVER_DISPATCH", To::Fn(&DRIVER_DISPATCH)),
            count: 28,
            index: &IRP_MJ,
        },
    ],
};

/// `NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING
/// RegistryPath)`, the entry point of a kernel-mode driver.
pub static DRIVER_ENTRY: FnSig = sig(
    "DriverEntry",
    Some(NTSTATUS),
    &[
        ("DriverObject", pdriver_object!()),
        ("RegistryPath", PUNICODE_STRING),
    ],
);

// --- UEFI -------------------------------------------------------------------

const UINTN: K = K::U("UINTN", 8);
const UINT32: K = K::U("UINT32", 4);
const UINT64: K = K::U("UINT64", 8);
const EFI_STATUS: K = K::U("EFI_STATUS", 8);
const EFI_HANDLE: K = K::P("EFI_HANDLE", To::Opaque(""));
const EFI_EVENT: K = K::P("EFI_EVENT", To::Opaque(""));
const EFI_TPL: K = UINTN;
const VOID_P: K = K::P("VOID *", To::Opaque(""));
const VOID_PP: K = K::P("VOID **", To::Type(&VOID_P));
const EFI_GUID_P: K = K::P("EFI_GUID *", To::Opaque("EFI_GUID"));
const CHAR16_P: K = K::P("CHAR16 *", To::Type(&K::U("CHAR16", 2)));
const UINTN_P: K = K::P("UINTN *", To::Type(&UINTN));
const UINT32_P: K = K::P("UINT32 *", To::Type(&UINT32));
const EFI_HANDLE_P: K = K::P("EFI_HANDLE *", To::Type(&EFI_HANDLE));
/// Enumerations are `enum` in C; their values travel as 32-bit integers.
const EFI_ENUM: K = K::U("UINT32", 4);

const EFI_TABLE_HEADER_FIELDS: [Field; 5] = [
    field(0, "Hdr.Signature", UINT64),
    field(8, "Hdr.Revision", UINT32),
    field(0xc, "Hdr.HeaderSize", UINT32),
    field(0x10, "Hdr.CRC32", UINT32),
    field(0x14, "Hdr.Reserved", UINT32),
];

macro_rules! service {
    ($name:literal, $ret:expr, [$($param:literal : $ty:expr),* $(,)?]) => {
        FnSig {
            name: $name,
            ret: $ret,
            params: &[$(($param, $ty)),*],
            variadic: false,
        }
    };
}

macro_rules! table {
    ($tag:literal, $size:expr, [$(($offset:expr, $name:literal, $sig:expr)),* $(,)?]) => {
        Layout {
            tag: $tag,
            size: $size,
            fields: &[
                EFI_TABLE_HEADER_FIELDS[0],
                EFI_TABLE_HEADER_FIELDS[1],
                EFI_TABLE_HEADER_FIELDS[2],
                EFI_TABLE_HEADER_FIELDS[3],
                EFI_TABLE_HEADER_FIELDS[4],
                $(field($offset, $name, K::P($name, To::Fn(&$sig)))),*
            ],
        }
    };
}

pub mod efi {
    use super::*;

    pub static RAISE_TPL: FnSig = service!("EFI_RAISE_TPL", Some(EFI_TPL), ["NewTpl": EFI_TPL]);
    pub static RESTORE_TPL: FnSig = service!("EFI_RESTORE_TPL", None, ["OldTpl": EFI_TPL]);
    pub static ALLOCATE_PAGES: FnSig = service!(
        "EFI_ALLOCATE_PAGES",
        Some(EFI_STATUS),
        [
            "Type": EFI_ENUM,
            "MemoryType": EFI_ENUM,
            "Pages": UINTN,
            "Memory": K::P("EFI_PHYSICAL_ADDRESS *", To::Type(&UINT64)),
        ]
    );
    pub static FREE_PAGES: FnSig = service!(
        "EFI_FREE_PAGES",
        Some(EFI_STATUS),
        ["Memory": UINT64, "Pages": UINTN]
    );
    pub static GET_MEMORY_MAP: FnSig = service!(
        "EFI_GET_MEMORY_MAP",
        Some(EFI_STATUS),
        [
            "MemoryMapSize": UINTN_P,
            "MemoryMap": K::P("EFI_MEMORY_DESCRIPTOR *", To::Opaque("EFI_MEMORY_DESCRIPTOR")),
            "MapKey": UINTN_P,
            "DescriptorSize": UINTN_P,
            "DescriptorVersion": UINT32_P,
        ]
    );
    pub static ALLOCATE_POOL: FnSig = service!(
        "EFI_ALLOCATE_POOL",
        Some(EFI_STATUS),
        ["PoolType": EFI_ENUM, "Size": UINTN, "Buffer": VOID_PP]
    );
    pub static FREE_POOL: FnSig = service!("EFI_FREE_POOL", Some(EFI_STATUS), ["Buffer": VOID_P]);
    pub static CREATE_EVENT: FnSig = service!(
        "EFI_CREATE_EVENT",
        Some(EFI_STATUS),
        [
            "Type": UINT32,
            "NotifyTpl": EFI_TPL,
            "NotifyFunction": K::P("EFI_EVENT_NOTIFY", To::Opaque("")),
            "NotifyContext": VOID_P,
            "Event": K::P("EFI_EVENT *", To::Type(&EFI_EVENT)),
        ]
    );
    pub static SET_TIMER: FnSig = service!(
        "EFI_SET_TIMER",
        Some(EFI_STATUS),
        ["Event": EFI_EVENT, "Type": EFI_ENUM, "TriggerTime": UINT64]
    );
    pub static WAIT_FOR_EVENT: FnSig = service!(
        "EFI_WAIT_FOR_EVENT",
        Some(EFI_STATUS),
        [
            "NumberOfEvents": UINTN,
            "Event": K::P("EFI_EVENT *", To::Type(&EFI_EVENT)),
            "Index": UINTN_P,
        ]
    );
    pub static SIGNAL_EVENT: FnSig =
        service!("EFI_SIGNAL_EVENT", Some(EFI_STATUS), ["Event": EFI_EVENT]);
    pub static CLOSE_EVENT: FnSig =
        service!("EFI_CLOSE_EVENT", Some(EFI_STATUS), ["Event": EFI_EVENT]);
    pub static CHECK_EVENT: FnSig =
        service!("EFI_CHECK_EVENT", Some(EFI_STATUS), ["Event": EFI_EVENT]);
    pub static INSTALL_PROTOCOL_INTERFACE: FnSig = service!(
        "EFI_INSTALL_PROTOCOL_INTERFACE",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE_P,
            "Protocol": EFI_GUID_P,
            "InterfaceType": EFI_ENUM,
            "Interface": VOID_P,
        ]
    );
    pub static REINSTALL_PROTOCOL_INTERFACE: FnSig = service!(
        "EFI_REINSTALL_PROTOCOL_INTERFACE",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE,
            "Protocol": EFI_GUID_P,
            "OldInterface": VOID_P,
            "NewInterface": VOID_P,
        ]
    );
    pub static UNINSTALL_PROTOCOL_INTERFACE: FnSig = service!(
        "EFI_UNINSTALL_PROTOCOL_INTERFACE",
        Some(EFI_STATUS),
        ["Handle": EFI_HANDLE, "Protocol": EFI_GUID_P, "Interface": VOID_P]
    );
    pub static HANDLE_PROTOCOL: FnSig = service!(
        "EFI_HANDLE_PROTOCOL",
        Some(EFI_STATUS),
        ["Handle": EFI_HANDLE, "Protocol": EFI_GUID_P, "Interface": VOID_PP]
    );
    pub static REGISTER_PROTOCOL_NOTIFY: FnSig = service!(
        "EFI_REGISTER_PROTOCOL_NOTIFY",
        Some(EFI_STATUS),
        ["Protocol": EFI_GUID_P, "Event": EFI_EVENT, "Registration": VOID_PP]
    );
    pub static LOCATE_HANDLE: FnSig = service!(
        "EFI_LOCATE_HANDLE",
        Some(EFI_STATUS),
        [
            "SearchType": EFI_ENUM,
            "Protocol": EFI_GUID_P,
            "SearchKey": VOID_P,
            "BufferSize": UINTN_P,
            "Buffer": EFI_HANDLE_P,
        ]
    );
    pub static LOCATE_DEVICE_PATH: FnSig = service!(
        "EFI_LOCATE_DEVICE_PATH",
        Some(EFI_STATUS),
        [
            "Protocol": EFI_GUID_P,
            "DevicePath": K::P("EFI_DEVICE_PATH_PROTOCOL **", To::Opaque("")),
            "Device": EFI_HANDLE_P,
        ]
    );
    pub static INSTALL_CONFIGURATION_TABLE: FnSig = service!(
        "EFI_INSTALL_CONFIGURATION_TABLE",
        Some(EFI_STATUS),
        ["Guid": EFI_GUID_P, "Table": VOID_P]
    );
    pub static LOAD_IMAGE: FnSig = service!(
        "EFI_IMAGE_LOAD",
        Some(EFI_STATUS),
        [
            "BootPolicy": K::U("BOOLEAN", 1),
            "ParentImageHandle": EFI_HANDLE,
            "DevicePath": K::P("EFI_DEVICE_PATH_PROTOCOL *", To::Opaque("")),
            "SourceBuffer": VOID_P,
            "SourceSize": UINTN,
            "ImageHandle": EFI_HANDLE_P,
        ]
    );
    pub static START_IMAGE: FnSig = service!(
        "EFI_IMAGE_START",
        Some(EFI_STATUS),
        [
            "ImageHandle": EFI_HANDLE,
            "ExitDataSize": UINTN_P,
            "ExitData": K::P("CHAR16 **", To::Type(&CHAR16_P)),
        ]
    );
    pub static EXIT: FnSig = service!(
        "EFI_EXIT",
        Some(EFI_STATUS),
        [
            "ImageHandle": EFI_HANDLE,
            "ExitStatus": EFI_STATUS,
            "ExitDataSize": UINTN,
            "ExitData": CHAR16_P,
        ]
    );
    pub static UNLOAD_IMAGE: FnSig =
        service!("EFI_IMAGE_UNLOAD", Some(EFI_STATUS), ["ImageHandle": EFI_HANDLE]);
    pub static EXIT_BOOT_SERVICES: FnSig = service!(
        "EFI_EXIT_BOOT_SERVICES",
        Some(EFI_STATUS),
        ["ImageHandle": EFI_HANDLE, "MapKey": UINTN]
    );
    pub static GET_NEXT_MONOTONIC_COUNT: FnSig = service!(
        "EFI_GET_NEXT_MONOTONIC_COUNT",
        Some(EFI_STATUS),
        ["Count": K::P("UINT64 *", To::Type(&UINT64))]
    );
    pub static STALL: FnSig = service!("EFI_STALL", Some(EFI_STATUS), ["Microseconds": UINTN]);
    pub static SET_WATCHDOG_TIMER: FnSig = service!(
        "EFI_SET_WATCHDOG_TIMER",
        Some(EFI_STATUS),
        [
            "Timeout": UINTN,
            "WatchdogCode": UINT64,
            "DataSize": UINTN,
            "WatchdogData": CHAR16_P,
        ]
    );
    pub static CONNECT_CONTROLLER: FnSig = service!(
        "EFI_CONNECT_CONTROLLER",
        Some(EFI_STATUS),
        [
            "ControllerHandle": EFI_HANDLE,
            "DriverImageHandle": EFI_HANDLE_P,
            "RemainingDevicePath": K::P("EFI_DEVICE_PATH_PROTOCOL *", To::Opaque("")),
            "Recursive": K::U("BOOLEAN", 1),
        ]
    );
    pub static DISCONNECT_CONTROLLER: FnSig = service!(
        "EFI_DISCONNECT_CONTROLLER",
        Some(EFI_STATUS),
        [
            "ControllerHandle": EFI_HANDLE,
            "DriverImageHandle": EFI_HANDLE,
            "ChildHandle": EFI_HANDLE,
        ]
    );
    pub static OPEN_PROTOCOL: FnSig = service!(
        "EFI_OPEN_PROTOCOL",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE,
            "Protocol": EFI_GUID_P,
            "Interface": VOID_PP,
            "AgentHandle": EFI_HANDLE,
            "ControllerHandle": EFI_HANDLE,
            "Attributes": UINT32,
        ]
    );
    pub static CLOSE_PROTOCOL: FnSig = service!(
        "EFI_CLOSE_PROTOCOL",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE,
            "Protocol": EFI_GUID_P,
            "AgentHandle": EFI_HANDLE,
            "ControllerHandle": EFI_HANDLE,
        ]
    );
    pub static OPEN_PROTOCOL_INFORMATION: FnSig = service!(
        "EFI_OPEN_PROTOCOL_INFORMATION",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE,
            "Protocol": EFI_GUID_P,
            "EntryBuffer": K::P("EFI_OPEN_PROTOCOL_INFORMATION_ENTRY **", To::Opaque("")),
            "EntryCount": UINTN_P,
        ]
    );
    pub static PROTOCOLS_PER_HANDLE: FnSig = service!(
        "EFI_PROTOCOLS_PER_HANDLE",
        Some(EFI_STATUS),
        [
            "Handle": EFI_HANDLE,
            "ProtocolBuffer": K::P("EFI_GUID ***", To::Opaque("")),
            "ProtocolBufferCount": UINTN_P,
        ]
    );
    pub static LOCATE_HANDLE_BUFFER: FnSig = service!(
        "EFI_LOCATE_HANDLE_BUFFER",
        Some(EFI_STATUS),
        [
            "SearchType": EFI_ENUM,
            "Protocol": EFI_GUID_P,
            "SearchKey": VOID_P,
            "NoHandles": UINTN_P,
            "Buffer": K::P("EFI_HANDLE **", To::Type(&EFI_HANDLE_P)),
        ]
    );
    pub static LOCATE_PROTOCOL: FnSig = service!(
        "EFI_LOCATE_PROTOCOL",
        Some(EFI_STATUS),
        ["Protocol": EFI_GUID_P, "Registration": VOID_P, "Interface": VOID_PP]
    );
    /// The two variadic installers: only the first parameter is fixed.
    pub static INSTALL_MULTIPLE_PROTOCOL_INTERFACES: FnSig = FnSig {
        name: "EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES",
        ret: Some(EFI_STATUS),
        params: &[("Handle", EFI_HANDLE_P)],
        variadic: true,
    };
    pub static UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES: FnSig = FnSig {
        name: "EFI_UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES",
        ret: Some(EFI_STATUS),
        params: &[("Handle", EFI_HANDLE)],
        variadic: true,
    };
    pub static CALCULATE_CRC32: FnSig = service!(
        "EFI_CALCULATE_CRC32",
        Some(EFI_STATUS),
        ["Data": VOID_P, "DataSize": UINTN, "Crc32": UINT32_P]
    );
    pub static COPY_MEM: FnSig = service!(
        "EFI_COPY_MEM",
        None,
        ["Destination": VOID_P, "Source": VOID_P, "Length": UINTN]
    );
    pub static SET_MEM: FnSig = service!(
        "EFI_SET_MEM",
        None,
        ["Buffer": VOID_P, "Size": UINTN, "Value": K::U("UINT8", 1)]
    );
    pub static CREATE_EVENT_EX: FnSig = service!(
        "EFI_CREATE_EVENT_EX",
        Some(EFI_STATUS),
        [
            "Type": UINT32,
            "NotifyTpl": EFI_TPL,
            "NotifyFunction": K::P("EFI_EVENT_NOTIFY", To::Opaque("")),
            "NotifyContext": VOID_P,
            "EventGroup": EFI_GUID_P,
            "Event": K::P("EFI_EVENT *", To::Type(&EFI_EVENT)),
        ]
    );
    /// The slot after `HandleProtocol` is reserved: its type is `VOID *`.
    pub static RESERVED: FnSig = service!("VOID *", None, []);

    /// `EFI_BOOT_SERVICES`: the table header, then one function pointer
    /// per service in the order of the specification.
    pub static BOOT_SERVICES: Layout = table!(
        "EFI_BOOT_SERVICES",
        0x178,
        [
            (0x18, "RaiseTPL", RAISE_TPL),
            (0x20, "RestoreTPL", RESTORE_TPL),
            (0x28, "AllocatePages", ALLOCATE_PAGES),
            (0x30, "FreePages", FREE_PAGES),
            (0x38, "GetMemoryMap", GET_MEMORY_MAP),
            (0x40, "AllocatePool", ALLOCATE_POOL),
            (0x48, "FreePool", FREE_POOL),
            (0x50, "CreateEvent", CREATE_EVENT),
            (0x58, "SetTimer", SET_TIMER),
            (0x60, "WaitForEvent", WAIT_FOR_EVENT),
            (0x68, "SignalEvent", SIGNAL_EVENT),
            (0x70, "CloseEvent", CLOSE_EVENT),
            (0x78, "CheckEvent", CHECK_EVENT),
            (0x80, "InstallProtocolInterface", INSTALL_PROTOCOL_INTERFACE),
            (
                0x88,
                "ReinstallProtocolInterface",
                REINSTALL_PROTOCOL_INTERFACE
            ),
            (
                0x90,
                "UninstallProtocolInterface",
                UNINSTALL_PROTOCOL_INTERFACE
            ),
            (0x98, "HandleProtocol", HANDLE_PROTOCOL),
            (0xa0, "Reserved", RESERVED),
            (0xa8, "RegisterProtocolNotify", REGISTER_PROTOCOL_NOTIFY),
            (0xb0, "LocateHandle", LOCATE_HANDLE),
            (0xb8, "LocateDevicePath", LOCATE_DEVICE_PATH),
            (
                0xc0,
                "InstallConfigurationTable",
                INSTALL_CONFIGURATION_TABLE
            ),
            (0xc8, "LoadImage", LOAD_IMAGE),
            (0xd0, "StartImage", START_IMAGE),
            (0xd8, "Exit", EXIT),
            (0xe0, "UnloadImage", UNLOAD_IMAGE),
            (0xe8, "ExitBootServices", EXIT_BOOT_SERVICES),
            (0xf0, "GetNextMonotonicCount", GET_NEXT_MONOTONIC_COUNT),
            (0xf8, "Stall", STALL),
            (0x100, "SetWatchdogTimer", SET_WATCHDOG_TIMER),
            (0x108, "ConnectController", CONNECT_CONTROLLER),
            (0x110, "DisconnectController", DISCONNECT_CONTROLLER),
            (0x118, "OpenProtocol", OPEN_PROTOCOL),
            (0x120, "CloseProtocol", CLOSE_PROTOCOL),
            (0x128, "OpenProtocolInformation", OPEN_PROTOCOL_INFORMATION),
            (0x130, "ProtocolsPerHandle", PROTOCOLS_PER_HANDLE),
            (0x138, "LocateHandleBuffer", LOCATE_HANDLE_BUFFER),
            (0x140, "LocateProtocol", LOCATE_PROTOCOL),
            (
                0x148,
                "InstallMultipleProtocolInterfaces",
                INSTALL_MULTIPLE_PROTOCOL_INTERFACES
            ),
            (
                0x150,
                "UninstallMultipleProtocolInterfaces",
                UNINSTALL_MULTIPLE_PROTOCOL_INTERFACES
            ),
            (0x158, "CalculateCrc32", CALCULATE_CRC32),
            (0x160, "CopyMem", COPY_MEM),
            (0x168, "SetMem", SET_MEM),
            (0x170, "CreateEventEx", CREATE_EVENT_EX),
        ]
    );

    pub static GET_TIME: FnSig = service!(
        "EFI_GET_TIME",
        Some(EFI_STATUS),
        [
            "Time": K::P("EFI_TIME *", To::Opaque("EFI_TIME")),
            "Capabilities": K::P("EFI_TIME_CAPABILITIES *", To::Opaque("")),
        ]
    );
    pub static SET_TIME: FnSig = service!(
        "EFI_SET_TIME",
        Some(EFI_STATUS),
        ["Time": K::P("EFI_TIME *", To::Opaque("EFI_TIME"))]
    );
    pub static GET_WAKEUP_TIME: FnSig = service!(
        "EFI_GET_WAKEUP_TIME",
        Some(EFI_STATUS),
        [
            "Enabled": K::P("BOOLEAN *", To::Type(&K::U("BOOLEAN", 1))),
            "Pending": K::P("BOOLEAN *", To::Type(&K::U("BOOLEAN", 1))),
            "Time": K::P("EFI_TIME *", To::Opaque("EFI_TIME")),
        ]
    );
    pub static SET_WAKEUP_TIME: FnSig = service!(
        "EFI_SET_WAKEUP_TIME",
        Some(EFI_STATUS),
        [
            "Enable": K::U("BOOLEAN", 1),
            "Time": K::P("EFI_TIME *", To::Opaque("EFI_TIME")),
        ]
    );
    pub static SET_VIRTUAL_ADDRESS_MAP: FnSig = service!(
        "EFI_SET_VIRTUAL_ADDRESS_MAP",
        Some(EFI_STATUS),
        [
            "MemoryMapSize": UINTN,
            "DescriptorSize": UINTN,
            "DescriptorVersion": UINT32,
            "VirtualMap": K::P("EFI_MEMORY_DESCRIPTOR *", To::Opaque("EFI_MEMORY_DESCRIPTOR")),
        ]
    );
    pub static CONVERT_POINTER: FnSig = service!(
        "EFI_CONVERT_POINTER",
        Some(EFI_STATUS),
        ["DebugDisposition": UINTN, "Address": VOID_PP]
    );
    pub static GET_VARIABLE: FnSig = service!(
        "EFI_GET_VARIABLE",
        Some(EFI_STATUS),
        [
            "VariableName": CHAR16_P,
            "VendorGuid": EFI_GUID_P,
            "Attributes": UINT32_P,
            "DataSize": UINTN_P,
            "Data": VOID_P,
        ]
    );
    pub static GET_NEXT_VARIABLE_NAME: FnSig = service!(
        "EFI_GET_NEXT_VARIABLE_NAME",
        Some(EFI_STATUS),
        [
            "VariableNameSize": UINTN_P,
            "VariableName": CHAR16_P,
            "VendorGuid": EFI_GUID_P,
        ]
    );
    pub static SET_VARIABLE: FnSig = service!(
        "EFI_SET_VARIABLE",
        Some(EFI_STATUS),
        [
            "VariableName": CHAR16_P,
            "VendorGuid": EFI_GUID_P,
            "Attributes": UINT32,
            "DataSize": UINTN,
            "Data": VOID_P,
        ]
    );
    pub static GET_NEXT_HIGH_MONO_COUNT: FnSig = service!(
        "EFI_GET_NEXT_HIGH_MONO_COUNT",
        Some(EFI_STATUS),
        ["HighCount": UINT32_P]
    );
    pub static RESET_SYSTEM: FnSig = service!(
        "EFI_RESET_SYSTEM",
        None,
        [
            "ResetType": EFI_ENUM,
            "ResetStatus": EFI_STATUS,
            "DataSize": UINTN,
            "ResetData": VOID_P,
        ]
    );
    pub static UPDATE_CAPSULE: FnSig = service!(
        "EFI_UPDATE_CAPSULE",
        Some(EFI_STATUS),
        [
            "CapsuleHeaderArray": K::P("EFI_CAPSULE_HEADER **", To::Opaque("")),
            "CapsuleCount": UINTN,
            "ScatterGatherList": UINT64,
        ]
    );
    pub static QUERY_CAPSULE_CAPABILITIES: FnSig = service!(
        "EFI_QUERY_CAPSULE_CAPABILITIES",
        Some(EFI_STATUS),
        [
            "CapsuleHeaderArray": K::P("EFI_CAPSULE_HEADER **", To::Opaque("")),
            "CapsuleCount": UINTN,
            "MaximumCapsuleSize": K::P("UINT64 *", To::Type(&UINT64)),
            "ResetType": K::P("EFI_RESET_TYPE *", To::Type(&EFI_ENUM)),
        ]
    );
    pub static QUERY_VARIABLE_INFO: FnSig = service!(
        "EFI_QUERY_VARIABLE_INFO",
        Some(EFI_STATUS),
        [
            "Attributes": UINT32,
            "MaximumVariableStorageSize": K::P("UINT64 *", To::Type(&UINT64)),
            "RemainingVariableStorageSize": K::P("UINT64 *", To::Type(&UINT64)),
            "MaximumVariableSize": K::P("UINT64 *", To::Type(&UINT64)),
        ]
    );

    pub static RUNTIME_SERVICES: Layout = table!(
        "EFI_RUNTIME_SERVICES",
        0x88,
        [
            (0x18, "GetTime", GET_TIME),
            (0x20, "SetTime", SET_TIME),
            (0x28, "GetWakeupTime", GET_WAKEUP_TIME),
            (0x30, "SetWakeupTime", SET_WAKEUP_TIME),
            (0x38, "SetVirtualAddressMap", SET_VIRTUAL_ADDRESS_MAP),
            (0x40, "ConvertPointer", CONVERT_POINTER),
            (0x48, "GetVariable", GET_VARIABLE),
            (0x50, "GetNextVariableName", GET_NEXT_VARIABLE_NAME),
            (0x58, "SetVariable", SET_VARIABLE),
            (0x60, "GetNextHighMonotonicCount", GET_NEXT_HIGH_MONO_COUNT),
            (0x68, "ResetSystem", RESET_SYSTEM),
            (0x70, "UpdateCapsule", UPDATE_CAPSULE),
            (0x78, "QueryCapsuleCapabilities", QUERY_CAPSULE_CAPABILITIES),
            (0x80, "QueryVariableInfo", QUERY_VARIABLE_INFO),
        ]
    );

    macro_rules! text_output_p {
        () => {
            K::P(
                "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *",
                To::Struct(&SIMPLE_TEXT_OUTPUT),
            )
        };
    }

    pub static TEXT_RESET: FnSig = service!(
        "EFI_TEXT_RESET",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "ExtendedVerification": K::U("BOOLEAN", 1)]
    );
    pub static TEXT_STRING: FnSig = service!(
        "EFI_TEXT_STRING",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "String": CHAR16_P]
    );
    pub static TEXT_QUERY_MODE: FnSig = service!(
        "EFI_TEXT_QUERY_MODE",
        Some(EFI_STATUS),
        [
            "This": text_output_p!(),
            "ModeNumber": UINTN,
            "Columns": UINTN_P,
            "Rows": UINTN_P,
        ]
    );
    pub static TEXT_SET_MODE: FnSig = service!(
        "EFI_TEXT_SET_MODE",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "ModeNumber": UINTN]
    );
    pub static TEXT_SET_ATTRIBUTE: FnSig = service!(
        "EFI_TEXT_SET_ATTRIBUTE",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "Attribute": UINTN]
    );
    pub static TEXT_CLEAR_SCREEN: FnSig =
        service!("EFI_TEXT_CLEAR_SCREEN", Some(EFI_STATUS), ["This": text_output_p!()]);
    pub static TEXT_SET_CURSOR_POSITION: FnSig = service!(
        "EFI_TEXT_SET_CURSOR_POSITION",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "Column": UINTN, "Row": UINTN]
    );
    pub static TEXT_ENABLE_CURSOR: FnSig = service!(
        "EFI_TEXT_ENABLE_CURSOR",
        Some(EFI_STATUS),
        ["This": text_output_p!(), "Visible": K::U("BOOLEAN", 1)]
    );

    pub static SIMPLE_TEXT_OUTPUT: Layout = Layout {
        tag: "EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL",
        size: 0x50,
        fields: &[
            field(0, "Reset", K::P("EFI_TEXT_RESET", To::Fn(&TEXT_RESET))),
            field(
                8,
                "OutputString",
                K::P("EFI_TEXT_STRING", To::Fn(&TEXT_STRING)),
            ),
            field(
                0x10,
                "TestString",
                K::P("EFI_TEXT_TEST_STRING", To::Fn(&TEXT_STRING)),
            ),
            field(
                0x18,
                "QueryMode",
                K::P("EFI_TEXT_QUERY_MODE", To::Fn(&TEXT_QUERY_MODE)),
            ),
            field(
                0x20,
                "SetMode",
                K::P("EFI_TEXT_SET_MODE", To::Fn(&TEXT_SET_MODE)),
            ),
            field(
                0x28,
                "SetAttribute",
                K::P("EFI_TEXT_SET_ATTRIBUTE", To::Fn(&TEXT_SET_ATTRIBUTE)),
            ),
            field(
                0x30,
                "ClearScreen",
                K::P("EFI_TEXT_CLEAR_SCREEN", To::Fn(&TEXT_CLEAR_SCREEN)),
            ),
            field(
                0x38,
                "SetCursorPosition",
                K::P(
                    "EFI_TEXT_SET_CURSOR_POSITION",
                    To::Fn(&TEXT_SET_CURSOR_POSITION),
                ),
            ),
            field(
                0x40,
                "EnableCursor",
                K::P("EFI_TEXT_ENABLE_CURSOR", To::Fn(&TEXT_ENABLE_CURSOR)),
            ),
            field(
                0x48,
                "Mode",
                K::P(
                    "SIMPLE_TEXT_OUTPUT_MODE *",
                    To::Opaque("SIMPLE_TEXT_OUTPUT_MODE"),
                ),
            ),
        ],
    };

    pub static SYSTEM_TABLE: Layout = Layout {
        tag: "EFI_SYSTEM_TABLE",
        size: 0x78,
        fields: &[
            EFI_TABLE_HEADER_FIELDS[0],
            EFI_TABLE_HEADER_FIELDS[1],
            EFI_TABLE_HEADER_FIELDS[2],
            EFI_TABLE_HEADER_FIELDS[3],
            EFI_TABLE_HEADER_FIELDS[4],
            field(0x18, "FirmwareVendor", CHAR16_P),
            field(0x20, "FirmwareRevision", UINT32),
            field(0x28, "ConsoleInHandle", EFI_HANDLE),
            field(
                0x30,
                "ConIn",
                K::P(
                    "EFI_SIMPLE_TEXT_INPUT_PROTOCOL *",
                    To::Opaque("EFI_SIMPLE_TEXT_INPUT_PROTOCOL"),
                ),
            ),
            field(0x38, "ConsoleOutHandle", EFI_HANDLE),
            field(0x40, "ConOut", text_output_p!()),
            field(0x48, "StandardErrorHandle", EFI_HANDLE),
            field(0x50, "StdErr", text_output_p!()),
            field(
                0x58,
                "RuntimeServices",
                K::P("EFI_RUNTIME_SERVICES *", To::Struct(&RUNTIME_SERVICES)),
            ),
            field(
                0x60,
                "BootServices",
                K::P("EFI_BOOT_SERVICES *", To::Struct(&BOOT_SERVICES)),
            ),
            field(0x68, "NumberOfTableEntries", UINTN),
            field(
                0x70,
                "ConfigurationTable",
                K::P(
                    "EFI_CONFIGURATION_TABLE *",
                    To::Opaque("EFI_CONFIGURATION_TABLE"),
                ),
            ),
        ],
    };

    /// `EFI_STATUS EFIAPI EFI_IMAGE_ENTRY_POINT(EFI_HANDLE ImageHandle,
    /// EFI_SYSTEM_TABLE *SystemTable)`. `EFIAPI` is the Microsoft x64
    /// convention on x86-64 and AAPCS64 on AArch64.
    pub static IMAGE_ENTRY_POINT: FnSig = service!(
        "EFI_IMAGE_ENTRY_POINT",
        Some(EFI_STATUS),
        [
            "ImageHandle": EFI_HANDLE,
            "SystemTable": K::P("EFI_SYSTEM_TABLE *", To::Struct(&SYSTEM_TABLE)),
        ]
    );
}

/// Every structure layout here, for a pointee named by its tag in another
/// table (the prototype database spells `PUNICODE_STRING` as a pointer to
/// `struct _UNICODE_STRING`).
pub fn layout_by_tag(tag: &str) -> Option<&'static Layout> {
    [
        &UNICODE_STRING,
        &DRIVER_OBJECT,
        &DRIVER_EXTENSION,
        &efi::SYSTEM_TABLE,
        &efi::BOOT_SERVICES,
        &efi::RUNTIME_SERVICES,
        &efi::SIMPLE_TEXT_OUTPUT,
    ]
    .into_iter()
    .find(|layout| layout.tag == tag)
}

/// The targets whose libc or Win32 structure layouts zword holds (the
/// array-types layer, `PassSet::ARRAY_TYPES`). A layout is used only for
/// the target it was written for: LP64 Linux and LLP64 Windows lay the
/// same documented structure out differently, and Linux's `struct stat`
/// differs between x86-64 and AArch64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiLayouts {
    /// ELF, x86-64, the GNU C library (LP64).
    LinuxX64,
    /// ELF, AArch64, the GNU C library (LP64, the generic `stat`).
    LinuxArm64,
    /// PE32+, x86-64 or AArch64 (LLP64).
    Windows64,
}

impl AbiLayouts {
    /// The layouts of an image's format and architecture, if zword holds
    /// any. Mach-O is not one: Darwin's `passwd` and `stat` differ.
    pub fn for_image(format: &str, architecture: &str) -> Option<Self> {
        match (format, architecture) {
            ("elf", "x86_64") => Some(Self::LinuxX64),
            ("elf", "aarch64" | "arm64") => Some(Self::LinuxArm64),
            ("pe", "x86_64" | "aarch64" | "arm64") => Some(Self::Windows64),
            _ => None,
        }
    }
}

/// Layouts of the GNU C library on LP64 Linux, written from the POSIX
/// descriptions of `<pwd.h>`, `<grp.h>`, `<time.h>`, `<sys/time.h>` and
/// `<sys/stat.h>` and the field order of the LP64 Linux ABI (the Linux
/// `stat(2)` manual page; `struct stat` follows the x86-64 kernel ABI and
/// the generic one of AArch64). No glibc header was used; the field order
/// and sizes agree with musl 1.2.6's `struct passwd`, `group`, `tm`,
/// `timespec`, `timeval` and its x86_64 and generic `bits/stat.h` (MIT).
/// Offsets follow from natural alignment.
pub mod posix {
    use super::{Field, K, Layout, To, field};

    const CHAR_P: K = K::P("char *", To::Type(&K::S("char", 1)));
    const CHAR_PP: K = K::P("char **", To::Type(&CHAR_P));
    const UID: K = K::U("uid_t", 4);
    const GID: K = K::U("gid_t", 4);
    const MODE: K = K::U("mode_t", 4);
    const DEV: K = K::U("dev_t", 8);
    const INO: K = K::U("ino_t", 8);
    const TIME: K = K::S("time_t", 8);
    const LONG: K = K::S("long", 8);
    const INT: K = K::S("int", 4);
    const OFF: K = K::S("off_t", 8);
    const BLKCNT: K = K::S("blkcnt_t", 8);

    pub static PASSWD: Layout = Layout {
        tag: "passwd",
        size: 48,
        fields: &[
            field(0, "pw_name", CHAR_P),
            field(8, "pw_passwd", CHAR_P),
            field(16, "pw_uid", UID),
            field(20, "pw_gid", GID),
            field(24, "pw_gecos", CHAR_P),
            field(32, "pw_dir", CHAR_P),
            field(40, "pw_shell", CHAR_P),
        ],
    };

    pub static GROUP: Layout = Layout {
        tag: "group",
        size: 32,
        fields: &[
            field(0, "gr_name", CHAR_P),
            field(8, "gr_passwd", CHAR_P),
            field(16, "gr_gid", GID),
            field(24, "gr_mem", CHAR_PP),
        ],
    };

    pub static TM: Layout = Layout {
        tag: "tm",
        size: 56,
        fields: &[
            field(0, "tm_sec", INT),
            field(4, "tm_min", INT),
            field(8, "tm_hour", INT),
            field(12, "tm_mday", INT),
            field(16, "tm_mon", INT),
            field(20, "tm_year", INT),
            field(24, "tm_wday", INT),
            field(28, "tm_yday", INT),
            field(32, "tm_isdst", INT),
            field(40, "tm_gmtoff", LONG),
            field(
                48,
                "tm_zone",
                K::P("const char *", To::Type(&K::S("char", 1))),
            ),
        ],
    };

    pub static TIMESPEC: Layout = Layout {
        tag: "timespec",
        size: 16,
        fields: &[field(0, "tv_sec", TIME), field(8, "tv_nsec", LONG)],
    };

    pub static TIMEVAL: Layout = Layout {
        tag: "timeval",
        size: 16,
        fields: &[
            field(0, "tv_sec", TIME),
            field(8, "tv_usec", K::S("suseconds_t", 8)),
        ],
    };

    /// The three `struct timespec` times from `at`, which C names
    /// `st_atim.tv_sec` (`st_atime` is a macro for it), and so on.
    const fn times(at: u32) -> [Field; 6] {
        [
            field(at, "st_atim.tv_sec", TIME),
            field(at + 8, "st_atim.tv_nsec", LONG),
            field(at + 16, "st_mtim.tv_sec", TIME),
            field(at + 24, "st_mtim.tv_nsec", LONG),
            field(at + 32, "st_ctim.tv_sec", TIME),
            field(at + 40, "st_ctim.tv_nsec", LONG),
        ]
    }

    /// Both LP64 ports put the times at 72.
    const TIMES: [Field; 6] = times(72);

    pub static STAT_X64: Layout = Layout {
        tag: "stat",
        size: 144,
        fields: &[
            field(0, "st_dev", DEV),
            field(8, "st_ino", INO),
            field(16, "st_nlink", K::U("nlink_t", 8)),
            field(24, "st_mode", MODE),
            field(28, "st_uid", UID),
            field(32, "st_gid", GID),
            field(40, "st_rdev", DEV),
            field(48, "st_size", OFF),
            field(56, "st_blksize", K::S("blksize_t", 8)),
            field(64, "st_blocks", BLKCNT),
            TIMES[0],
            TIMES[1],
            TIMES[2],
            TIMES[3],
            TIMES[4],
            TIMES[5],
        ],
    };

    pub static STAT_ARM64: Layout = Layout {
        tag: "stat",
        size: 128,
        fields: &[
            field(0, "st_dev", DEV),
            field(8, "st_ino", INO),
            field(16, "st_mode", MODE),
            field(20, "st_nlink", K::U("nlink_t", 4)),
            field(24, "st_uid", UID),
            field(28, "st_gid", GID),
            field(32, "st_rdev", DEV),
            field(48, "st_size", OFF),
            field(56, "st_blksize", K::S("blksize_t", 4)),
            field(64, "st_blocks", BLKCNT),
            TIMES[0],
            TIMES[1],
            TIMES[2],
            TIMES[3],
            TIMES[4],
            TIMES[5],
        ],
    };
}

/// Layouts of the Windows native API on 64-bit Windows (LLP64), written
/// from Microsoft Learn ("OBJECT_ATTRIBUTES structure (ntdef.h)",
/// "IO_STATUS_BLOCK structure (wdm.h)", "LIST_ENTRY structure (ntdef.h)",
/// "CLIENT_ID", "RTL_BITMAP" and `RTL_CRITICAL_SECTION` of `winnt.h`);
/// offsets follow from natural alignment and match the documented sizes
/// (`OBJECT_ATTRIBUTES` is 0x30 bytes).
pub mod nt {
    use super::{K, Layout, NTSTATUS, PUNICODE_STRING, PVOID, To, ULONG, field};

    const HANDLE: K = K::P("HANDLE", To::Opaque(""));
    const ULONG_PTR: K = K::U("ULONG_PTR", 8);
    const LONG: K = K::S("LONG", 4);

    pub static OBJECT_ATTRIBUTES: Layout = Layout {
        tag: "_OBJECT_ATTRIBUTES",
        size: 0x30,
        fields: &[
            field(0, "Length", ULONG),
            field(8, "RootDirectory", HANDLE),
            field(0x10, "ObjectName", PUNICODE_STRING),
            field(0x18, "Attributes", ULONG),
            field(0x20, "SecurityDescriptor", PVOID),
            field(0x28, "SecurityQualityOfService", PVOID),
        ],
    };

    /// `Status` and `Pointer` share offset 0 (an anonymous union): a
    /// 32-bit access reads `Status`, a 64-bit one `Pointer`.
    pub static IO_STATUS_BLOCK: Layout = Layout {
        tag: "_IO_STATUS_BLOCK",
        size: 16,
        fields: &[
            field(0, "Status", NTSTATUS),
            field(0, "Pointer", PVOID),
            field(8, "Information", ULONG_PTR),
        ],
    };

    pub static LIST_ENTRY: Layout = Layout {
        tag: "_LIST_ENTRY",
        size: 16,
        fields: &[
            field(0, "Flink", K::P("PLIST_ENTRY", To::Struct(&LIST_ENTRY))),
            field(8, "Blink", K::P("PLIST_ENTRY", To::Struct(&LIST_ENTRY))),
        ],
    };

    pub static CLIENT_ID: Layout = Layout {
        tag: "_CLIENT_ID",
        size: 16,
        fields: &[
            field(0, "UniqueProcess", HANDLE),
            field(8, "UniqueThread", HANDLE),
        ],
    };

    pub static RTL_BITMAP: Layout = Layout {
        tag: "_RTL_BITMAP",
        size: 16,
        fields: &[
            field(0, "SizeOfBitMap", ULONG),
            field(8, "Buffer", K::P("PULONG", To::Type(&ULONG))),
        ],
    };

    pub static RTL_CRITICAL_SECTION: Layout = Layout {
        tag: "_RTL_CRITICAL_SECTION",
        size: 0x28,
        fields: &[
            field(0, "DebugInfo", PVOID),
            field(8, "LockCount", LONG),
            field(0xc, "RecursionCount", LONG),
            field(0x10, "OwningThread", HANDLE),
            field(0x18, "LockSemaphore", HANDLE),
            field(0x20, "SpinCount", ULONG_PTR),
        ],
    };
}

/// The layout of a structure tag for `target` (the array-types layer): the
/// built-in ones of [`layout_by_tag`], then the target's libc or Win32
/// layouts. Nothing for a tag the target's tables do not hold.
pub fn layout_for_target(tag: &str, target: AbiLayouts) -> Option<&'static Layout> {
    if let Some(layout) = layout_by_tag(tag) {
        return Some(layout);
    }
    let table: &[&'static Layout] = match target {
        AbiLayouts::LinuxX64 => &[
            &posix::PASSWD,
            &posix::GROUP,
            &posix::TM,
            &posix::TIMESPEC,
            &posix::TIMEVAL,
            &posix::STAT_X64,
        ],
        AbiLayouts::LinuxArm64 => &[
            &posix::PASSWD,
            &posix::GROUP,
            &posix::TM,
            &posix::TIMESPEC,
            &posix::TIMEVAL,
            &posix::STAT_ARM64,
        ],
        AbiLayouts::Windows64 => &[
            &nt::OBJECT_ATTRIBUTES,
            &nt::IO_STATUS_BLOCK,
            &nt::LIST_ENTRY,
            &nt::CLIENT_ID,
            &nt::RTL_BITMAP,
            &nt::RTL_CRITICAL_SECTION,
        ],
    };
    table.iter().copied().find(|layout| layout.tag == tag)
}

/// The layout of any table here with `tag` and `size`, whatever its
/// target: how a callee log names a layout it records (the wrapper-pointer
/// layer). The targets' `stat` layouts share a tag and differ in size.
pub fn layout_by_tag_and_size(tag: &str, size: u32) -> Option<&'static Layout> {
    [
        AbiLayouts::LinuxX64,
        AbiLayouts::LinuxArm64,
        AbiLayouts::Windows64,
    ]
    .into_iter()
    .filter_map(|target| layout_for_target(tag, target))
    .find(|layout| layout.size == size)
}

/// The documented size, in bytes, of a Windows structure whose fields
/// these tables do not hold, by its tag, for PE32+ images (LLP64, 8-byte
/// pointers). Used only to bound a frame object whose address a prototype
/// passes as a pointer to the structure (the use-types layer,
/// `inferred_types/frame.rs`): a callee may touch that many bytes.
///
/// Each size follows from the member list Microsoft Learn documents for
/// the structure (the header named beside it) and natural alignment:
/// `LONG`, `DWORD`, `UINT`, `BOOL` and `int` are 4 bytes, `WORD` and
/// `WCHAR` 2, handles and pointers 8.
pub fn documented_size(tag: &str, target: AbiLayouts) -> Option<u32> {
    if target != AbiLayouts::Windows64 {
        return None;
    }
    Some(match tag {
        // windef.h: RECT is four LONG; POINT and SIZE are two.
        "tagRECT" | "_RECTL" => 16,
        "tagPOINT" | "_POINTL" | "tagSIZE" => 8,
        // minwinbase.h: FILETIME is two DWORD; SYSTEMTIME is eight WORD.
        "_FILETIME" => 8,
        "_SYSTEMTIME" => 16,
        // guiddef.h: GUID is a DWORD, two WORD and eight bytes.
        "_GUID" => 16,
        // winnt.h: EXCEPTION_RECORD is two DWORD, two pointers, a DWORD,
        // four bytes of alignment and EXCEPTION_MAXIMUM_PARAMETERS (15)
        // ULONG_PTR.
        "_EXCEPTION_RECORD" => 152,
        // winuser.h: MSG is a handle, a UINT, WPARAM, LPARAM, a DWORD and
        // a POINT, padded to a multiple of 8.
        "tagMSG" => 48,
        // winuser.h: PAINTSTRUCT is a handle, a BOOL, a RECT, two BOOL and
        // 32 bytes, padded to a multiple of 8.
        "tagPAINTSTRUCT" => 72,
        // winuser.h: WINDOWPLACEMENT is three UINT, two POINT and a RECT.
        "tagWINDOWPLACEMENT" => 44,
        // wingdi.h: LOGFONTW is five LONG, eight bytes and LF_FACESIZE
        // (32) WCHAR.
        "tagLOGFONTW" => 92,
        // wingdi.h: TEXTMETRICW is eleven LONG, four WCHAR and five
        // bytes, padded to a multiple of 4.
        "tagTEXTMETRICW" => 60,
        // minwinbase.h: OVERLAPPED is two ULONG_PTR, a union of two DWORD
        // or a pointer, and a handle.
        "_OVERLAPPED" => 32,
        // minwinbase.h: SECURITY_ATTRIBUTES is a DWORD, a pointer and a
        // BOOL, each in 8 bytes.
        "_SECURITY_ATTRIBUTES" => 24,
        _ => return None,
    })
}

// --- OpenSSL BIO ------------------------------------------------------------

const BIO_P: K = K::P("BIO *", To::Opaque("bio_st"));
const INT: K = K::S("int", 4);
const LONG: K = K::S("long", 8);
const CONST_VOID_P: K = K::P("const void *", To::Opaque(""));
const CONST_CHAR_P: K = K::P("const char *", To::Type(&K::S("char", 1)));
const CHAR_P: K = K::P("char *", To::Type(&K::S("char", 1)));

pub static OPENSSL: [FnSig; 17] = [
    FnSig {
        name: "BIO_printf",
        ret: Some(INT),
        params: &[("bio", BIO_P), ("format", CONST_CHAR_P)],
        variadic: true,
    },
    sig(
        "BIO_write",
        Some(INT),
        &[("b", BIO_P), ("data", CONST_VOID_P), ("dlen", INT)],
    ),
    sig(
        "BIO_read",
        Some(INT),
        &[
            ("b", BIO_P),
            ("data", K::P("void *", To::Opaque(""))),
            ("dlen", INT),
        ],
    ),
    sig(
        "BIO_puts",
        Some(INT),
        &[("b", BIO_P), ("buf", CONST_CHAR_P)],
    ),
    sig(
        "BIO_gets",
        Some(INT),
        &[("b", BIO_P), ("buf", CHAR_P), ("size", INT)],
    ),
    sig(
        "BIO_indent",
        Some(INT),
        &[("b", BIO_P), ("indent", INT), ("max", INT)],
    ),
    sig(
        "BIO_dump",
        Some(INT),
        &[("b", BIO_P), ("bytes", CONST_VOID_P), ("len", INT)],
    ),
    sig(
        "BIO_dump_indent",
        Some(INT),
        &[
            ("b", BIO_P),
            ("bytes", CONST_VOID_P),
            ("len", INT),
            ("indent", INT),
        ],
    ),
    sig(
        "BIO_new",
        Some(BIO_P),
        &[(
            "type",
            K::P("const BIO_METHOD *", To::Opaque("bio_method_st")),
        )],
    ),
    sig("BIO_free", Some(INT), &[("a", BIO_P)]),
    sig("BIO_free_all", None, &[("a", BIO_P)]),
    sig("BIO_vfree", None, &[("a", BIO_P)]),
    sig(
        "BIO_ctrl",
        Some(LONG),
        &[
            ("bp", BIO_P),
            ("cmd", INT),
            ("larg", LONG),
            ("parg", K::P("void *", To::Opaque(""))),
        ],
    ),
    sig(
        "BIO_new_mem_buf",
        Some(BIO_P),
        &[("buf", CONST_VOID_P), ("len", INT)],
    ),
    sig(
        "BIO_s_mem",
        Some(K::P("const BIO_METHOD *", To::Opaque("bio_method_st"))),
        &[],
    ),
    sig(
        "ASN1_parse_dump",
        Some(INT),
        &[
            ("bp", BIO_P),
            (
                "pp",
                K::P("const unsigned char *", To::Type(&K::U("unsigned char", 1))),
            ),
            ("len", LONG),
            ("indent", INT),
            ("dump", INT),
        ],
    ),
    sig(
        "i2a_ASN1_OBJECT",
        Some(INT),
        &[
            ("bp", BIO_P),
            (
                "a",
                K::P("const ASN1_OBJECT *", To::Opaque("asn1_object_st")),
            ),
        ],
    ),
];

pub fn openssl(name: &str) -> Option<&'static FnSig> {
    OPENSSL.iter().find(|row| row.name == name)
}
