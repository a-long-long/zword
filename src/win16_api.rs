//! Optional Win16 import name and ABI catalog for NE images.
//!
//! Win95/98-era NE modules import most Win16 core APIs by ordinal only, so an
//! ordinal-only import otherwise prints as `KERNEL_ordinal_15` and carries no
//! callee-side ABI facts. This module supplies a self-contained table of
//! public Win16 `KERNEL`, `USER` and `GDI` ordinal facts (ordinal, exported
//! name, Pascal argument bytes), cross-checked against the publicly documented
//! Win16 ordinal assignments. It also accepts an operator-supplied JSON
//! catalog so private modules such as `MFC200.dll` can be described without
//! rebuilding zword.
//!
//! The catalog is inactive by default; existing NE analyses are unchanged.
//! Set `ZWORD_WIN16_API=core` to enable the built-in core table, or
//! `ZWORD_WIN16_API=/path/to/catalog.json` to load a custom catalog (which
//! extends the core table unless `"extends_core": false`). See
//! `docs/ne-16bit.md` for the catalog format.
//!
//! Under the Win16 `__pascal` convention the callee pops its own argument
//! bytes and preserves `CS`, `CS_BASE`, `FLAGS` and `DF`; `CX` and `DX` are
//! volatile. A catalog entry with known `param_bytes` supplies those facts
//! when call-site evidence alone cannot recover them. Call-site evidence
//! still takes precedence for stack balance, so a catalog entry never
//! contradicts an observed `add sp, N` or `retf N`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde::Deserialize;

use crate::pe_metadata::{PeImportTable, PeImportTarget};

/// Bits of caller state preserved by a Win16 `__pascal` callee, in the
/// encoding of [`crate::x86_16_abi::X86_16Call::preserves`].
pub(crate) const WIN16_KEEPS_CX: u32 = 1 << 0;
pub(crate) const WIN16_KEEPS_DX: u32 = 1 << 1;
pub(crate) const WIN16_KEEPS_CS: u32 = 1 << 2;
pub(crate) const WIN16_KEEPS_CS_BASE: u32 = 1 << 3;
pub(crate) const WIN16_KEEPS_FLAGS: u32 = 1 << 4;
pub(crate) const WIN16_KEEPS_DF: u32 = 1 << 5;
pub(crate) const WIN16_PASCAL_PRESERVES: u32 = WIN16_KEEPS_CS
    | WIN16_KEEPS_CS_BASE
    | WIN16_KEEPS_FLAGS
    | WIN16_KEEPS_DF;

const MAX_PARAM_BYTES: u16 = 255;

/// What the catalog knows about one Win16 import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win16Api {
    /// Exported API name, when the ordinal is known.
    pub name: Option<String>,
    /// Pascal argument bytes popped by the callee, when known.
    pub param_bytes: Option<u16>,
    /// Tracked caller state preserved by the callee, when known.
    pub preserves: Option<u32>,
}

impl Win16Api {
    fn from_name(name: &str, param_bytes: Option<u16>, preserves: Option<u32>) -> Self {
        let preserves = preserves.or_else(|| param_bytes.map(|_| WIN16_PASCAL_PRESERVES));
        Self {
            name: Some(name.to_owned()),
            param_bytes,
            preserves,
        }
    }

    /// The 2-byte stack argument slots implied by `param_bytes`, capped at
    /// the caller argument recovery limit.
    pub(crate) fn stack_slots(&self) -> Option<u8> {
        let bytes = self.param_bytes?;
        if bytes % 2 != 0 {
            return None;
        }
        u8::try_from(bytes / 2).ok().filter(|slots| *slots <= 12)
    }
}

/// A named collection of Win16 import facts, keyed by normalized module name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Win16ApiCatalog {
    by_ordinal: BTreeMap<(String, u16), Win16Api>,
    by_name: BTreeMap<(String, String), Win16Api>,
}

static ACTIVE: OnceLock<Option<Arc<Win16ApiCatalog>>> = OnceLock::new();
static TEST_OVERRIDE: Mutex<Option<Option<Arc<Win16ApiCatalog>>>> = Mutex::new(None);

/// Returns the active catalog, if `ZWORD_WIN16_API` enabled one.
pub(crate) fn active() -> Option<Arc<Win16ApiCatalog>> {
    if let Ok(guard) = TEST_OVERRIDE.lock()
        && let Some(value) = guard.as_ref()
    {
        return value.clone();
    }
    ACTIVE.get_or_init(load_from_env).clone()
}

/// Overrides the active catalog for a test. `None` clears the override.
#[cfg(test)]
pub(crate) fn set_active_for_test(value: Option<Arc<Win16ApiCatalog>>) {
    *TEST_OVERRIDE.lock().expect("win16 api test lock") = value.map(Some);
}

fn load_from_env() -> Option<Arc<Win16ApiCatalog>> {
    let spec = std::env::var("ZWORD_WIN16_API").ok()?;
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let catalog = if spec.eq_ignore_ascii_case("core") {
        Win16ApiCatalog::core()
    } else {
        let text = match std::fs::read_to_string(spec) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("zword: cannot read ZWORD_WIN16_API {spec:?}: {error}");
                return None;
            }
        };
        match Win16ApiCatalog::from_json(&text) {
            Ok(catalog) => catalog,
            Err(error) => {
                eprintln!("zword: invalid ZWORD_WIN16_API catalog {spec:?}: {error}");
                return None;
            }
        }
    };
    Some(Arc::new(catalog))
}

/// Normalizes an NE import module name to its upper-case stem, so
/// `krnl386.exe`, `KERNEL.EXE` and `kernel` all map to `KERNEL`.
pub(crate) fn normalize_module(module: &str) -> String {
    let stem = module
        .rsplit_once('.')
        .map_or(module, |(stem, extension)| {
            if matches!(extension.to_ascii_lowercase().as_str(), "dll" | "exe" | "drv") {
                stem
            } else {
                module
            }
        })
        .trim();
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "KRNL386" | "KERNEL16" => "KERNEL".to_owned(),
        "USER16" => "USER".to_owned(),
        "GDI16" => "GDI".to_owned(),
        _ => upper,
    }
}

impl Win16ApiCatalog {
    /// The built-in core Win16 ordinal table (`KERNEL`, `USER`, `GDI`).
    pub fn core() -> Self {
        let mut catalog = Self::default();
        for (module, rows) in [
            ("KERNEL", CORE_KERNEL),
            ("USER", CORE_USER),
            ("GDI", CORE_GDI),
        ] {
            for &(ordinal, name, param_bytes) in rows {
                catalog.insert_ordinal(module, ordinal, name, Some(param_bytes), None);
            }
        }
        catalog
    }

    /// Loads a JSON catalog. Keys under a module are either decimal ordinals
    /// or exported names. Entries carry an optional `name`, `param_bytes`,
    /// and `preserves` (a list of tracked state names the callee preserves).
    pub fn from_json(text: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct File {
            #[serde(default = "default_true")]
            extends_core: bool,
            #[serde(default)]
            modules: BTreeMap<String, BTreeMap<String, Entry>>,
        }
        #[derive(Deserialize)]
        struct Entry {
            name: Option<String>,
            param_bytes: Option<u16>,
            preserves: Option<Vec<String>>,
        }
        fn default_true() -> bool {
            true
        }
        let file: File =
            serde_json::from_str(text).map_err(|error| format!("invalid JSON: {error}"))?;
        let mut catalog = if file.extends_core {
            Self::core()
        } else {
            Self::default()
        };
        for (module, entries) in &file.modules {
            let module = normalize_module(module);
            if module.is_empty() {
                return Err("empty module name".to_owned());
            }
            for (key, entry) in entries {
                if let Some(entry_name) = entry.name.as_deref()
                    && entry_name.trim().is_empty()
                {
                    return Err(format!("empty name for {module}.{key}"));
                }
                let param_bytes = match entry.param_bytes {
                    Some(bytes) if bytes % 2 != 0 || bytes > MAX_PARAM_BYTES => {
                        return Err(format!(
                            "invalid param_bytes {bytes} for {module}.{key} (even, <= {MAX_PARAM_BYTES})"
                        ));
                    }
                    other => other,
                };
                let preserves = match &entry.preserves {
                    Some(names) => Some(preserves_from_names(names, &module, key)?),
                    None => None,
                };
                match key.parse::<u16>() {
                    Ok(ordinal) => {
                        let name = entry.name.as_deref().ok_or_else(|| {
                            format!("ordinal entry {module}.{key} needs a name")
                        })?;
                        catalog.insert_ordinal(
                            &module,
                            ordinal,
                            name,
                            param_bytes,
                            preserves,
                        );
                    }
                    Err(_) => {
                        if key.trim().is_empty() {
                            return Err(format!("empty key in module {module}"));
                        }
                        catalog.insert_name(
                            &module,
                            key,
                            entry.name.as_deref(),
                            param_bytes,
                            preserves,
                        );
                    }
                }
            }
        }
        Ok(catalog)
    }

    fn insert_ordinal(
        &mut self,
        module: &str,
        ordinal: u16,
        name: &str,
        param_bytes: Option<u16>,
        preserves: Option<u32>,
    ) {
        self.by_ordinal.insert(
            (module.to_owned(), ordinal),
            Win16Api::from_name(name, param_bytes, preserves),
        );
    }

    fn insert_name(
        &mut self,
        module: &str,
        name: &str,
        display: Option<&str>,
        param_bytes: Option<u16>,
        preserves: Option<u32>,
    ) {
        self.by_name.insert(
            (module.to_owned(), name.to_owned()),
            Win16Api {
                name: display.map(str::to_owned),
                param_bytes,
                preserves: preserves.or_else(|| param_bytes.map(|_| WIN16_PASCAL_PRESERVES)),
            },
        );
    }

    /// Looks up a Win16 API by normalized module name and ordinal.
    pub fn ordinal(&self, module: &str, ordinal: u16) -> Option<&Win16Api> {
        self.by_ordinal.get(&(normalize_module(module), ordinal))
    }

    /// Looks up a Win16 API by normalized module name and imported symbol.
    pub fn name(&self, module: &str, name: &str) -> Option<&Win16Api> {
        self.by_name.get(&(normalize_module(module), name.to_owned()))
    }

    /// Looks up the catalog facts for an NE import target. PE imports and
    /// ordinal-less NE relocations are never looked up.
    pub fn lookup_target(&self, target: &PeImportTarget) -> Option<&Win16Api> {
        if target.table != PeImportTable::NeRelocation || target.library.text.is_empty() {
            return None;
        }
        let module = normalize_module(&target.library.text);
        if let Some(ordinal) = target.ordinal
            && let Some(api) = self.ordinal(&module, ordinal)
        {
            return Some(api);
        }
        let symbol = target.name.as_ref()?.text.as_str();
        self.name(&module, symbol)
    }
}

fn preserves_from_names(
    names: &[String],
    module: &str,
    key: &str,
) -> Result<u32, String> {
    let mut bits = 0u32;
    for name in names {
        bits |= match name.trim().to_ascii_lowercase().as_str() {
            "cx" => WIN16_KEEPS_CX,
            "dx" => WIN16_KEEPS_DX,
            "cs" => WIN16_KEEPS_CS,
            "cs_base" => WIN16_KEEPS_CS_BASE,
            "flags" => WIN16_KEEPS_FLAGS,
            "df" => WIN16_KEEPS_DF,
            other => {
                return Err(format!(
                    "unknown preserved state {other:?} for {module}.{key}"
                ));
            }
        };
    }
    Ok(bits)
}

/// Public Win16 `KERNEL` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_KERNEL: &[(u16, &str, u16)] = &[
    (2, "ExitKernel", 0),
    (3, "GetVersion", 0),
    (4, "LocalInit", 6),
    (5, "LocalAlloc", 4),
    (6, "LocalReAlloc", 6),
    (7, "LocalFree", 2),
    (8, "LocalLock", 2),
    (9, "LocalUnlock", 2),
    (10, "LocalSize", 2),
    (11, "LocalHandle", 2),
    (12, "LocalFlags", 2),
    (13, "LocalCompact", 2),
    (14, "LocalNotify", 4),
    (15, "GlobalAlloc", 6),
    (16, "GlobalReAlloc", 8),
    (17, "GlobalFree", 2),
    (18, "GlobalLock", 2),
    (19, "GlobalUnlock", 2),
    (20, "GlobalSize", 2),
    (21, "GlobalHandle", 2),
    (22, "GlobalFlags", 2),
    (23, "LockSegment", 2),
    (24, "UnlockSegment", 2),
    (25, "GlobalCompact", 4),
    (26, "GlobalFreeAll", 2),
    (27, "GetModuleName", 8),
    (28, "GlobalMasterHandle", 0),
    (29, "Yield", 0),
    (30, "WaitEvent", 2),
    (31, "PostEvent", 2),
    (32, "SetPriority", 4),
    (33, "LockCurrentTask", 2),
    (34, "SetTaskQueue", 4),
    (35, "GetTaskQueue", 2),
    (36, "GetCurrentTask", 0),
    (37, "GetCurrentPDB", 0),
    (38, "SetTaskSignalProc", 6),
    (41, "EnableDos", 0),
    (42, "DisableDos", 0),
    (45, "LoadModule", 8),
    (46, "FreeModule", 2),
    (47, "GetModuleHandle", 4),
    (48, "GetModuleUsage", 2),
    (49, "GetModuleFileName", 8),
    (50, "GetProcAddress", 6),
    (51, "MakeProcInstance", 6),
    (52, "FreeProcInstance", 4),
    (54, "GetInstanceData", 6),
    (55, "Catch", 4),
    (56, "Throw", 6),
    (57, "GetProfileInt", 10),
    (58, "GetProfileString", 18),
    (59, "WriteProfileString", 12),
    (60, "FindResource", 10),
    (61, "LoadResource", 4),
    (62, "LockResource", 2),
    (63, "FreeResource", 2),
    (64, "AccessResource", 4),
    (65, "SizeofResource", 4),
    (66, "AllocResource", 8),
    (67, "SetResourceHandler", 10),
    (68, "InitAtomTable", 2),
    (69, "FindAtom", 4),
    (70, "AddAtom", 4),
    (71, "DeleteAtom", 2),
    (72, "GetAtomName", 8),
    (73, "GetAtomHandle", 2),
    (74, "OpenFile", 10),
    (81, "_lclose", 2),
    (82, "_lread", 8),
    (83, "_lcreat", 6),
    (84, "_llseek", 8),
    (85, "_lopen", 6),
    (86, "_lwrite", 8),
    (88, "lstrcpy", 8),
    (89, "lstrcat", 8),
    (90, "lstrlen", 4),
    (91, "InitTask", 0),
    (92, "GetTempDrive", 2),
    (93, "GetCodeHandle", 4),
    (94, "DefineHandleTable", 2),
    (95, "LoadLibrary", 4),
    (96, "FreeLibrary", 2),
    (97, "GetTempFileName", 12),
    (102, "DOS3Call", 0),
    (103, "NetBIOSCall", 0),
    (104, "GetCodeInfo", 8),
    (105, "GetExeVersion", 0),
    (107, "SetErrorMode", 2),
    (108, "SwitchStackTo", 6),
    (109, "SwitchStackBack", 0),
    (110, "PatchCodeHandle", 2),
    (111, "GlobalWire", 2),
    (112, "GlobalUnWire", 2),
    (115, "OutputDebugString", 4),
    (121, "LocalShrink", 4),
    (127, "GetPrivateProfileInt", 14),
    (128, "GetPrivateProfileString", 22),
    (129, "WritePrivateProfileString", 16),
    (131, "GetDOSEnvironment", 0),
    (132, "GetWinFlags", 0),
    (133, "GetExePtr", 2),
    (134, "GetWindowsDirectory", 6),
    (135, "GetSystemDirectory", 6),
    (136, "GetDriveType", 2),
    (137, "FatalAppExit", 6),
    (144, "CreateDirectory", 8),
    (145, "RemoveDirectory", 4),
    (146, "DeleteFile", 4),
    (147, "SetLastError", 4),
    (148, "GetLastError", 0),
    (149, "GetVersionEx", 4),
    (152, "GetNumTasks", 0),
    (154, "GlobalNotify", 4),
    (166, "WinExec", 6),
    (167, "GetExpWinVer", 2),
    (169, "GetFreeSpace", 2),
    (170, "AllocCStoDSAlias", 2),
    (171, "AllocDStoCSAlias", 2),
    (172, "AllocAlias", 2),
    (175, "AllocSelector", 2),
    (176, "FreeSelector", 2),
    (177, "PrestoChangoSelector", 4),
    (184, "GlobalDOSAlloc", 4),
    (185, "GlobalDOSFree", 2),
    (186, "GetSelectorBase", 2),
    (187, "SetSelectorBase", 6),
    (188, "GetSelectorLimit", 2),
    (189, "SetSelectorLimit", 6),
    (197, "GlobalFix", 2),
    (198, "GlobalUnfix", 2),
    (199, "SetHandleCount", 2),
];

/// Public Win16 `USER` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_USER: &[(u16, &str, u16)] = &[
    (1, "MessageBox", 12),
    (2, "OldExitWindows", 0),
    (5, "InitApp", 2),
    (6, "PostQuitMessage", 2),
    (7, "ExitWindows", 6),
    (10, "SetTimer", 10),
    (11, "SetSystemTimer", 10),
    (12, "KillTimer", 4),
    (13, "GetTickCount", 0),
    (14, "GetTimerResolution", 0),
    (15, "GetCurrentTime", 0),
    (16, "ClipCursor", 4),
    (17, "GetCursorPos", 4),
    (18, "SetCapture", 2),
    (19, "ReleaseCapture", 0),
    (20, "SetDoubleClickTime", 2),
    (21, "GetDoubleClickTime", 0),
    (22, "SetFocus", 2),
    (23, "GetFocus", 0),
    (24, "RemoveProp", 6),
    (25, "GetProp", 6),
    (26, "SetProp", 8),
    (27, "EnumProps", 6),
    (28, "ClientToScreen", 6),
    (29, "ScreenToClient", 6),
    (30, "WindowFromPoint", 4),
    (31, "IsIconic", 2),
    (32, "GetWindowRect", 6),
    (33, "GetClientRect", 6),
    (34, "EnableWindow", 4),
    (35, "IsWindowEnabled", 2),
    (36, "GetWindowText", 8),
    (37, "SetWindowText", 6),
    (38, "GetWindowTextLength", 2),
    (39, "BeginPaint", 6),
    (40, "EndPaint", 6),
    (41, "CreateWindow", 30),
    (42, "ShowWindow", 4),
    (43, "CloseWindow", 2),
    (44, "OpenIcon", 2),
    (45, "BringWindowToTop", 2),
    (46, "GetParent", 2),
    (47, "IsWindow", 2),
    (48, "IsChild", 4),
    (49, "IsWindowVisible", 2),
    (50, "FindWindow", 8),
    (52, "AnyPopup", 0),
    (53, "DestroyWindow", 2),
    (54, "EnumWindows", 8),
    (55, "EnumChildWindows", 10),
    (56, "MoveWindow", 12),
    (57, "RegisterClass", 4),
    (58, "GetClassName", 8),
    (59, "SetActiveWindow", 2),
    (60, "GetActiveWindow", 0),
    (61, "ScrollWindow", 14),
    (62, "SetScrollPos", 8),
    (63, "GetScrollPos", 4),
    (64, "SetScrollRange", 10),
    (65, "GetScrollRange", 12),
    (66, "GetDC", 2),
    (67, "GetWindowDC", 2),
    (68, "ReleaseDC", 4),
    (69, "SetCursor", 2),
    (70, "SetCursorPos", 4),
    (71, "ShowCursor", 2),
    (72, "SetRect", 12),
    (73, "SetRectEmpty", 4),
    (74, "CopyRect", 8),
    (75, "IsRectEmpty", 4),
    (76, "PtInRect", 8),
    (77, "OffsetRect", 8),
    (78, "InflateRect", 8),
    (79, "IntersectRect", 12),
    (80, "UnionRect", 12),
    (81, "FillRect", 8),
    (82, "InvertRect", 6),
    (83, "FrameRect", 8),
    (84, "DrawIcon", 8),
    (85, "DrawText", 14),
    (87, "DialogBox", 12),
    (88, "EndDialog", 4),
    (89, "CreateDialog", 12),
    (90, "IsDialogMessage", 6),
    (91, "GetDlgItem", 4),
    (92, "SetDlgItemText", 8),
    (93, "GetDlgItemText", 10),
    (94, "SetDlgItemInt", 8),
    (95, "GetDlgItemInt", 10),
    (96, "CheckRadioButton", 8),
    (97, "CheckDlgButton", 6),
    (98, "IsDlgButtonChecked", 4),
    (101, "SendDlgItemMessage", 12),
    (102, "AdjustWindowRect", 10),
    (103, "MapDialogRect", 6),
    (104, "MessageBeep", 2),
    (105, "FlashWindow", 4),
    (106, "GetKeyState", 2),
    (107, "DefWindowProc", 10),
    (108, "GetMessage", 10),
    (109, "PeekMessage", 12),
    (110, "PostMessage", 10),
    (111, "SendMessage", 10),
    (112, "WaitMessage", 0),
    (113, "TranslateMessage", 4),
    (114, "DispatchMessage", 4),
    (115, "ReplyMessage", 4),
    (116, "PostAppMessage", 10),
    (117, "WindowFromDC", 2),
    (118, "RegisterWindowMessage", 4),
    (119, "GetMessagePos", 0),
    (120, "GetMessageTime", 0),
    (121, "SetWindowsHook", 6),
    (122, "CallWindowProc", 14),
    (123, "CallMsgFilter", 6),
    (124, "UpdateWindow", 2),
    (125, "InvalidateRect", 8),
    (126, "InvalidateRgn", 6),
    (127, "ValidateRect", 6),
    (128, "ValidateRgn", 4),
    (129, "GetClassWord", 4),
    (130, "SetClassWord", 6),
    (131, "GetClassLong", 4),
    (132, "SetClassLong", 8),
    (133, "GetWindowWord", 4),
    (134, "SetWindowWord", 6),
    (135, "GetWindowLong", 4),
    (136, "SetWindowLong", 8),
    (137, "OpenClipboard", 2),
    (138, "CloseClipboard", 0),
    (139, "EmptyClipboard", 0),
    (140, "GetClipboardOwner", 0),
    (141, "SetClipboardData", 4),
    (142, "GetClipboardData", 2),
    (143, "CountClipboardFormats", 0),
    (144, "EnumClipboardFormats", 2),
    (145, "RegisterClipboardFormat", 4),
    (146, "GetClipboardFormatName", 8),
    (147, "SetClipboardViewer", 2),
    (148, "GetClipboardViewer", 0),
    (149, "ChangeClipboardChain", 4),
    (150, "LoadMenu", 6),
    (151, "CreateMenu", 0),
    (152, "DestroyMenu", 2),
    (153, "ChangeMenu", 12),
    (154, "CheckMenuItem", 6),
    (155, "EnableMenuItem", 6),
    (156, "GetSystemMenu", 4),
    (157, "GetMenu", 2),
    (158, "SetMenu", 4),
    (159, "GetSubMenu", 4),
    (160, "DrawMenuBar", 2),
    (161, "GetMenuString", 12),
    (162, "HiliteMenuItem", 8),
    (163, "CreateCaret", 8),
    (164, "DestroyCaret", 0),
    (165, "SetCaretPos", 4),
    (166, "HideCaret", 2),
    (167, "ShowCaret", 2),
    (168, "SetCaretBlinkTime", 2),
    (169, "GetCaretBlinkTime", 0),
    (171, "WinHelp", 12),
    (172, "SwitchToThisWindow", 4),
    (173, "LoadCursor", 6),
    (174, "LoadIcon", 6),
    (175, "LoadBitmap", 6),
    (176, "LoadString", 10),
    (177, "LoadAccelerators", 6),
    (178, "TranslateAccelerator", 8),
    (179, "GetSystemMetrics", 2),
    (180, "GetSysColor", 2),
    (181, "SetSysColors", 10),
    (182, "KillSystemTimer", 4),
    (183, "GetCaretPos", 4),
    (186, "SwapMouseButton", 2),
    (187, "EndMenu", 0),
    (190, "GetUpdateRect", 8),
    (191, "ChildWindowFromPoint", 6),
    (192, "InSendMessage", 0),
    (193, "IsClipboardFormatAvailable", 2),
    (196, "TabbedTextOut", 20),
    (197, "GetTabbedTextExtent", 14),
    (200, "OpenComm", 8),
    (201, "SetCommState", 4),
    (202, "GetCommState", 6),
    (203, "GetCommError", 6),
    (204, "ReadComm", 8),
    (205, "WriteComm", 8),
    (207, "CloseComm", 2),
    (213, "BuildCommDCB", 8),
    (214, "EscapeCommFunction", 4),
    (215, "FlushComm", 4),
    (218, "DialogBoxIndirect", 10),
    (219, "CreateDialogIndirect", 12),
    (220, "LoadMenuIndirect", 4),
];

/// Public Win16 `GDI` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_GDI: &[(u16, &str, u16)] = &[
    (1, "SetBkColor", 6),
    (2, "SetBkMode", 4),
    (3, "SetMapMode", 4),
    (4, "SetROP2", 4),
    (5, "SetRelAbs", 4),
    (6, "SetPolyFillMode", 4),
    (7, "SetStretchBltMode", 4),
    (8, "SetTextCharacterExtra", 4),
    (9, "SetTextColor", 6),
    (10, "SetTextJustification", 6),
    (11, "SetWindowOrg", 6),
    (12, "SetWindowExt", 6),
    (13, "SetViewportOrg", 6),
    (14, "SetViewportExt", 6),
    (15, "OffsetWindowOrg", 6),
    (16, "ScaleWindowExt", 10),
    (17, "OffsetViewportOrg", 6),
    (18, "ScaleViewportExt", 10),
    (19, "LineTo", 6),
    (20, "MoveTo", 6),
    (21, "ExcludeClipRect", 10),
    (22, "IntersectClipRect", 10),
    (23, "Arc", 18),
    (24, "Ellipse", 10),
    (25, "FloodFill", 10),
    (26, "Pie", 18),
    (27, "Rectangle", 10),
    (28, "RoundRect", 14),
    (29, "PatBlt", 14),
    (30, "SaveDC", 2),
    (31, "SetPixel", 10),
    (32, "OffsetClipRgn", 6),
    (33, "TextOut", 12),
    (34, "BitBlt", 20),
    (35, "StretchBlt", 24),
    (38, "Escape", 14),
    (39, "RestoreDC", 4),
    (40, "FillRgn", 6),
    (41, "FrameRgn", 10),
    (42, "InvertRgn", 4),
    (43, "PaintRgn", 4),
    (44, "SelectClipRgn", 4),
    (45, "SelectObject", 4),
    (47, "CombineRgn", 8),
    (48, "CreateBitmap", 12),
    (49, "CreateBitmapIndirect", 4),
    (50, "CreateBrushIndirect", 4),
    (51, "CreateCompatibleBitmap", 6),
    (52, "CreateCompatibleDC", 2),
    (53, "CreateDC", 16),
    (54, "CreateEllipticRgn", 8),
    (55, "CreateEllipticRgnIndirect", 4),
    (56, "CreateFont", 30),
    (57, "CreateFontIndirect", 4),
    (58, "CreateHatchBrush", 6),
    (60, "CreatePatternBrush", 2),
    (61, "CreatePen", 8),
    (62, "CreatePenIndirect", 4),
    (63, "CreatePolygonRgn", 8),
    (64, "CreateRectRgn", 8),
    (65, "CreateRectRgnIndirect", 4),
    (66, "CreateSolidBrush", 4),
    (67, "DPtoLP", 8),
    (68, "DeleteDC", 2),
    (69, "DeleteObject", 2),
    (70, "EnumFonts", 14),
    (71, "EnumObjects", 12),
    (72, "EqualRgn", 4),
    (73, "ExcludeVisRect", 10),
    (74, "GetBitmapBits", 10),
    (75, "GetBkColor", 2),
    (76, "GetBkMode", 2),
    (77, "GetClipBox", 6),
    (78, "GetCurrentPosition", 2),
    (79, "GetDCOrg", 2),
    (80, "GetDeviceCaps", 4),
    (81, "GetMapMode", 2),
    (82, "GetObject", 8),
    (83, "GetPixel", 6),
    (84, "GetPolyFillMode", 2),
    (85, "GetROP2", 2),
    (86, "GetRelAbs", 2),
    (87, "GetStockObject", 2),
    (88, "GetStretchBltMode", 2),
    (89, "GetTextCharacterExtra", 2),
    (90, "GetTextColor", 2),
    (91, "GetTextExtent", 8),
    (92, "GetTextFace", 8),
    (93, "GetTextMetrics", 6),
    (94, "GetViewportExt", 2),
    (95, "GetViewportOrg", 2),
    (96, "GetWindowExt", 2),
    (97, "GetWindowOrg", 2),
    (98, "IntersectVisRect", 10),
    (99, "LPtoDP", 8),
    (100, "LineDDA", 16),
    (101, "OffsetRgn", 6),
    (102, "OffsetVisRgn", 6),
    (103, "PtVisible", 6),
    (104, "RectVisibleOld", 6),
    (105, "SelectVisRgn", 4),
    (106, "SetBitmapBits", 10),
    (117, "SetDCOrg", 6),
    (119, "AddFontResource", 4),
    (121, "Death", 2),
    (122, "Resurrection", 14),
    (123, "PlayMetaFile", 4),
    (124, "GetMetaFile", 4),
    (125, "CreateMetaFile", 4),
    (126, "CloseMetaFile", 2),
    (127, "DeleteMetaFile", 2),
    (128, "MulDiv", 6),
    (129, "SaveVisRgn", 2),
    (130, "RestoreVisRgn", 2),
    (131, "InquireVisRgn", 2),
    (132, "SetEnvironment", 10),
    (133, "GetEnvironment", 10),
    (134, "GetRgnBox", 6),
    (136, "RemoveFontResource", 4),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn import(library: &str, name: Option<&str>, ordinal: Option<u16>) -> PeImportTarget {
        PeImportTarget {
            table: PeImportTable::NeRelocation,
            slot_address: 0x8,
            iat_file_offset: 0,
            descriptor_file_offset: 0,
            lookup_file_offset: 0,
            library: crate::pe_metadata::PeString {
                text: library.to_owned(),
                file_offset: 0,
            },
            name: name.map(|text| crate::pe_metadata::PeString {
                text: text.to_owned(),
                file_offset: 0,
            }),
            ordinal,
        }
    }

    #[test]
    fn core_table_resolves_common_win16_ordinals() {
        let core = Win16ApiCatalog::core();
        let alloc = core.ordinal("krnl386.exe", 15).expect("KERNEL.15");
        assert_eq!(alloc.name.as_deref(), Some("GlobalAlloc"));
        assert_eq!(alloc.param_bytes, Some(6));
        assert_eq!(alloc.stack_slots(), Some(3));
        assert_eq!(alloc.preserves, Some(WIN16_PASCAL_PRESERVES));
        assert_eq!(
            core.ordinal("USER", 1).unwrap().name.as_deref(),
            Some("MessageBox")
        );
        assert_eq!(core.ordinal("USER", 1).unwrap().param_bytes, Some(12));
        assert_eq!(core.ordinal("GDI", 34).unwrap().name.as_deref(), Some("BitBlt"));
        assert_eq!(core.ordinal("GDI", 34).unwrap().param_bytes, Some(20));
        assert!(core.ordinal("KERNEL", 60000).is_none());
    }

    #[test]
    fn lookup_target_ignores_pe_imports_and_named_ne_imports() {
        let core = Win16ApiCatalog::core();
        assert!(core.lookup_target(&import("KERNEL", None, Some(15))).is_some());
        assert!(core.lookup_target(&import("KERNEL", Some("GlobalAlloc"), None)).is_none());
        let mut pe = import("KERNEL", None, Some(15));
        pe.table = PeImportTable::Ordinary;
        assert!(core.lookup_target(&pe).is_none());
    }

    #[test]
    fn json_catalog_extends_core_and_adds_private_module_ordinals() {
        let catalog = Win16ApiCatalog::from_json(
            r#"{
              "modules": {
                "MFC200.DLL": {
                  "12": { "name": "CWnd::Create", "param_bytes": 12 },
                  "13": { "name": "CString::GetLength", "param_bytes": 2, "preserves": ["cs", "cs_base", "flags", "df", "cx"] },
                  "LoadPrivate": { "param_bytes": 8 }
                }
              }
            }"#,
        )
        .unwrap();
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", None, Some(12)))
                .unwrap()
                .name
                .as_deref(),
            Some("CWnd::Create")
        );
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", None, Some(13)))
                .unwrap()
                .preserves,
            Some(WIN16_PASCAL_PRESERVES | WIN16_KEEPS_CX)
        );
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", Some("LoadPrivate"), None))
                .unwrap()
                .param_bytes,
            Some(8)
        );
        assert_eq!(
            catalog
                .lookup_target(&import("KERNEL", None, Some(15)))
                .unwrap()
                .name
                .as_deref(),
            Some("GlobalAlloc")
        );
    }

    #[test]
    fn json_catalog_rejects_bad_entries() {
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"name":"x","param_bytes":3}}}}"#).is_err());
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"name":"x","preserves":["r9"]}}}}"#).is_err());
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"param_bytes":2}}}}"#).is_err());
        let only = Win16ApiCatalog::from_json(
            r#"{"extends_core":false,"modules":{"A":{"1":{"name":"x","param_bytes":2}}}}"#,
        )
        .unwrap();
        assert!(only.ordinal("KERNEL", 15).is_none());
    }
}
