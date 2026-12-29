// theme-lint: 2
//! Interface language: English (the source strings) and Simplified Chinese.
//!
//! Views keep writing the English strings; [`tr`] maps them when the
//! active language is Chinese and returns the input unchanged otherwise, so
//! a string that is not in the table stays readable. The language is a
//! process-wide choice applied from the saved settings at launch (and when
//! the Settings window applies a change).

use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

/// A language the interface can be drawn in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    /// The source strings, in English.
    English,
    /// Simplified Chinese.
    #[default]
    Chinese,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::English, Language::Chinese];

    /// The language's name in itself, for the picker.
    pub fn label(self) -> &'static str {
        match self {
            Language::English => "English",
            Language::Chinese => "简体中文",
        }
    }
}

static ACTIVE: AtomicU8 = AtomicU8::new(0);

/// The language in use; English until the saved settings say otherwise.
pub fn language() -> Language {
    if ACTIVE.load(Ordering::Relaxed) == 1 {
        Language::Chinese
    } else {
        Language::English
    }
}

/// Switch the language in use.
pub fn set_language(language: Language) {
    ACTIVE.store(
        match language {
            Language::English => 0,
            Language::Chinese => 1,
        },
        Ordering::Relaxed,
    );
}

/// Whether the interface is in Simplified Chinese.
pub fn is_chinese() -> bool {
    language() == Language::Chinese
}

/// Translate an interface string; unknown strings pass through.
pub fn tr(text: &str) -> &str {
    if is_chinese() {
        lookup(text).unwrap_or(text)
    } else {
        text
    }
}

/// A Chinese noun for a counted thing, from its English singular.
fn noun(one: &str) -> Option<&'static str> {
    Some(match one {
        "file" => "文件",
        "tab" => "标签页",
        "agent" => "代理",
        "client" => "客户端",
        "artifact" => "产物",
        "function" => "函数",
        "string" => "字符串",
        "block" => "基本块",
        "class" => "类",
        "type" => "类型",
        "global" => "全局变量",
        "reference" => "引用",
        "caller" => "调用者",
        "callee" => "被调用函数",
        "site" => "位置",
        "match" => "匹配",
        "result" => "结果",
        "line" => "行",
        "node" => "节点",
        "edge" => "边",
        "instruction" => "指令",
        "change" => "变更",
        "session" => "会话",
        "annotation" => "注解",
        "bookmark" => "书签",
        "field" => "字段",
        "member" => "成员",
        "method" => "方法",
        "warning" => "警告",
        _ => return None,
    })
}

/// A count with its noun: "2 tabs" / "2 个标签页".
pub fn counted(n: usize, one: &str, _many: &str) -> Option<String> {
    if !is_chinese() {
        return None;
    }
    let noun = noun(one)?;
    Some(format!("{} 个{noun}", n))
}

/// A plain dictionary of interface phrases. Keys are the English source
/// strings exactly as the views write them.
fn lookup(text: &str) -> Option<&'static str> {
    Some(match text {
        // ---- Menus ------------------------------------------------------
        "File" => "文件",
        "Edit" => "编辑",
        "View" => "视图",
        "Go" => "转到",
        "Analysis" => "分析",
        "Window" => "窗口",
        "Help" => "帮助",
        "About Zword" => "关于 Zword",
        "Settings…" => "设置…",
        "Quit Zword" => "退出 Zword",
        "Open…" => "打开…",
        "Open Recent" => "最近打开",
        "Close Tab" => "关闭标签页",
        "Close Other Tabs" => "关闭其他标签页",
        "Reopen Closed Tab" => "重新打开已关闭的标签页",
        "Attach to Agent Session" => "连接到代理会话",
        "Detach Session" => "断开会话",
        "Import from IDA/Ghidra…" => "从 IDA/Ghidra 导入…",
        "Import Annotations…" => "导入注解…",
        "Load Debug Info (PDB/DWARF)…" => "加载调试信息 (PDB/DWARF)…",
        "Export Annotations…" => "导出注解…",
        "Export for IDA/Ghidra" => "导出到 IDA/Ghidra",
        "Analyze" => "分析",
        "Cancel Analysis" => "取消分析",
        "Apply Library Signatures" => "应用库签名",
        "Undo" => "撤销",
        "Redo" => "重做",
        "Cut" => "剪切",
        "Copy" => "复制",
        "Paste" => "粘贴",
        "Select All" => "全选",
        "Copy Address" => "复制地址",
        "Copy Line" => "复制行",
        "Copy Function" => "复制函数",
        "Ask Agent" => "询问代理",
        "Annotate…" => "添加注解…",
        "Rename…" => "重命名…",
        "Comment…" => "添加注释…",
        "Set Type…" => "设置类型…",
        "Filter Functions" => "筛选函数",
        "Find in View" => "在当前视图查找",
        "Search Bytes, Constants, Instructions" => "搜索字节、常量、指令",
        "Bookmark" => "添加书签",
        "Pseudocode" => "伪代码",
        "Opcode Bytes" => "操作码字节",
        "Graph in Main View" => "在主视图显示控制流图",
        "Pin Pseudocode" => "固定伪代码",
        "Functions Sidebar" => "函数侧栏",
        "Inspector" => "检查器",
        "Split Inspector" => "拆分检查器",
        "Files Sidebar" => "文件侧栏",
        "Agents" => "代理",
        "Show Log" => "显示日志",
        "Agents in Separate Window" => "在独立窗口中显示代理",
        "Log in Separate Window" => "在独立窗口中显示日志",
        "Graph in Separate Window" => "在独立窗口中显示控制流图",
        "Zoom In" => "放大",
        "Zoom Out" => "缩小",
        "Actual Size" => "实际大小",
        "Back" => "后退",
        "Forward" => "前进",
        "Follow" => "跟随",
        "Xrefs" => "交叉引用",
        "Step Into" => "单步进入",
        "Step Over" => "单步跳过",
        "Decompile" => "反编译",
        "Toggle Disassembly/Pseudocode" => "切换反汇编/伪代码",
        "Go to Address…" => "转到地址…",
        "Quick Open…" => "快速打开…",
        "Command Palette…" => "命令面板…",
        "Show Bookmarks" => "显示书签",
        "Next Tab" => "下一个标签页",
        "Previous Tab" => "上一个标签页",
        "Select Tab" => "选择标签页",
        "Show Tab" => "显示标签页",
        "Pin Tab" => "固定标签页",
        "Tab Color" => "标签页颜色",
        "New Group with Tab" => "用此标签页新建分组",
        "Add to Group" => "添加到分组",
        "Remove Tab from Group" => "从分组中移除标签页",
        "Collapse Group" => "折叠分组",
        "Close Group" => "关闭分组",
        "Keyboard Shortcuts" => "键盘快捷键",
        "Zword Help" => "Zword 帮助",
        "No recent files" => "没有最近文件",
        "No active sessions" => "没有活动会话",
        "None" => "无",
        "Tab Group" => "标签页分组",
        "Last Tab" => "最后一个标签页",
        "Type Change" => "类型变更",
        "Comment" => "注释",
        "Annotation" => "注解",
        "Rename" => "重命名",
        "this window" => "此窗口",
        "Red" => "红",
        "Orange" => "橙",
        "Yellow" => "黄",
        "Green" => "绿",
        "Teal" => "青",
        "Blue" => "蓝",
        "Purple" => "紫",
        "Grey" => "灰",

        // ---- Inspector views and reference modes ------------------------
        "Disassembly" => "反汇编",
        "References" => "引用",
        "Strings" => "字符串",
        "Hex" => "十六进制",
        "Graph" => "控制流图",
        "IR" => "IR",
        "SSA" => "SSA",
        "HIR" => "HIR",
        "Overview" => "概览",
        "Search" => "搜索",
        "Bookmarks" => "书签",
        "Changes" => "变更",
        "Classes" => "类",
        "Globals" => "全局变量",
        "Diff" => "差异",
        "Types" => "类型",
        "Callers" => "调用者",
        "Callees" => "被调用函数",
        "Flow" => "数据流",
        "Calls" => "调用",
        "Functions" => "函数",
        "Free" => "空闲",

        // ---- Start screen ----------------------------------------------
        "Open a binary…" => "打开二进制文件…",
        "Engine settings…" => "引擎设置…",
        "Recent" => "最近",
        "Active sessions" => "活动会话",
        "Refresh" => "刷新",
        "Look for agent sessions again" => "重新查找代理会话",
        "Sessions unavailable" => "会话不可用",
        "Shared store" => "共享存储",
        "Custom store" => "自定义存储",
        "Drop to open" => "拖放以打开",

        // ---- Settings window -------------------------------------------
        "Settings" => "设置",
        "Engine" => "引擎",
        "Store" => "存储",
        "Analysis and agents" => "分析与代理",
        "Tabs" => "标签页",
        "Appearance" => "外观",
        "Theme" => "主题",
        "Language" => "语言",
        "Light" => "亮色",
        "Dark" => "暗色",
        "Code font size" => "代码字号",
        "Keep loaded" => "保持加载",
        "for at least" => "至少",
        "tabs" => "个标签页",
        "Browse…" => "浏览…",
        "Cancel" => "取消",
        "Apply" => "应用",
        "Close" => "关闭",
        "OK" => "确定",
        "Save" => "保存",
        "Clear" => "清除",
        "Retry" => "重试",
        "Restart" => "重启",
        "Details" => "详情",
        "Analysis workers" => "分析线程数",
        "0 = engine default" => "0 = 引擎默认",
        "Analyze automatically on open" => "打开时自动分析",
        "Disable agent attachment for this desktop" => "此桌面禁用代理连接",
        "Switch to files that agents navigate to" => "切换到代理跳转到的文件",
        "A private folder" => "私有文件夹",
        "Empty: search next to zword-gui, then PATH" => {
            "留空：在 zword-gui 旁查找，然后在 PATH 中查找"
        }
        "zword-mcp executable" => "zword-mcp 可执行文件",
        "Zword store" => "Zword 存储",
        "No store set" => "未设置存储",
        "zword-mcp" => "zword-mcp",
        "using" => "使用",
        "this setting" => "此设置",
        "default" => "默认",
        "found next to zword-gui" => "在 zword-gui 旁找到",
        "found on PATH" => "在 PATH 中找到",
        "found in the repository target directory" => "在仓库 target 目录中找到",
        "configured" => "已配置",
        "searched" => "已搜索",
        "from command line, overrides this setting" => "来自命令行，覆盖此设置",
        "Changes apply when you click Apply; Cancel or Esc discards them." => {
            "点击“应用”后变更生效；“取消”或 Esc 放弃变更。"
        }
        "Apply restarts the shown tab's engine now and other tabs' when you next show them. Tabs that follow an agent session keep its engine." => {
            "应用后立即重启当前标签页的引擎，其他标签页在下次显示时重启。跟随代理会话的标签页保留其引擎。"
        }
        "Each loaded tab runs its own engine. Tabs passed while cycling (Ctrl+Tab) open only when they stay shown." => {
            "每个已加载的标签页都会运行自己的引擎。循环切换 (Ctrl+Tab) 时经过的标签页只有停留时才会打开。"
        }
        "Tabs whose engine keeps running. Beyond this, the tab shown least recently stops its engine once hidden long enough; it keeps its place and function list and opens again when shown." => {
            "保持引擎运行的标签页数量。超出后，最久未显示的标签页在隐藏足够长时间后停止引擎，但保留其位置和函数列表，再次显示时重新打开。"
        }
        "How long a tab beyond the limit stays loaded after it was last shown. A tab that is analyzing, saving or used by an agent is never released." => {
            "超出限制的标签页在最后一次显示后保持加载的时长。正在分析、保存或被代理使用的标签页不会被释放。"
        }
        "The zword-mcp executable. Empty searches next to zword-gui, then absolute PATH entries." => {
            "zword-mcp 可执行文件。留空时在 zword-gui 旁查找，然后查找 PATH 中的绝对路径。"
        }
        "Where analysis results are saved and shared with other Zword clients." => {
            "分析结果的保存位置，并与其他 Zword 客户端共享。"
        }
        "It must be a private folder (Zword checks its access list); a new empty folder under your profile works." => {
            "必须是私有文件夹（Zword 会检查其访问列表）；用户目录下的新建空文件夹即可。"
        }
        "The engine's --jobs. 0 lets the engine choose." => {
            "引擎的 --jobs 参数。0 表示由引擎选择。"
        }
        "Start whole-binary analysis when a file opens. Off: use Analyze when you need it." => {
            "打开文件时自动开始整个二进制的分析。关闭：需要时手动点击“分析”。"
        }
        "For separate analysis data, choose a different store folder above." => {
            "如需独立的分析数据，请在上方选择其他存储文件夹。"
        }
        "Off: an agent's file opens in a background tab and a notice offers to show it." => {
            "关闭：代理打开的文件会在后台标签页中打开，并提示是否显示。"
        }

        // ---- Status bar --------------------------------------------------
        "Ready" => "就绪",
        "Log" => "日志",
        "Show the activity log" => "显示活动日志",
        "Inferred" => "推断",
        "Observed" => "观测",
        "Analysis results such as function boundaries, types and pseudocode." => {
            "分析结果，如函数边界、类型和伪代码。"
        }
        "Bytes and metadata read from the file." => "从文件中读取的字节和元数据。",
        "Server stopped" => "服务器已停止",
        "Server failed" => "服务器失败",
        "Local session" => "本地会话",
        "Engine delayed" => "引擎延迟",
        "The engine for this tab ended. Its last output is in the Log." => {
            "此标签页的引擎已结束。其最后输出在日志中。"
        }
        "An engine operation is taking longer than expected or timed out. You can wait or restart the engine." => {
            "引擎操作耗时超出预期或已超时。您可以等待或重启引擎。"
        }
        "Start zword-mcp again at the same place in this file" => {
            "在此文件的同一位置重新启动 zword-mcp"
        }
        "Agent sessions with this file open (Window > Agents)" => {
            "打开了此文件的代理会话（窗口 > 代理）"
        }
        "This window has no agent session" => "此窗口没有代理会话",

        // ---- Common view text -------------------------------------------
        "Address" => "地址",
        "Name" => "名称",
        "Sites" => "位置",
        "Off" => "偏移",
        "Len" => "长度",
        "Enc" => "编码",
        "Section" => "节",
        "Refs" => "引用",
        "String" => "字符串",
        "Size" => "大小",
        "Type" => "类型",
        "Value" => "值",
        "Kind" => "种类",
        "Count" => "数量",
        "Status" => "状态",
        "Source" => "来源",
        "Target" => "目标",
        "Function" => "函数",
        "Path" => "路径",
        "Description" => "描述",
        "Arguments" => "参数",
        "Variables" => "变量",
        "Data flow" => "数据流",
        "Partial" => "部分",
        "Complete" => "完整",
        "Failed" => "失败",
        "Preparing" => "准备中",
        "Busy" => "忙碌",
        "Unsupported" => "不支持",
        "NotFound" => "未找到",
        "Missing" => "缺失",
        "Filter" => "筛选",
        "Filter…" => "筛选…",
        "All" => "全部",
        "Open" => "打开",
        "Load" => "加载",
        "Loading…" => "加载中…",
        "No matches" => "无匹配",
        "No results" => "无结果",
        "Open a binary to see its strings." => "打开二进制文件以查看其字符串。",
        "No strings found." => "未找到字符串。",
        "Select a function to see its references." => "选择一个函数以查看其引用。",
        "Empty" => "空",

        // ---- Dialogs / overlays -----------------------------------------
        "Folder" => "文件夹",
        "Drop to open 1 file" => "拖放以打开 1 个文件",
        "All tabs" => "所有标签页",
        "Filter tabs" => "筛选标签页",
        "No tab matches." => "没有匹配的标签页。",
        "Compare With…" => "比较…",
        "Remove from Group" => "从分组中移除",
        "Ungroup" => "取消分组",
        "Group" => "分组",
        "Unpin Tab" => "取消固定",
        "Pinned" => "已固定",
        "Collapse" => "折叠",
        "Expand" => "展开",
        "Color" => "颜色",
        "Could not be opened" => "无法打开",
        "Loaded" => "已加载",
        "Loading" => "加载中",
        "Not loaded: opens when shown" => "未加载：显示时打开",
        "to the left" => "移到左侧",
        "to the right" => "移到右侧",
        "Detach" => "分离",
        "Attach" => "连接",
        "Show" => "显示",
        "No session matches the filter." => "没有匹配筛选条件的会话。",
        "No open file matches." => "没有匹配的已打开文件。",
        "No selection" => "未选择",
        "Open or drop a binary" => "打开或拖放二进制文件",
        "Pseudocode is inferred from the observed bytes." => "伪代码基于观测到的字节推断得出。",
        "Agent note" => "代理备注",
        "Dismiss" => "忽略",
        "Pin" => "固定",
        "Repin" => "重新固定",
        "Unpin" => "取消固定",
        "Nothing to pin until the pseudocode is in" => "伪代码就绪后才能固定",
        "Decompiling…" => "反编译中…",
        "Reading the graph…" => "读取控制流图…",
        "Select a function to see its graph." => "选择一个函数以查看其控制流图。",
        "String search" => "字符串搜索",
        "Analyzing" => "分析中",
        "Analyzed" => "已分析",
        "Not analyzed" => "未分析",
        "Analysis canceled" => "分析已取消",
        "Analysis is running" => "分析进行中",
        "Stopping analysis" => "正在停止分析",
        "Finish the open annotation first" => "请先完成当前注解",
        "Format" => "格式",
        "Binary ID" => "二进制 ID",
        "No file is open" => "未打开文件",
        "Nothing open in this tab" => "此标签页没有打开的文件",
        "Observed by the engine" => "引擎观测",
        "Not listed" => "未列出",
        "Not reported" => "未报告",
        "Unavailable" => "不可用",
        "None on this file" => "此文件无",
        "The file is empty" => "文件为空",
        "The file could not be read" => "无法读取文件",
        "The file is still opening" => "文件仍在打开中",
        "The pseudocode is still loading" => "伪代码仍在加载中",
        "The session has no file open" => "会话没有打开的文件",
        "This file is analyzed" => "此文件已分析",
        "This session's file is not on this computer" => "此会话的文件不在本机上",
        "Zword cannot analyze this file" => "Zword 无法分析此文件",
        "Back History" => "后退历史",
        "Forward History" => "前进历史",
        "No earlier place in this tab" => "此标签页中没有更早的位置",
        "No later place in this tab" => "此标签页中没有更晚的位置",
        "Copy a prompt about this function" => "复制关于此函数的提示词",
        "Prompt copied" => "提示词已复制",
        "Could not attach to the local session" => "无法连接到本地会话",
        "Agent edit" => "代理编辑",
        "Listing functions…" => "正在列出函数…",
        "The file could not be opened." => "无法打开文件。",
        "The engine could not analyze this file" => "引擎无法分析此文件",
        "Cannot" => "无法",
        "Filtered" => "已筛选",
        "Clear Filter" => "清除筛选",
        "No functions" => "没有函数",
        "No functions in the available index" => "可用索引中没有函数",
        "Function list unavailable" => "函数列表不可用",
        "A saved filter hides some functions. Click to show them all." => {
            "已保存的筛选隐藏了部分函数。点击显示全部。"
        }
        "T thunk · I import name · ~ inferred start" => "T 转发 · I 导入名 · ~ 推断起点",
        "Index" => "索引",
        "Observed start" => "观测起点",
        "Inferred start" => "推断起点",
        "Inferred start: no table of the file lists it" => "推断起点：文件的表中未列出",
        "Import: the name comes from an import table" => "导入：名称来自导入表",
        "Thunk: jumps through an import" => "转发：通过导入跳转",
        "The index is incomplete. Some functions may be missing." => {
            "索引不完整，可能缺少部分函数。"
        }
        "The engine provided no further detail about the index." => {
            "引擎未提供关于索引的更多细节。"
        }
        "The engine reported no specific cause." => "引擎未报告具体原因。",
        "The index could not be built." => "无法构建索引。",
        "See Details for each warning in full." => "在“详情”中查看每条完整警告。",
        "Agent" => "代理",
        "User" => "用户",
        "Regex" => "正则",
        "Load next page" => "加载下一页",
        "Read the next page" => "读取下一页",
        "Read the next page of this class" => "读取此类的下一页",
        "Open Function" => "打开函数",
        "Open changed file" => "打开更改的文件",
        "Show the tab this engine serves" => "显示此引擎服务的标签页",
        "Show the tab that follows this session" => "显示跟随此会话的标签页",
        "Open a tab that follows this session" => "打开跟随此会话的标签页",
        "Close the tab that follows this session" => "关闭跟随此会话的标签页",
        "Start this tab's engine again, at the same place" => {
            "在此文件的同一位置重新启动此标签页的引擎"
        }
        "Engine output: Window > Log" => "引擎输出：窗口 > 日志",
        "Window > Log: the engine's output" => "窗口 > 日志：引擎的输出",
        "This window's own engines, one per open tab, with no agent connected" => {
            "此窗口自己的引擎，每个打开的标签页一个，未连接代理"
        }
        "Later" => "稍后",
        "This file is at least 50 MB. Analysis can run in the background." => {
            "此文件至少 50 MB，分析可在后台运行。"
        }
        "Unsaved drafts in the affected tabs will be lost." => "受影响标签页中未保存的草稿将丢失。",
        "Discard the unsaved change?" => "放弃未保存的更改？",
        "Discard the unsaved declaration?" => "放弃未保存的声明？",
        "Reload" => "重新加载",
        "Remove" => "移除",
        "Remove…" => "移除…",
        "Note" => "备注",
        "Label" => "标签",
        "An agent stated this" => "由代理声明",
        "Note at this address (an address comment)" => "此地址的备注（地址注释）",
        "Stated by a user or an agent; not observed or inferred by Zword." => {
            "由用户或代理声明；不是 Zword 观测或推断的。"
        }
        "Confidence" => "置信度",
        "Decompiled in" => "反编译用时",
        "Decompiling{}" => "反编译中{}",
        "No decompilation result." => "没有反编译结果。",
        "No instruction citation for this line." => "此行没有对应的指令引用。",
        "No instructions returned." => "未返回指令。",
        "No listing for this document; showing its JSON." => "此文档没有清单；显示其 JSON。",
        "The document has no lines to display." => "文档没有可显示的行。",
        "Show the saved JSON" => "显示已保存的 JSON",
        "Select a line or instruction to inspect its bytes." => "选择一行或指令以查看其字节。",
        "Inspect this instruction" => "检查此指令",
        "Its bytes are selected in the Hex view." => "其字节已在十六进制视图中选中。",
        "Back to the error" => "返回错误位置",
        "Reading the segment table…" => "正在读取段表…",
        "Resolving the address…" => "正在解析地址…",
        "Mapped only" => "仅映射的",
        "Hide strings outside every mapped segment (no address)" => {
            "隐藏所有映射段之外的字符串（无地址）"
        }
        "Show the sites" => "显示位置",
        "References come from decoded direct transfers and operands" => {
            "引用来自解码的直接跳转和操作数"
        }
        "Filter globals" => "筛选全局变量",
        "Select a global to see its section, size, type and value." => {
            "选择一个全局变量以查看其节、大小、类型和值。"
        }
        "Show its bytes in the Hex view" => "在十六进制视图中显示其字节",
        "Open in Hex" => "在十六进制中打开",
        "Data symbols are observed; saved names are annotations" => {
            "数据符号是观测到的；已保存的名称是注解"
        }
        "Partly inferred" => "部分推断",
        "Used by" => "使用者",
        "The function has more blocks than were read" => "函数的块数多于已读取的数量",
        "The symbol table has more pages than were read" => "符号表的页数多于已读取的数量",
        "All…" => "全部…",
        "Copy Name" => "复制名称",
        "Copy Declaration" => "复制声明",
        "Edit…" => "编辑…",
        "New Type…" => "新建类型…",
        "Define a Type…" => "定义类型…",
        "Go To" => "转到",
        "Search types by name" => "按名称搜索类型",
        "Write a struct, union, enum or typedef in C" => "用 C 编写 struct、union、enum 或 typedef",
        "Write a struct, union, enum or typedef." => "编写 struct、union、enum 或 typedef。",
        "Write a struct in C and apply it here" => "用 C 编写 struct 并在此应用",
        "A field name is a C identifier." => "字段名必须是 C 标识符。",
        "Applying…" => "应用中…",
        "Saving…" => "保存中…",
        "Stored:" => "已存储：",
        "Replace the stored definition" => "替换已存储的定义",
        "Prototypes and variables are checked, not stored: apply them with Set Type… (Y)." => {
            "原型和变量只检查不存储：请用“设置类型…” (Y) 应用。"
        }
        "Laid out before the last change." => "在最后一次更改前布局。",
        "Click to put the cursor there" => "点击将光标移到此处",
        "padding, {}" => "填充，{}",
        "Close the pinned pseudocode" => "关闭固定的伪代码",
        "Upin" => "取消固定",
        "Copy All" => "全部复制",
        "Copy the whole log" => "复制整个日志",
        "Remove these lines from the log" => "从日志中移除这些行",
        "Click to open the log, right-click to dismiss" => "点击打开日志，右键忽略",
        "Close (Esc)" => "关闭 (Esc)",
        "More views" => "更多视图",
        "Fit" => "适应",
        "Fit the whole graph to the canvas." => "将整个控制流图适应画布。",
        "Show the code at its full size." => "以原始大小显示代码。",
        "Root the tree at the open function" => "以打开的函数为树根",
        "Show the cross-references to the open function" => "显示打开函数的交叉引用",
        "To" => "到",
        "Xrefs to Its Table" => "其虚表的交叉引用",
        "Entry point" => "入口点",
        "Image base" => "映像基址",
        "Tables" => "表",
        "Sections" => "节",
        "Segments" => "段",
        "Exports" => "导出",
        "Imports" => "导入",
        "Image" => "映像",
        "Library" => "库",
        "Offset" => "偏移",
        "None recorded" => "无记录",
        "Read from the file's own tables" => "读取自文件自身的表",
        "The preferred load address the file declares" => "文件声明的首选加载地址",
        "Open the function at the entry point" => "打开入口点函数",
        "Open the resolver function" => "打开解析函数",
        "Open this address" => "打开此地址",
        "Open the code at the start of this section" => "打开本节起始处的代码",
        "Open the code at the start of this segment" => "打开本段起始处的代码",
        "Show the first bytes of this section" => "显示本节的前几个字节",
        "Show the first bytes of this segment" => "显示本段的前几个字节",
        "Open a binary to see its overview." => "打开二进制文件以查看其概览。",
        "Filter by name" => "按名称筛选",
        "Filter loaded rows" => "筛选已加载的行",
        "TLS data" => "TLS 数据",
        "TLS init funcs" => "TLS 初始化函数",
        "TLS var ptrs" => "TLS 变量指针",
        "TLS vars" => "TLS 变量",
        "TLS zerofill" => "TLS 零填充",
        "C strings" => "C 字符串",
        "IAT slot" => "IAT 槽位",
        "Search as Instruction" => "作为指令搜索",
        "Search for it as an instruction pattern" => "将其作为指令模式搜索",
        "Replace…" => "替换…",
        "Add" => "添加",
        "Discard" => "放弃",
        "Keep editing" => "继续编辑",
        "Really close?" => "确定关闭？",
        "Unsaved changes" => "未保存的更改",
        "Annotation editor" => "注解编辑器",
        "Constant" => "常量",
        "Search…" => "搜索…",
        "Observed bytes" => "观测字节",
        "Saved graph" => "已保存控制流图",
        "By" => "来源",
        "Substring" => "子串",

        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_translates_known_phrases_and_keeps_the_rest() {
        // The dictionary is checked directly: the active language is
        // process-wide and other tests run in parallel with this one.
        assert_eq!(lookup("Open a binary…"), Some("打开二进制文件…"));
        assert_eq!(lookup("Disassembly"), Some("反汇编"));
        assert_eq!(lookup("not in the table"), None);
        assert_eq!(noun("tab"), Some("标签页"));
        assert_eq!(noun("agent"), Some("代理"));
        assert_eq!(noun("widget"), None);
        assert_eq!(tr("Open a binary…"), "Open a binary…");
        // English is the default in tests: counted keeps its English form.
        assert_eq!(counted(2, "tab", "tabs"), None);
    }
}
