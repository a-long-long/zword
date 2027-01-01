# GUI 动态调试功能方案（进度记录）

状态：第 1 期（MVP）代码已实现，单元测试（Windows 本机 950 项全过）与 clippy 通过；已在本机用真实 gdbserver（经 operator 配置的 stdio↔loopback 桥接）验证引擎侧 GUI 调试调用序列，并用带 `qa` 特性的 GUI 脚本在真实窗口内完成点按验证（连接→断点→继续命中→伪代码联动→单步→历史→寄存器/内存读写→条件断点自动继续→变量监视→kill，见下方“GUI 窗口内验证备注”）；Unix（gdbserver / QEMU）验证待进行。第 2 期已实现数据观察点 UI、停止/命中断点历史、条件断点（客户端求值并自动继续）、变量监视列表与调试会话保存与恢复。本文记录目标、现有能力、缺口与分期实施计划。

## 目标

在 `zword-gui` 中提供可用的动态调试体验：对已打开二进制文件，启动或连接外部调试服务器，在 GUI 里设置断点、运行/暂停/单步、查看寄存器、内存、线程与程序输出，并把当前 PC 映射回静态分析视图（伪代码行、反汇编地址、函数），支持从调试位置跳转到代码。

不改变现有的静态分析定位：引擎从进程读到的内容归为 `observed`，把运行地址映射到静态地址、函数、伪代码行的结果归为 `inferred`，界面按现有颜色语义（观测/推断）显示。

## 现有基础（已核实）

引擎侧已经具备大部分底层能力，GUI 尚未接入：

- **GDB RSP 调试客户端**：`src/debugger.rs`、`src/debugger/`（`client`、`link`、`rsp`、`tdesc`）。支持 stdio 管道与 Unix-domain socket 两种传输（不做网络连接）；断点（软件/硬件）、观察点（write/read/access）、寄存器/内存读写、线程列表、`continue`/`step`（含单线程 `step`）/`wait`/`interrupt`、`close`（kill 或 detach）；支持架构 `X86_64`、`Aarch64`（其他架构回退为通用处理）；支持从 `auxv`、svr4 库表、`qOffsets` 或显式参数推导 slide / load address。
- **MCP 工具**（`src/bin/zword-mcp.rs` + `src/bin/zword_mcp/debugger.rs`，实现位于 `src/onecall/debugger.rs`）：
  - `debug_open`：`profile`（服务端配置的命名命令）或 `socket`，可用 `slide` / `load_address` / `module` / `advance` 覆盖；每个二进制每个会话一个连接。
  - `debug_read`：`what` = `stop` / `registers` / `memory` / `threads` / `frames` / `breakpoints` / `state`；`frames` 用帧指针链（rbp / x29）与受界栈扫描给出近似调用栈，逐帧映射到函数/伪代码行并标注 `via`（`stop` / `frame_chain` / `stack_scan`），明确是观测地址 + 推断映射、不是 CFI 展开。
  - `debug_breakpoint`：`action` = `set` / `clear`；`kind` = `software` / `hardware` / `write` / `read` / `access`；位置为运行地址 `address`、静态地址 `static_address` 或函数名 `function`。
  - `debug_run`：`action` = `continue` / `step` / `wait` / `interrupt`，带 `timeout_ms`（默认 2000，最大 30000）。
  - `debug_write`：`what` = `memory` / `register`（保留 `caller_change` 与 `observed.before/after` 的区分）。
  - `debug_close`：`kill` 显式指定；默认对 profile 启动的进程 kill，对 socket 连接 detach。
- **安全约束（必须保持）**：`debug_*` 默认关闭，需 `zword-mcp --enable-debugger`；客户端只能选 `--debug-profile NAME=["/abs/program", ...]` 配置好的命令或 `--debug-socket-dir` 下的 socket 文件名，不能传任意命令行或路径；命令使用绝对程序路径、无 shell、最小环境。GUI 必须沿用这一模型，不能让用户输入直接拼进命令行。
- **命令行**：`zword debug <target> --socket PATH`、`zword debug <target> -- gdbserver - ./prog`，或 64 位 Windows 上 `zword debug APP.EXE --win32`（内置 Win32 Debug API 后端，见 `docs/win32-debugging.md`）；`--do` 支持 `break:`、`hbreak:`、`clear:`、`continue`、`step`、`wait`、`interrupt`、`regs`、`mem:`、`wmem:`、`wreg:`、`stop`、`detach`、`kill` 等。
- **函数级模拟器**（`src/emulate.rs`，MCP `emulate_function` / `emulate_until`，CLI `zword emulate` / `zword emulate-until`）：按内部 IR 解释执行单个函数，支持 `("pe", x86_64)`、`("elf"|"macho", x86_64)`、`("elf"|"macho"|"pe", aarch64)`；可传参数、限制指令数/深度/内存/时间，返回停止原因、返回寄存器、调用记录、写入内存、assumptions 与 partial reasons。与实时调试互补，但不支持 16 位 NE。

## 缺口

1. **GUI MCP 客户端没有调试方法**：`gui/src/mcp/` 只有静态分析工具封装（`tools.rs`、`types.rs`、`classes.rs`、`interop.rs`、`diff.rs` 等），没有 `debug_*` 请求/响应类型。
2. **没有调试界面**：无 Debug 面板、断点列表、寄存器/内存视图、线程与输出视图，也没有快捷键与命令。
3. **引擎启动参数不完整**：`gui/src/mcp/client.rs` 的 `ServerConfig::args()` 目前只传 `--store`、`--import-root`、`--jobs`；`gui/src/model.rs` 的 `Settings` 没有调试开关、profile 列表或 socket 目录字段。
4. **PC 与静态视图未联动**：停靠回答已包含 `mapping`（slide、静态地址、函数、伪代码行、`stored_bytes_match`），但没有驱动伪代码/反汇编高亮、跳转与选中。
5. **Windows 本地调试后端（已部分补齐）**：此前引擎只依赖外部 GDB RSP 服务器（`gdbserver`、`lldb-server gdbserver`、QEMU gdbstub）。现已在引擎中加入 CLI 直连的原生 Win32 调试后端（`src/debugger/win32.rs`，`zword debug APP.EXE --win32`，64 位 Windows 宿主，调试 x86 WOW64 与 x86-64 PE，不依赖外部服务器；MCP 与 GUI 仍只走 profile/socket），并为 Windows 98/XP 提供 `legacy/zword-win32-agent`（freestanding GDB RSP 代理）；Linux ptrace 后端仍未实现。

## 分期实施计划

### 第 1 期：GUI 接入现有 GDB RSP 调试器（MVP）

改动集中在 `gui/`，引擎与 MCP 安全模型保持不变。

- **MCP 封装**：在 `gui/src/mcp/` 新增加 `debug.rs`（或并入 `tools.rs`），封装 `debug_open` / `debug_read` / `debug_breakpoint` / `debug_run` / `debug_write` / `debug_close` 的类型化请求与解析；错误信息沿用现有 `CallError` 处理。
- **设置**：`Settings` 增加：
  - `debug_enabled: bool`（默认 false，对应 `--enable-debugger`）；
  - `debug_profiles: Vec<DebugProfile { name, args: Vec<String> }>`（序列化为 `--debug-profile NAME=["/abs/prog", ...]`，仅存绝对路径参数，启动前校验）；
  - `debug_socket_dir: Option<String>`（`--debug-socket-dir`，Unix 有效）。
  修改 `Settings::differs` / `needs_restart` / `commit`；设置窗口增加“调试”节（开关、profile 列表编辑、socket 目录）；`ServerConfig::args()` 按设置追加参数，并保证未启用时不传 `--enable-debugger`。已有测试 `code_font_16_sets_monospace_and_code_only` 等不依赖这些字段，可加新测试覆盖参数拼装与 profile JSON 格式。
- **调试会话状态**：在 `model.rs` 增加每二进制的 `DebugSession`（连接状态、停止原因、`pc`、寄存器、断点列表、线程、输出、最近一次 `mapping`、错误），事件经 `worker` 通道回到 UI；连接按二进制 ID 复用，切换标签页时不丢断点。
- **Debug 界面**：在活动标签页增加“调试”侧栏/检查器视图（与 `views/inspection.rs` 的 `DetailPanel` 体系一致，或独立停靠面板），包含：
  - 连接区：选择已配置 profile 或 socket，打开/关闭，显示连接状态与 slide；
  - 控制条：继续、暂停、单步、重启/关闭（kill/detach），可放在工具栏或面板顶部；
  - 断点区：按函数名、静态地址、运行地址增删断点，支持硬件断点；列出已设断点与命中情况；
  - 观测区：寄存器表、内存十六进制视图（运行地址或静态地址）、线程列表、控制台输出；
  - 状态提示：`status: running`、`lost`、`partial`（PC 不在二进制内、索引准备中等）按现有 `Status`/警告样式显示；
  - 所有动态观察值用 `observed` 色，`mapping` 结果用 `inferred` 色并带说明。
- **PC 联动**：收到 stop 后，用停靠回答的 `mapping` 在伪代码视图高亮对应行、在反汇编视图定位对应指令（`mapping.function` 决定是否切换函数/选中函数）；若 `stored_bytes_match` 为 false，明确提示静态字节与运行内存不一致。点击伪代码/反汇编行也可请求以该静态地址或运行地址设断点。
- **验收**：
  - 单元测试：MCP 请求序列化、profile 设置校验、调试会话状态机、错误/超时展示；
  - 手工验证：Unix 上用 `gdbserver - ./prog` 或 QEMU `-g`；Windows 上用 LLDB/MSYS2 `gdbserver` 配置 profile，打开匹配的二进制，设函数断点→继续→命中→查看寄存器/内存→单步→关闭；确认修改运行内存/寄存器会标注为调用者修改；
  - 未启用调试时界面不显示或明确禁用，并提示需要 `--enable-debugger`。

### 第 2 期：交互增强

- 反汇编/伪代码行断点与条件断点（在客户端按条件反复 continue + 评估，或只在支持的服务器上透传）。
- 变量监视与表达式求值（基于停靠时的寄存器和内存读，复用伪代码中的符号名）。
- 数据观察点（`debug_breakpoint` 的 `write`/`read`/`access`）在内存视图上选中设点。
- 断点命中历史与调用栈（由线程/寄存器追踪，或扩展 MCP 工具近似提供）。
- 调试会话的保存与恢复（按二进制记录 profile、断点与最近停止位置）。

### 第 3 期：可选后端与模拟执行视图

- **原生调试后端**（可选，独立 crate/模块）：Windows 用 Win32 Debug API（`DebugActiveProcess`、`WaitForDebugEvent`、`GetThreadContext`/`SetThreadContext`、`ReadProcessMemory`/`WriteProcessMemory`、硬件断点），Linux 用 ptrace；统一抽象成现有 `debugger::client` 的操作接口，从而不依赖外部 gdbserver。工作量大，需按平台分别测试与安全评审。（Windows 部分已在引擎以 `debugger::win32` 落地并通过 CLI 验证，尚未接入 MCP 与 GUI；Linux ptrace 仍待做。）
- **模拟执行视图**：把 `emulate_function` / `emulate_until` 接到 GUI，在伪代码视图上逐步展示寄存器、内存写入和停止原因；适用于无法原生调试的目标（但当前模拟器不支持 NE，NE 支持需另评估）。
- **16 位 NE 动态分析**：没有现实的原生调试通道（需 NTVDM/DOSBox/OTVDM 之类环境），不建议用 GDB RSP；如需要，只能走提升 IR 的模拟执行路线，并与 NE 语义覆盖度绑定。

## 风险与约束

- 安全模型不可放宽：GUI 只允许把用户配置的 profile 名传给引擎，不拼接任意命令行；启动引擎时保持 `--store`、`--import-root` 等现有隔离参数。
- 平台差异：Unix socket 仅 Unix；Windows 需要可用的 GDB RSP 服务器可执行文件，并在文档/设置提示中说明；架构仅支持 x86-64/aarch64，其他架构会返回 `unsupported` 或映射失败。
- `zword-gui` 每个标签页各自持有引擎进程，调试连接绑定在对应引擎与二进制上；切换标签页、释放休眠标签页时需先关闭或保留调试连接（第 1 期规则：调试连接未关闭的标签页不进入休眠释放）。
- 调试会运行、修改、终止被调试进程；界面必须有明确的状态提示与关闭确认（kill 与 detach 区分），默认行为沿用 MCP 工具文档。

## 进度记录

- [x] 核实引擎调试器、MCP `debug_*` 工具、CLI `zword debug`、函数级模拟器能力与安全约束
- [x] 确定分期方案并写入本文档
- [x] 第 1 期：GUI MCP 调试封装与类型
- [x] 第 1 期：Settings 调试配置与引擎参数
- [x] 第 1 期：调试会话状态与 worker 事件
- [x] 第 1 期：Debug 面板（连接/控制/断点/寄存器/内存/线程/输出）
- [x] 第 1 期：PC 映射与伪代码/反汇编联动
- [x] 第 1 期：GUI 单元测试（Windows 本机 950 项全过）
- [x] 第 1 期：Windows 上经 stdio↔loopback 桥接真实 gdbserver 验证引擎侧 GUI 调试调用序列
- [x] 第 1 期：Windows 上 GUI 窗口内验证（`--features qa` + `ZWORD_GUI_QA_SCRIPT` + `--panel debug` 驱动真实 gdbserver 桥接，见下）
- [ ] 第 1 期：Unix（gdbserver / QEMU）验证；观察点命中触发在 Unix 侧确认（Windows gdbserver 不报告命中）
- [x] 第 2 期：数据观察点 UI（write/read/access，长度 1/2/4/8 字节，静态地址设置与清除）
- [x] 第 2 期：停止/命中断点历史（按 `sequence` 去重、保留最近 64 条，点击跳回对应 PC）
- [x] 第 2 期：条件断点（客户端在停靠点用观测寄存器求值，false 自动继续，见下）
- [x] 第 2 期：变量监视（表达式列表，停靠时基于观测寄存器求值并以观测色显示）
- [x] 第 2 期：调试会话保存与恢复（按二进制的 workspace 记录 profile/Load address/断点与条件/监视表达式，连接后自动重设断点，见下）
- [x] 第 2 期：调用栈近似（引擎 `debug_read what=frames` + GUI 调用栈区，点击帧跳转，见下）
- [x] 第 3 期（可选）：模拟执行视图（Debug 面板 Simulation 区接入 `emulate_function` / `emulate_until`，展示停止原因、返回值、调用行、写入内存与寄存器，见下）
- [ ] 第 3 期（可选）：原生调试后端（Win32 Debug API / ptrace，未实现）

## Windows 手工验证备注（2026-12-28）

- **gdbserver 的 Windows 传输限制**：MinGW / MSYS2 的 `gdbserver.exe` 只接受 `HOST:PORT`，不支持 `-`/`stdio` 管道（Qt MinGW 13.1 版在 stdio 模式以 0xc0000374 崩溃，MSYS2 版报 `Only HOST:PORT is supported on this platform.`）。引擎按安全模型不连 TCP，只支持 stdio 管道与 Unix socket。本次验证用一个 operator 配置的 stdio↔`127.0.0.1` 桥接程序作为 debug profile 连接真实 gdbserver；若要 Windows 原生可用，需要桥接或第 3 期原生后端。
- **profile 路径的 ACL 要求**：Windows 上 `--debug-profile` 的程序路径要通过既有 ACL 检查，带 `Authenticated Users` 修改权限的路径（通常是盘符根目录及其子目录）会被拒绝，需放在 owner-only 目录（如 `%LOCALAPPDATA%` 下），且 `--trust-windows-sid` 不接受 `S-1-5-11` 这类 broad group。gdbserver 依赖的 `libgcc_s_seh-1.dll`、`libstdc++-6.dll` 必须与它同目录。
- **load_address 与 PE 符号**：Windows gdbserver 不提供 auxv，`debug_open` 不传 `load_address` 时 `mapping.status` 为 `unmapped`；传入最低段的运行时地址（`load_address`，不是映像基址，否则 slide 偏差一个段偏移）后 `slide`、函数、伪代码行与 `stored_bytes_match` 映射正常。MinGW PE 的函数索引只有 unwind 表地址、没有名字，函数名断点会 `not_found`，需用 `static_address`。

## GUI 窗口内验证备注（2026-12-28）

- **验证方式**：`cargo build --manifest-path gui/Cargo.toml --features qa` 构建带脚本输入的 GUI；临时 profile 目录里预置 `app.ron`（`debug_enabled: true`、`debug_profiles: [(name:"gdb", args:[桥接程序绝对路径])]`、独立 store），命令行传 `--profile <dir> --panel debug --store <dir> --server <zword-mcp> <被测 exe>`；`ZWORD_GUI_QA_SCRIPT` 脚本按 `click`/`text`/`key`/`shot` 驱动窗口并截图核对。桥接程序（`rsp_bridge.exe`，C + WinSock）必须把自身 stdin/stdout 设为二进制模式并启动 `gdbserver --no-startup-with-shell 127.0.0.1:<port> prog.exe`，否则 gdbserver 的 `qXfer` XML 换行在文本模式下被转成 CRLF，引擎报 “the debug server sent packets with bad checksums”。
- **窗口内已验证的流程**（被测程序为固定基址 `-Wl,--disable-dynamicbase` 的 MinGW PE，`helper` 在 `0x1400014a4`，全局 `counter` 在 `0x14000c030`）：
  - 选 profile `gdb` → 填 Load address `0x140001000` → Open：连接 `stopped · pipe · x86_64`，初始停在系统地址，`mapping: outside_image`、`slide 0x0`；
  - 断点区输入 `0x1400014a4` → Set → Continue：停在 `pc 0x1400014a4 breakpoint`，`mapping: mapped`（函数地址 `0x1400014a4+0x0`、伪代码第 5 行 `[exact]: local_res8 = rcx;`），中间面板切到 `sub_1400014a4` 伪代码并高亮该行，左侧函数列表选中同一函数；
  - Step：`pc 0x1400014a5 step … mov rbp,rsp`，`mapping: mapped`、`line 5 [preceding]`，Stops 变为 3 条；
  - 再设第二个断点 `0x1400014c0` → Continue：停在 `0x1400014c0 breakpoint`，`inferred mapping: mapped`；Stops 列表展开为 `#3 …/#2 …/#1 … initial [outside_image]`，带 `Go` 按钮与推断色，未命名函数用地址回退显示（`0x1400014a4 line 5 [mapped]`）；
  - 寄存器写 `rax := 0x1234`：`caller change: register rax := 0x1234 (thread …) (was 0x1, now 0x1234)`；
  - 内存写 `0x1400014a5 := 90`：`caller change: memory at 0x1400014a5 (1 bytes) := 90 (was 48, now 90)`；
  - 内存读 `0x1400014a4` 64 字节：显示 `0x1400014a4 (64 of 64 bytes)` 与十六进制/ASCII，观测色；寄存器折叠区展开显示 18 个寄存器（含 `rip 0x1400014a4`）；
  - Kill：状态回到 `Debug not connected`、`connection killed — the process was killed`，Stops 历史保留，连接表单保留所选 profile 与 Load address。
- **验证中发现并修复的界面问题**：
  - `--panel` 增加 `debug` 取值（原先只能从面板标签栏点入）；
  - 连接表单增加可选的 **Load address** 输入（`load_address` 字段原已存在于请求结构，但界面未暴露；Windows/PE 上不填则始终 `unmapped`）；
  - 断点/观察点/连接表单行改为 `horizontal_wrapped`：默认 1440 宽窗口下观察点行的 Set/Clear/Use PC 原本被右侧裁掉；
  - 停止历史在引擎未给出函数名时回退显示函数地址（原仅显示 `[mapped]` 而没有位置），并补充对应单元测试。
- **Windows gdbserver 观察点限制**：数据观察点（`write`，4 字节）在 GUI 中可设并可列出（`0x14000c030 write 4 bytes`），但继续运行后目标直接执行到退出，未报告命中（Qt MinGW 13.1 的 gdbserver 应答了设置）。观察点命中需要在 Unix 的 gdbserver 上另做验证。
- **Windows gdbserver + PE 的初停位置**：Open 后的首停位于加载器/系统代码（`mapping: outside_image`），需继续到设在被测映像内的断点才有 `mapped` 的伪代码联动。

## 条件断点与变量监视备注（2026-12-28）

- **表达式求值**（`gui/src/debug_expr.rs`，条件断点与监视共用）：寄存器名（大小写不敏感，取停靠时的观测值）、`0x`/`0b`/十进制字面量、括号、一元 `- ~ ! +`、二元 `* / % + - << >> & ^ |` 与比较 `== != < <= > >=`（比较结果为 0/1）；64 位回绕运算。**不支持** `&&`/`||` 与内存解引用；`check()` 只校验语法（监视输入框用它启用 Add），`evaluate()` 报错会指明原因（未知寄存器、除零、移位 ≥64、字面量越界等）。
- **条件断点**（`DebugSession::conditions`，按归一化位置 静态/运行地址、函数名 保存）：Set 时把当前 Condition 输入随断点记录（空则无条件），Clear 时移除；断点列表的行尾显示 `if <expr>`。停靠时若停靠报告的 `registers` 为空，先请求 `debug_read registers` 再求值；条件为 false → 自动发 `continue`（连续自动继续上限 `MAX_AUTO_CONTINUES = 256`，到达后停住并提示）；求值错误 → 保留停止并提示原因；条件为 true → 保留停止并显示提示；连接关闭时清除全部条件与计数。
- **变量监视**：Watch 区的表达式列表保存在 `DebugViewState::watch_exprs`，每次停靠用该次停靠的 `registers`（没有则用最近一次读到的寄存器）求值；结果以观测色显示，值 ≥10 时附带十进制（如 `0x70 (112)`），求值失败显示原因。
- **窗口内验证**（qa 脚本驱动真实 gdbserver 桥接）：设断点 `0x1400014d1`（`main`）条件 `1 == 2`（恒假）与 `0x1400014a4`（`helper`）条件 `rcx == 3`（命中时 `rcx=3` 为真）；Watch 加入 `rdx` 与 `rcx * rdx + 100`，初停时显示 `rdx 0x0`、`rcx * rdx + 100 0x64 (100)`。点 Continue 后：`main` 处命中条件为假被自动继续，最终停在 `helper`，`Stops (3)`，提示行显示 “condition `rcx == 3` is true at this stop”，断点列表显示 `0x1400014a4 software if rcx == 3` 与 `0x1400014d1 software if 1 == 2`，Watch 更新为 `rdx 0x4`、`rcx * rdx + 100 0x70 (112)`。
- **验证中发现并修复的问题**：停靠后的寄存器/断点/线程刷新请求（`DebugSession::begin`）会清空 `notice`，导致条件与断点提示只存在一帧、界面上看不到；现改为 `begin` 不再清空提示（新停止或新回复才替换），并新增单测 `a_condition_notice_survives_the_follow_up_refresh`。
- **QA 脚本注意**：提示行出现后会把下方控件整体下移约一行，脚本后续点按坐标需按实际截图校准；控件 `Add`/`Set` 的合成点击偶发未命中，可在同一坐标间隔连点两次（第一次已生效时第二次落在禁用按钮上无副作用）。

## 调试会话保存与恢复备注（2026-12-28）

- **保存内容**（`DebugPlan` / `PlannedBreakpoint`，随标签页的 `Workspace.debug` 存入既有 `app.ron` 工作区；旧存档缺少该字段时按空计划读取）：所选 profile、socket 文件名、Load address、advance、hardware 开关、观察点 kind/length 默认值、断点计划（kind、位置 `BreakpointAt`、length、条件表达式）与监视表达式列表。不保存寄存器/内存输入、停止历史等运行期数据；最近停止位置仍由既有 `Workspace.location`（含 `panel: Debug` 与伪代码行/指令定位）恢复。
- **恢复与应用**：打开二进制（恢复工作区）时 `DebugViewState::apply_plan` 回填上述输入并恢复 planned 列表与监视表达式；下次点 Open 收到连接首个停靠后，标签页调用 `DebugSession::adopt_plan`（清空旧条件、按计划重新登记条件）并对每条计划依次发 `debug_breakpoint set`（与手动 Set 完全相同的类型化请求，安全模型不变），随后既有的 Breakpoints 刷新把引擎列表与 `if <条件>` 显示出来。
- **未连接时的 planned 列表**：断点区标题计数含 planned 条目，并在下方以 `planned (set again when a session opens)` 列出每条计划的地址/kind/长度/条件，`×` 触发 `DebugAction::RemovePlanned` 只从计划与本地条件中移除，不发引擎请求（会保留同位置其他计划条目的条件）。
- **同步规则**：手动 Set 时写入/替换计划（同 kind、同 length、同归一化位置视为同一条），Clear（表单或列表行 `×`）同时移除计划；空位置的条目不会进入计划。
- **测试**：`a_saved_plan_round_trips_and_old_saves_default`、`adopting_a_plan_replaces_conditions_and_returns_what_to_set`、`a_plan_round_trips_the_inputs_breakpoints_and_watches`、`planning_replaces_the_same_place_and_unplanning_removes_it`、`the_debug_plan_comes_back_with_the_workspace`（含旧工作区无 `debug` 字段的兼容读取）。

## 调用栈近似与模拟执行视图备注（2026-12-29）

- **调用栈近似（第 2 期收尾）**：引擎 `debug_read what=frames`（`src/onecall/debugger.rs::frames_reply` / `approximate_stack`），参数 `thread`、`limit`（默认 16，上限 64）。顶帧取停靠线程的 pc；其后优先沿帧指针链（x86-64 `rbp`、AArch64 `x29`）读 `[fp]` 保存的旧 fp 与 `[fp+8]` 返回地址，并校验 fp 递增且返回地址落在映像可执行段；帧链不足 2 帧时在 `sp` 起的 4096 字节栈窗口内按 8 字节对齐扫描形似返回地址的值（标为 `stack_scan`）。每帧给出观测的 `pc`、`via`（`stop`/`frame_chain`/`stack_scan`）、`frame_address`（栈槽或下一帧 fp）与推断的 `mapping`（经 slide 映射到函数/伪代码行）；`status` 为 `partial` 时 `partial_reasons` 说明帧链中断、slide 未知或栈扫描启发式等限制。明确只是近似，不是 CFI 展开。GUI 在 Debug 面板新增“Call stack”区（`DebugSession::frames`），每帧带 `Go` 按钮经 `DebugAction::FollowFrame` 跳转映射位置；Open/Run 停靠与 Refresh 时会请求 `frames`，新停止/关闭时清空。单元测试覆盖引擎帧链、栈扫描回退、limit/非支持架构，以及 GUI 的 MCP 解析、worker 请求/回复与会话状态。
- **模拟执行视图（第 3 期）**：GUI 新增 `gui/src/mcp/emulate.rs`（`emulate_function` / `emulate_until` 请求构造与报告解析）、`DebugRequest::Emulate` / `DebugReply::Emulate`，并在 Debug 面板底部加入“Simulation”折叠区：输入函数名或地址、参数、可选 Until 地址/Hit/Show（`ADDR:LEN`、`arg:N:LEN` 等原样传给引擎），Run 调 `emulate_function`，Run to 调 `emulate_until`；报告展示停止原因与地址、指令数、返回值（十六进制/十进制与可打印文本）、`partial_reasons`/`message`，以及 Calls（含跳转按钮）、Memory written（地址/长度/区域/字节/文本）与 Registers 折叠表。模拟执行在引擎内完成，不依赖调试连接，因此无需打开连接即可运行；所有结果按推断色显示（模拟结果是模型推断，不是进程观测）。
- **验证范围**：以上改动在 Linux aarch64 环境下通过 `cargo test --manifest-path gui/Cargo.toml --lib`（1000 项，含新增测试）、引擎 `cargo test --lib onecall::debugger::frame_tests` 与 `cargo clippy --all-targets --locked`；未在本机运行真实 gdbserver/QEMU 窗口验证（第 1 期待办的 Unix 侧验证仍未闭环，Windows 侧的 gdbserver 窗口验证记录见上）。
- **原生调试后端（第 3 期可选）**：Windows 部分已实现（见下方“Win32 调试后端与 Win98/XP 代理备注”）；Linux `ptrace` 仍未实现。CLI 直连可用，MCP 与 GUI 尚未接入。

## Win32 调试后端与 Win98/XP 代理备注（2026-12-28）

- **原生 Win32 后端**：`src/debugger/win32.rs`（仅 `windows` + `x86_64` 编译，`unsafe` 收敛在该模块）实现 `Endpoint::Win32`，`Client` 按方法分派；`zword debug APP.EXE --win32`（`--` 之后为被测程序参数，不与 `--socket` 同用；MCP 不暴露）。启动用 `CreateProcessW(DEBUG_ONLY_THIS_PROCESS)`，越过系统/加载器断点（含 32 位目标的 `STATUS_WX86_BREAKPOINT`）后停在映像入口点（从映射后的 PE 头读 `AddressOfEntryPoint`，经 `auxv_entry` 报告入口，使 ASLR 下 slide 与入口字节比对正确）；32 位目标用 `WOW64_CONTEXT`/`Wow64GetThreadContext`，64 位目标用 `CONTEXT`（16 字节对齐存储）；支持软件断点（`int 3`）、硬件断点与观察点（`DR0`-`DR3`/`DR7`）、寄存器/内存读写、`step`/`interrupt`（`DebugBreakProcess`）/`detach`（`DebugActiveProcessStop`）/`kill`、`OutputDebugString` 控制台输出；`ZWORD_WIN32_TRACE=1` 在 stderr 打印调试事件。
- **Win98/XP 代理**：`legacy/zword-win32-agent/`（`agent.c`、`build.ps1`、`test/target.c`、`test/spin.c`、`test/rsp_probe.py`、README），32 位无 CRT，只导入 Win98/XP 已有的 KERNEL32 函数；经既有 GDB RSP 客户端驱动，auxv 按 32 位一对（8 字节）上报 `AT_ENTRY`（`client.rs::load_facts` 同步按 `Arch::X86` 解析）；PE 重定位的入口字节比对在 `onecall::debugger::entry_window_matches` 中容许 `IMAGE_REL_BASED_HIGHLOW` 槽位。限制：无法调试 NTVDM/WIN98 下的 WIN16/NE 任务；无 watchpoint 与 `vCont`；仅主线程步进。
- **验证**：本机 Windows 11 上以 `target.exe`、`target64.exe`、`spin.exe`、`spin64.exe` 及 `ping.exe` 做端到端验证：初始停在入口、`break:s0x...`/`hbreak:`/`watch:` 命中、`step`、`regs`/`wreg`/`mem`/`wmem`、`frames`、`interrupt`、`detach`（进程存活）、默认 `kill` 与退出码；`cargo test --lib debugger::` 与 `debugger::win32::tests`（含启动测试程序并校验入口、断点与观察点设置）通过。Windows 98/XP 实机未运行（代理为静态构建并做协议冒烟）。详见 `docs/win32-debugging.md`。
