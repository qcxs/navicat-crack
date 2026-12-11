# Navicat 离线激活工具（Go / Win32）

> **免责声明**
> 本项目仅用于二进制安全与逆向工程的学习交流，请勿用于商业用途。
> 使用本项目造成的一切后果由使用者自行承担，请支持正版软件。

单文件、零第三方依赖的 Windows 原生 GUI 工具，通过修改 `libcc.dll` 中内嵌 RSA 公钥的一个字符，
使离线激活校验使用可分解的模数，从而生成对应的离线激活码。

## 使用流程

1. 关闭所有 Navicat 进程，建议先断开网络。

2. 以管理员身份运行 `navicat-crack.exe`（需要写入安装目录下的 `libcc.dll`）。

3. 选择安装目录（自动检测结果会在“安装目录”标题旁标注来源）。

4. 按界面从上到下操作：

   - **第 1 步 检查状态**：确认 `libcc.dll`、备份与补丁状态。

   - **第 2 步 备份并打补丁**：自动备份为 `libcc.dll.bak` 并写入单字节补丁；旁边的“启动 Navicat”可直接启动程序。

   - **第 3 步 离线激活**：复制/刷新离线密钥，在 Navicat 中获取请求码；粘贴请求码，填写用户名/组织名（默认 `Admin` / `Personal`），生成并复制激活码。

     ![image-20261211150948291](./assets/image-20261211150948291.png)

     ![image-20261211151247487](./assets/image-20261211151247487.png)

### 还原

删除 `libcc.dll`，把同目录的 `libcc.dll.bak` 重命名回 `libcc.dll` 即可。

## 适用版本

| 版本线 | 是否适用 | 依据 |
| --- | --- | --- |
| 18.x | 适用 | 18.0.9：定位成功（`0x282C365`）；运行时内存比对确认公钥与 17.3.x 完全一致，`N'`/`D` 复用 |
| 17.3.x | 适用 | 17.3.6：本机实测通过（补丁、激活、重启保持）；17.3.12：定位成功（`0x217B165`） |
| 17.0–11.x | 不适用 |  |

实测的补丁文件偏移（只作参考，工具本身不依赖这些数字）：

| 版本 | 文件偏移 | RVA | 说明 | 下载链接 |
| --- | --- | --- | --- | --- |
| 17.3.6 | `0x21626C5` | `0x21632C5` | 本机实测通过 |  |
| 17.3.12 | `0x217B165` | `0x217BD65` | 定位验证 | https://dn.navicat.com/download/navicat17_premium_cs_x64.exe |
| 18.0.9 | `0x282C365` | `0x282CF65` | 定位验证 + 公钥一致性验证 | https://dn.navicat.com/download/navicat18_premium_cs_x64.exe |

## 工作原理（简述）

1. `libcc.dll` 在运行时逐段拼接一把 392 字符的 RSA 公钥（SPKI Base64）。

2. 把该公钥下标 364 的 `S` 改为 `T`，模数变为：

   ```text
   N' = N + 2^122 = 47 · q
   ```

   由于 `N'` 含小因子 47，可在不分解原公钥的前提下计算：

   ```text
   D = e^(-1) mod ((47-1)(q-1)),  e = 65537
   ```

3. 离线激活请求为 PKCS#1 v1.5 **Type-2** 块：用 `D` 解出 `00 02 PS 00 JSON`，保留请求中的 `K` / `DI` / `P`。

4. 激活码为 **Type-1** 块：`00 01 FF...FF 00 JSON`，用 `D` 做私钥运算并由 `e` 回验。

5. 不同版本只是重新编译后函数位置不同，工具通过以下链条**纯特征**定位补丁点：

   1. 匹配 MSVC RTTI 名 `.?AVCSRegistrationInfoFetcher_WIN@@`；
   2. 由名称地址回退 16 字节得到 TypeDescriptor，再找 `type_info` 前 12 字节为 `1` 的 CompleteObjectLocator；
   3. 由 COL 的地址找虚表，取 `+0x30` 槽得到虚函数 RVA；
   4. 用 `.pdata` 取得该函数范围；
   5. 在函数体内匹配“先追加 `R`（`mov dl,52h`）、再追加 `S/T`（`mov dl,53h/54h`）”的指令形态：
      两条都以 `mov rcx,r15; call rel32` 结尾，且目标前 320 字节内需出现 `"Wa"` 立即数
      （`66 C7 45 ?? 57 61`）或下标 `0xC6` 自引用（`mov edx,0C6h`）之一作为二次确认；
   6. 候选位置不唯一或定位失败时**拒绝修改**，避免误改。

   > 定位不读版本号、不比对文件哈希：同一个 major 内的重编译版本（例如 17.3.6 → 17.3.12、18.0.6 → 18.0.9）偏移各不相同，但都能直接定位。

## 构建

需要 Go 1.21 或更新版本，以及 Windows 环境（纯标准库 + Win32 API，无 cgo）。

```bat
build.bat
```

或手动执行：

```bat
go build -trimpath -ldflags "-H windowsgui -s -w" -o build\navicat-crack.exe .
```

产物为 GUI 子系统（无控制台窗口），输出到 `build\` 目录。

---

## 目录结构

```text
.
├─ main.go            主窗口、消息循环、三步界面与安装目录来源标注
├─ workflow.go        状态检测、备份/补丁流程、目录扫描
├─ locate.go          补丁位置定位（RTTI → 虚表 → .pdata → 指令特征，纯特征推导）
├─ pe.go              PE 解析、RVA/偏移转换、.pdata 函数范围
├─ crypto.go          N'/D 推导、请求解密、激活码签名、短序列号生成
├─ activate.go        第 3 步控件与离线激活逻辑
├─ ui_win32.go        user32/gdi32/shell32 等 Win32 封装
├─ shellcom.go        IFileOpenDialog、IShellLink COM 封装
├─ network.go         打开系统“网络连接”面板
├─ build.bat          一键编译到 build\
├─ README.md
├─ .gitignore
```

---

## 已知限制

- 仅适用于 `libcc.dll` 中保留了“`mov dl,52h` 后接 `mov dl,53h/54h` 追加公钥尾部”这一构造形态的版本（实测为 17.3.x 与 18.x）。
- 若未来版本轮换内嵌公钥，内置的 `N'` / `D` 会失效，需要重新分析并更新参数。
- 定位不唯一时会拒绝修改，宁可不动也不会误改。
- 目前仅提供 Windows x64 版本。

---

## 致谢

感谢公开的 Navicat Premium 18.0.6 分析文章：
[Navicat Premium 18.0.6：从汇编分析到原生 Keypatch 的完整复现](https://www.52pojie.cn//thread-2136796-1-1.html)

本项目的单字节补丁、`N'`/`D` 方案与短序列号生成均参考该文。
