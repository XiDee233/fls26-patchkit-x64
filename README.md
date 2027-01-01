# FL Studio 26 — All Plugins 永久解锁补丁

FL Studio 2026（26.2.3.5893 x64）全插件版解锁包。打完补丁后启动即为已注册状态：**All Plugins  edition**、注册名 `User`、到期 **2099-12-31**，无 Trial 弹窗、无解锁向导、无 Verification error。

- 目标版本：`FL64.exe` / `FLEngine_x64.dll` 版本 **26.2.3.5893**（26.2 分支，64 位）
- 补丁方式：二进制字节级修改，不改注册表、不装驱动、不挂网络钩子
- 幂等：重复运行脚本安全；写入前自动备份原文件

---

## 目录结构

```
.
├── apply_patches.py          补丁脚本（dry-run 默认，--apply 写入）
├── bin-patched/
│   ├── FL64.exe              已打补丁的启动器（574 KB）
│   └── FLEngine_x64.dll      已打补丁的引擎（22 MB）
└── README.md
```

---

## 安装

### 方式 A — 覆盖已打补丁二进制（最快）

把 `bin-patched/` 下两个文件复制进 FL 安装目录，覆盖同名文件：

```powershell
Copy-Item .\bin-patched\* "C:\Program Files\Image-Line\FL Studio 2026\" -Force
```

完成。直接启动 `FL64.exe`。

### 方式 B — 原版安装后跑脚本

1. 安装原版 FL Studio 26.2.3.5893 x64。
2. 运行（先 dry-run 看校验结果，再加 `--apply` 写入）：

```powershell
python apply_patches.py --dir "C:\Program Files\Image-Line\FL Studio 2026"
python apply_patches.py --dir "C:\Program Files\Image-Line\FL Studio 2026" --apply
```

脚本对每个补丁点逐字节校验：文件必须是原版字节或本脚本旧版补丁状态，否则拒绝写入并打印期望/实际字节差异。

### 自定义注册名

```powershell
python apply_patches.py --dir "安装目录" --apply --plain "MyName"
```

只给名字时自动补校验位与日期，生成 `MyName:XXXXX:20991231:|31045:20991231|`；给完整明细则原样灌入。

---

## 补丁清单

### FL64.exe（启动器）

| RVA | 原字节 | 新字节 | 说明 |
|---|---|---|---|
| `0x73D0` | `40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC` | 同左 | 恢复 `CreateFruityInstance` 入口原序言（若曾打过假对象桩则替换回原样） |
| `0x7AD2` | `0F 85 2B 05 00 00` | `90 90 90 90 90 90` | 6 字节全 NOP，跳过 WinVerifyTrust 失败后的 -2 返回分支 |
| `0x8053` | `84 DB` | `31 DB` | `test bl,bl` → `xor ebx,ebx`，强制进入加载 FLEngine 的成功路径 |

### FLEngine_x64.dll（引擎）

| RVA | 原字节 | 新字节 | 说明 |
|---|---|---|---|
| `0xCD33DD` | `E8 5E DC FF FF` | `B8 FF FF FF 7F` | 许可证计数恒为 0x7fffffff，跳过 Trial 弹窗与到期判定 |
| `0xCD3BDE` | `C6 00 00` | `C6 00 01` | StationID 旁路全局字节（`0xFF8390`）初始化恒为 1，站点校验失败时兜底放行 |
| `0xCD3D5D` | `C6 00 40` | `C6 00 44` | 默认 edition 等级字节 0x40（Trial 档）→ 0x44（顶级档） |
| `0xCDD2E3` | `C6 01 3F` | `C6 01 44` | Trial 等级回退值 0x3F → 0x44 |
| `0xE5423D` | `48 0F B6 85 5F 03 00 00` | `B8 04 00 00 00 90 90 90` | edition 函数 epilogue 恒返回 4 = All Plugins |
| `0x10DEDE0` | `60 25 76 40 01 00 00 00` | `54 50 E5 40 01 00 00 00` | edition 等级表 0x44 槽字符串指针改指官方 All Plugins 字面量 |
| `0xF6EE39` | `75 0F` | `EB 0F` | `CreateFruityInstance` 内 Authenticode 校验 jne→jmp，跳过 -2 返回 |
| `0xF6F28E` | `75 0F` | `EB 0F` | 第二处同构签名校验，同上 |
| `0xDB3EF0` | `0F 84 FE 00 00 00` | `E9 FF 00 00 00 90` | 退出时防盗版分支 `je` 改无条件 `jmp`，跳过构造并打开 `https://www.image-line.com/reportpiracy/` 网页的逻辑 |
| `0xB0FA00` / `0xB0FC7E` / `0xB0FF03` / `0xB13E54` / `0xB14116` / `0xB143A1` | `00 01` | `90 90` | 禁用 `sub_140B0F5D0` 防篡改校验失败时对 edition 字节的破坏回写（6 轮） |
| `0xB0FA22` | `48 01 08` | `90 90 90` | 禁用防篡改对 `ToolbarForm` RecBtn 指针的 64 位破坏 |
| `0xB0FC8F` | `66 01 08` | `90 90 90` | 禁用防篡改对全局 WORD 的回写破坏 |
| `0xB0FF21` | `48 01 08` | `90 90 90` | 禁用防篡改对 `ToolbarForm` PatBtn 指针的 64 位破坏 |
| `0xB13EA3` | `01 08` | `90 90` | 禁用防篡改对 PatBtn 指针的 32 位破坏 |
| `0xB14146` | `01 08` | `90 90` | 禁用防篡改对全局对象的 32 位破坏 |
| `0xB143D0` | `00 01` | `90 90` | 禁用防篡改对 `ToolbarForm` RecBtn 字节的破坏 |
| 字节家族首段 65 处（62 处 `mov dl,40h; sub dl,[rax]; imul dl; add [rcx],al` + 3 处结构变体 `0xBB2277`/`0xE22E54`/`0xF55A6A`，见脚本 `trap_patches` 全表） | `00 01` | `90 90` | 字节加法家族首段：覆盖 edition 及各类对象首字节破坏；变体块（`mov rcx,[rax]; sub dl,[rcx]`）同属此家族 |
| 第二段线性写 21 处（`0x9BB821` 等，见脚本全表） | `66 01 08` / `00 01` / `48 01 08` / `66 01 05 …` / `00 05 …` | `90`×N | 篡改块第二段加法写：`ToolbarForm+0x78a/+0x78b`（RecBtn 指针字节）+0x770/+0x772/+0x773/+0x790/+0x792/+0x793/+0x7e8/+0x7eb/+0x9e0/+0x9e1 及其他全局对象 |
| 第二段随机索引写 22 处（`0x9BC243` 等，见脚本全表） | `00 01` / `01 08` / `66 01 08` / `48 01 08` | `90`×N | 篡改块第二段随机索引写：`call sub_14000C6D0` 取随机数后 `lea reg,[对象+rax+字段偏移]; add`，命中 `ToolbarForm+0x770/+0x788(RecBtn 任意字节)/+0x790/+0x7e8/+0x9e0` 及其他全局对象 |
| `0xE7F7CB` / `0xE7FCEE` / `0xBB228C` / `0xE22E66` | `48 01 08` | `90 90 90` | qword 加法第二段（`Add [rax],rcx`），含对 `ToolbarForm+0x788` RecBtn 指针的 64 位破坏 |
| `0xD7390C` | `81 08 00 80 00 00` | `90`×6 | 校验失败惩罚分支：设置对象 trial 位 `0x8000` |
| `0xDF217A` / `0xDF27A3` / `0xE22EAF` | `48 c7 05 …` | `90`×11 | 校验失败惩罚分支：把全局 `0x1412CC958` 清 0（该全局是正常状态指针，清 0 会导致后续空指针访问） |
| `0xF55AB5` | `48 c7 00 20 00 00 00` | `90`×7 | 校验失败惩罚分支：把全局 `0x1411F52F0` 对象首 qword 写成 `0x20` |
| `0xDDA72C` | `C6 80 15 0C 00 00 00` | `90`×7 | 篡改块内清零对象 `+0xC15` 字节 |
| `0x46305F` | `83 BD F0 03 00 00 00` | `E9 xx xx xx xx 90 90` | 挂钩跳往 .text 尾部代码洞，灌注预制许可证明文 |
| `0xF9CB30` | `00` × 72 | 代码 + 明文 | 代码洞：`ObjAppendChar` 逐字符循环 + 明文串 |
| `0xF2A4AD` | `48 8D 4D 38 E8 1A 05 0F FF` | `E9 xx xx xx xx 90 90 90 90` | `0xf2a460` flags 获取函数尾部挂钩到清试用位代码洞 |
| `0xF9CB78` | `00` × 48 | 代码 + `90 90` | 代码洞：清返回 flags 与 `info->flags` 的 `0x8000` 试用位后跳回原 `mov eax,[rbp+0x34]`（`0xF2A4B6`） |

---

## 许可证明文格式

引擎从注册表 `HKCU\Software\Image-Line\Registrations\FL Studio 26.2\ILRegKey` 读 hex 串，做 raw RSA（`m = c^17 mod N`，2048 位模数，无 PKCS#1 padding），结果字节跳过 `0x00` 后逐字节 `^0x1F` 得明文。默认补丁已 NOP 掉 `sub_140B0F5D0` 防篡改逻辑的所有破坏性写入，因此**缺失或无效 `ILRegKey` 时不再破坏 UI 指针或崩溃**；但正常注册状态（`[User]` / All Plugins）仍需要存在非空 `ILRegKey` 触发明文桩，脚本本身不修改注册表。格式：

```
<K>:<校验5位>:<yyyymmdd>:|<SKU>:<yyyymmdd>|
```

| 字段 | 含义 |
|---|---|
| `K` | 注册名，同时是 About / "Registered to: " 显示的名字 |
| 校验 5 位 | 从 `K:` 起循环 5 次：当前串大写字母 ASCII 求和，取十进制末位追加到串尾 |
| `yyyymmdd`（第一个） | 许可证签发/起始日 |
| `SKU` | `31045` = All Plugins，`31035` = Signature Bundle |
| `yyyymmdd`（第二个） | 到期日 |

默认明文：`User:72222:20991231:|31045:20991231|`（校验位已按上述算法验证通过，长度 36 字符）。

注意：纯明文字符串最长 **36 字符**（连同 36 字节桩代码共 72 字节，紧邻 `0xF9CB78` 的 flags 代码洞，脚本会自动拦截超长明文）。普通注册名自动补全后的完整明文均为 36 字符以内。

## 插件级「试用版」清除说明

只改 All Plugins 版本号（`0xE5423D` 返回 4）只能解除 FL 外壳限制，原生插件内部的试用标志仍存在——表现为插件窗口标题带「试用版」（英文 `TRIAL VERSION`），音频可能出现周期性试用噪声。试用位为插件/封装器共用 flags（`0xf2a460` 返回值及 `info+0x14` 处的 dword）中的 **bit `0x8000`**。`0xF2A4AD` / `0xF9CB78` 补丁在每次读取 flags 时同时清掉返回值和内存 `info->flags` 中的该位。已实测 Harmor 由 `Harmor 试用版` 变为 `Harmor`。

StationID 旁路（`0xFF8390 = 1`）开启时 `|id:` 字段可省略；关闭时格式为 `...:|id:<64位大写hex>:<SKU>:...`。

---

## 回滚

- 方式 B：用安装目录下的 `FL64.exe.pre_fl26crack.bak`、`FLEngine_x64.dll.pre_fl26crack.bak` 覆盖回同名文件。
- 方式 A：重装原版，或从任意 26.2.3.5893 原版副本取回两个文件。

---

## 常见问题

**启动后窗口标题显示 FL Studio 2026 但 About 里是 Trial？**
确认 `FLEngine_x64.dll` 是打补丁后的版本（文件大小 22,318,664 字节）。方式 A 覆盖时别漏了 dll。

**脚本报 MISMATCH？**
你的 `FL64.exe` / `FLEngine_x64.dll` 不是 26.2.3.5893 原版字节。脚本会打印每个点的期望字节与实际字节，对照确认版本；其他小版本若代码未重排通常只差几处，按打印差异手动对齐即可。

**想改注册名但又不想跑脚本？**
直接改 `bin-patched/FLEngine_x64.dll` 里代码洞 `0xF9CB30` 的明文串太麻烦，重跑脚本 `--plain` 最省事。

**升级 FL 小版本后失效？**
26.2.x 内字节通常不变，重跑脚本即可；跨版本（26.3+）代码重排，需重新定位 RVA。