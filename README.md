# U 盘保险箱 · iPhone + Windows 互通版（UVLT002）

一句话：**U 盘上始终只有一个加密的 `SystemVolumeInfo.dat`；在 Windows 电脑或 iPhone 上用同一个密码打开，私密文件才在自己屏幕里显示出来。**

- 别人的电脑 / 手机插上 U 盘：只能看到你的普通文件和一个打不开的 `SystemVolumeInfo.dat`
- 你自己：Windows 双击界面解锁；iPhone 用本次做的 SwiftUI App 选 U 盘目录、输密码、在 App 内查看
- iOS 没有"隐藏属性"可给第三方 App 控制，所以 iPhone 上的"开关隐藏文件"就是 **解锁 = 显示，锁定 = 隐藏并重新加密**，App 之外任何地方看不到明文

## 一、目录结构

```
iphone-usb-vault/
├─ windows/
│   ├─ usb_vault_v2.py         Windows 图形界面 + 加密核心（含旧版 UVLT001 迁移）
│   └─ dist/U盘保险箱v2.exe     已打包的 Windows 可执行文件（免安装 Python）
├─ ios/
│   ├─ project.yml             XcodeGen 工程定义
│   └─ USBVault/
│       ├─ USBVaultApp.swift   App 入口
│       ├─ ContentView.swift   界面：选目录 / 解锁 / 列表 / QuickLook / 导入 / 锁定
│       ├─ VaultCrypto.swift   UVLT002 加解密核心（CryptoKit + CommonCrypto）
│       └─ Info.plist
└─ .github/workflows/build-ipa.yml   云端 macOS 编译出未签名 IPA
```

## 二、先跑 Windows 端

双击 `windows/dist/U盘保险箱v2.exe` 即可使用（已内置 Python 运行时，免安装；需要源码运行时用 `windows/usb_vault_v2.py`，依赖 Python 3.10+ 与 `cryptography`）。

使用流程：

1. 选择 U 盘根目录
2. 首次：输入两次密码（≥8 位）→ **创建保险箱**（生成 `SystemVolumeInfo.dat`）
3. **解锁 / 打开** → 程序把密文解密到**电脑本机**临时目录（不再放在 U 盘上）并打开文件夹
4. 把私密文件拖进去，或点 **导入文件…**（注意：导入是复制，原文件还在原位，请自行删除）
5. 点 **锁定并加密**：重新加密写回 U 盘，成功后删除本机临时明文

如果你 U 盘里已有旧版程序创建的 `UVLT001` 保险箱：选目录后直接输入旧密码解锁，**锁定时会自动升级为 UVLT002**，之后 iPhone 就能打开了。

命令行自检（不需要 U 盘）：

```
python windows/usb_vault_v2.py --selftest
```

## 三、编译 iPhone App（无需 Mac）

前置：一个 GitHub 账号、一台 Windows 电脑、一根数据线、`iTunes 经典版`（从 Apple 官网下载，不要 Microsoft Store 版）。

1. 在 GitHub 新建一个 **public** 仓库（名字随意，例如 `usb-vault-ios`）
2. 把本目录 `iphone-usb-vault` 里的所有内容（含隐藏的 `.github` 文件夹）上传到仓库根目录：
   - 网页操作：`Add file → Upload files`，把整个文件夹拖进去，Commit
   - 或命令行：`git init && git add . && git commit -m init && git branch -M main && git remote add origin <仓库地址> && git push -u origin main`
3. 打开仓库的 **Actions** 标签，等 `Build unsigned IPA` 跑完（约 3～8 分钟）
4. 点进这次运行，页面底部 **Artifacts** 下载 `USBVault-unsigned-ipa`（是一个 zip）
5. 电脑上解压，得到 `USBVault-unsigned.ipa`
6. 安装到 iPhone（免费 Apple ID 方案）：
   - 方式 A（推荐）：Windows 装 [Sideloadly](https://sideloadly.io/)，iPhone 连电脑点"信任"，把 ipa 拖进 Sideloadly，填 Apple ID，Start；随后在 iPhone `设置 → 通用 → VPN与设备管理` 信任证书；iOS 16+ 还要到 `设置 → 隐私与安全性 → 开发者模式` 打开并重启
   - 方式 B：AltStore（Windows 上装 AltServer + 官方 iTunes + iCloud，装 AltStore 后在手机里安装 ipa，7 天自动续签需电脑同 Wi-Fi 在线）
7. 免费 Apple ID 的限制：签名 **7 天过期**，过期后重新拖一次 ipa 或让 AltStore 续签；同时最多 3 个自签 App。如果长期用，付费开发者账号（$99/年）可解决。

> 如果 Actions 在 `xcodebuild` 这一步报错：下载日志或把错误行发我，我按报错改代码。常见是 Xcode 版本 API 差异或 Info.plist 某一项。

## 四、iPhone 上怎么用

1. iPhone 插上转接头和 U 盘（**Lightning 口请用 Apple 官方 "Lightning 转 USB 3 相机转换器"**，便宜的充电转接头不支持数据/供电不稳）
2. 打开 App → **选择 U 盘目录** → 在系统文件选择器里选到你的 U 盘（如"外置存储"）
3. 已存在 `SystemVolumeInfo.dat` 时：输入密码 → **解锁并显示私密文件** → 列表出现，点文件用 QuickLook 预览
4. 点 **导入文件…** 从"文件"/"照片"等添加；新增的文件出现在列表里
5. 用完点 **锁定并隐藏**：重新加密写回 U 盘上的 `SystemVolumeInfo.dat`，App 内明文删除
6. 关闭 App / 拔 U 盘前先锁定。未锁定时不要强行拔 U 盘

注意：

- U 盘文件系统必须是 **exFAT / FAT32 / APFS**（不建议 NTFS）；vault 文件超过 4GB 时必须 exFAT（FAT32 单文件上限 4GB）
- iPhone 端没有"后台自动锁定"，离开 App 后前台解锁的明文仅存在于 App 沙箱；下次启动会自动清理残留工作目录
- iPod/类同；只支持 iPhone 竖屏

## 五、容器格式 UVLT002（两端一致，方便排查）

```
固定头 52 字节（小端）：
  0..7   magic "UVLT002\0"
  8      kdf_id = 1（PBKDF2-HMAC-SHA256）
  9      flags = 0
  10..11 reserved = 0
  12..15 iterations = 600000
  16..31 salt（16B，随机）
  32..39 nonce_prefix（8B，随机）
  40..43 chunk_size = 4194304（4 MiB）
  44..51 plaintext_len（8B）

之后是连续分块，每块 = 密文 + 16 字节 GCM tag：
  nonce_i = nonce_prefix || BE32(i)
  aad_i   = header(52B) || BE64(i) || (最后一块为 0x01，否则 0x00)
  plain_i = min(chunk_size, plaintext_len - i*chunk_size) 字节

明文流 = LE32(manifest_len) || manifest(UTF-8 JSON) || 按 manifest 顺序的文件字节
manifest = {"version":2,"entries":[{"path":"相对路径","type":"dir|file","size":N,"mtime":Unix秒}, ...]}
```

- 密钥 = PBKDF2-HMAC-SHA256(密码 UTF-8, salt, 600000, 32B)
- 所有文件名、目录结构、修改时间都在加密流里，密文文件本身不泄露任何名字
- 每个版本(每次锁定)重新生成 salt 和 nonce_prefix；单次写入内分块 nonce 计数器不重复
- Python 侧使用 `hashlib.pbkdf2_hmac` + `cryptography` 的 `AESGCM`；Swift 侧使用 CommonCrypto 的 `CCKeyDerivationPBKDF` + CryptoKit 的 `AES.GCM`（逐块 seal/open，规避 CryptoKit 不支持流式 GCM 的限制）

## 六、安全边界（必须知道）

- 密码遗忘无法找回；请备份整个 `SystemVolumeInfo.dat` 到另一个位置，密码单独记
- U 盘是 exFAT 时无日志，写保险箱过程中断电可能损坏旧文件；工具先写 `.new` 再替换，重要内容建议双备份
- U 盘上"删除"不等于物理擦除；明文从未写入 U 盘（新版流程），但以前的旧版工具曾在 U 盘产生过 `SystemVolumeData`，如用过请把 U 盘格式化后再用新版
- 明文解锁期间存在于设备本地（电脑 `%LOCALAPPDATA%\UsbVault\work`，iPhone App 沙箱 `Application Support/vault-work`），这是不可避免的；锁定后会删除
- 不要在不可信的公共电脑上解锁；不要对 `SystemVolumeInfo.dat` 改名/移动
- 这是文件级加密，不加密 U 盘上的普通文件；普通文件谁都能看
