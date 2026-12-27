# Dopamine 与 myEncore 的应用兼容

适用于 **iOS 16 和 17 上的 Dopamine RootHide**，配套 myEncore 1.9.1，加载协议为 ABI 3。myEncore 扫描已标记的第三方应用，Dopamine 在启动时按清单补充缺少的依赖，优先使用系统原有实现。应用仍由 App Store 安装，无需修改原包。

## 启用与更新

1. **确认环境。** 首次启用或从不支持通知服务的构建升级时，先更新配套 Dopamine，重启并重新越狱，再安装或更新 myEncore。仅凭 Dopamine 版本号或 ABI 3 无法判断是否支持通知服务，需核对下方的两个标记文件。
2. **标记应用。** 在「设置 → myEncore → 添加 App」中输入 Bundle ID 或 App Store 链接。留空商品编号只启用运行时兼容。需要下载和安装适配时，绑定唯一的商品编号，或在商品页点「强制安装」。强制安装期间请避免同时下载其他应用。
3. **刷新清单。** 应用安装、重装或更新后，回到 myEncore 设置页，必要时点「重新检查并保存」，再完全退出并重开应用。同一 ABI 下只更新兼容库时，通常只需更新插件并重复这一步。

移除应用标记后，旧清单随即失效。暂停兼容会阻止后续加载，已运行的进程需退出后才会卸载原有库。

## 生效条件

- **RootHide 规则仍然有效。** 标记应用不会自动更改白名单、排除项或安全模式。使用白名单时，主程序和通知服务须按进程名分别允许。
- **通知服务使用独立清单。** 只支持已标记应用在 `PlugIns/*.appex` 下的 `com.apple.usernotifications.service` 扩展。主程序无需补库时，扩展仍可单独补库。扩展不能借用主程序的清单，其他扩展和同名进程也不会继承标记。
- **只加载通过校验的依赖。** 启动时核对 Bundle ID、可执行文件路径、构建号和索引标识。清单过期、未选中库、目录不匹配或库文件校验失败时，跳过本次兼容。若应用仍缺少必需依赖，可能无法启动。

设置页的「仍缺少」和「未在候选库中匹配」分别提示缺失的必需库和未匹配的强导入。两项均为零也不能保证运行时行为正常。**通知服务的实际来信预览仍待真机验证。**

## 文件与加载协议

以下路径相对于越狱根目录。应用标记和扫描结果分开保存，更新兼容库后可以保留标记。

| 文件或目录 | 用途 |
| --- | --- |
| `/basebin/myencore-loader-abi` | 加载协议版本，当前为 `3` |
| `/basebin/myencore-notification-service` | 内容为 `1` 时支持通知服务扩展 |
| `/var/mobile/Library/RootHide/cn.zqbb.appcompat.plist` | 完整 Bundle ID 对应商品编号或 `runtime` |
| `/var/mobile/Library/RootHide/cn.zqbb.appcompat.plans.plist` | 主程序清单及按扩展 Bundle ID 保存的 `notificationServices` 记录 |
| `/usr/share/myEncore/` | `scan.plist` 和 `catalog.id` 保存扫描索引及其标识 |
| `/Library/myEncore/AppCompat16/` | `versions/` 保存各版本的库，`active` 保存当前路由快照，`paused` 优先于 `active` |

myEncore 维护库和路由。[启动检查](BaseBin/appcompat/SwiftLaunch.h)核对 `active` 首行的 `myEncore/3` 和索引标识，再把当前进程选中的 `myEncore/2` 路由交给 [dyldhook](BaseBin/dyldhook/src/appcompat.c)。其中 `I` 声明库，`L` 映射缺少的系统库，`S` 补充原库缺少的符号。最终解析以库的实际导出为准。

## 本地检查

在装有 Xcode 的 Mac 上，从仓库根目录运行以下命令。

- `bash tests/appcompat.sh` 检查应用和通知服务的身份匹配、清单失效、暂停与版本切换、原库优先及重导出循环。
- `python3 tests/dyldhook-layout.py BaseBin/dyldhook/dyldhook_merge.*.dylib` 检查合并器输入的文件范围和段布局，需先构建 dyldhook。
