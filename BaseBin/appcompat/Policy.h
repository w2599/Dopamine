#pragma once
#include <stdbool.h>
#include <string.h>

// 键为完整的签名标识，值为商店商品编号或仅运行时标记。
#define DO_COMPAT_TARGETS "/var/mobile/Library/RootHide/cn.zqbb.appcompat.plist"
#define DO_COMPAT_PLANS "/var/mobile/Library/RootHide/cn.zqbb.appcompat.plans.plist"
#define DO_COMPAT_PACKAGE "/Library/PreferenceLoader/Preferences/DOAppCompat.plist"
#define DO_COMPAT_RUNTIME "runtime"
#define DO_SWIFT16_DIR "/Library/myEncore/AppCompat16"
#define DO_COMPAT_LOADER_ABI "/basebin/myencore-loader-abi"
#define DO_COMPAT_NOTIFICATION_SUPPORT "/basebin/myencore-notification-service"
#define DO_COMPAT_NOTIFICATION_POINT "com.apple.usernotifications.service"
#define DO_COMPAT_NOTIFICATION_PLANS "notificationServices"
#define DO_SWIFT16_VISIBLE "/usr/lib/AppCompat16"
#define DO_SWIFT16_FRAMEWORK "DYLD_FALLBACK_FRAMEWORK_PATH"
#define DO_SWIFT16_LIBRARY "DYLD_FALLBACK_LIBRARY_PATH"

// iOS 16 和 17 共用相同的应用兼容协议和目录。
static inline bool DOCompatRuntimeSupported(void)
{
    if (__builtin_available(iOS 18.0, *)) return false;
    if (__builtin_available(iOS 16.0, *)) return true;
    return false;
}

// 只接受第三方应用标识，拒绝通配符、空分段和系统应用。
static inline bool DOCompatIdentifier(const char *name)
{
    if (!name || !*name || !strchr(name, '.') || *name == '.' ||
        !strncasecmp(name, "com.apple.", 10) || !strcasecmp(name, "com.apple") ||
        !strcasecmp(name, "cn.zqbb.dopaRH") || !strcasecmp(name, "com.opa334.Dopamine-roothide")) return false;
    size_t length = strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.");
    return length && length < 256 && !name[length] && name[length-1] != '.' && !strstr(name, "..");
}

// 限制为规范的十进制商品编号，避免模糊匹配和空编号。
static inline bool DOCompatItem(const char *value)
{
    if (!value || !*value || *value == '0') return false;
    size_t count = strspn(value, "0123456789");
    return count <= 18 && !value[count];
}

// 只识别显式标记，异常配置不触发兼容。
static inline bool DOCompatMarked(const char *name, const char *value)
{
    return DOCompatIdentifier(name) && value && (!strcmp(value, DO_COMPAT_RUNTIME) || DOCompatItem(value));
}

// 返回规范安装路径中紧跟宿主 .app 的斜杠，不能跳过中间目录。
static inline const char *DOCompatAppEnd(const char *path)
{
    static const char prefix[] = "/private/var/containers/Bundle/Application/";
    if (!path || strncmp(path, prefix, sizeof(prefix)-1)) return NULL;
    const char *uuid = path + sizeof(prefix)-1;
    const char *root = strchr(uuid, '/');
    if (!root || root - uuid != 36) return NULL;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (uuid[i] != '-') return NULL;
        } else if (!strchr("0123456789abcdefABCDEF", uuid[i])) return NULL;
    }
    const char *sep = strchr(root+1, '/');
    return sep && sep-root > 5 && !memcmp(sep-4, ".app", 4) ? sep : NULL;
}

// 包内可执行文件只接受单个文件名。
static inline bool DOCompatExecutableName(const char *name)
{
    return name && *name && !strchr(name, '/') && strcmp(name, ".") && strcmp(name, "..");
}

// 主程序匹配仍排除所有扩展和框架。
static inline bool DOCompatMainPath(const char *path)
{
    const char *sep = DOCompatAppEnd(path);
    return sep && DOCompatExecutableName(sep + 1);
}

// 只接受宿主 PlugIns 直属扩展的入口，通知服务类型还需核对 Info.plist。
static inline bool DOCompatExtensionPath(const char *path)
{
    const char *sep = DOCompatAppEnd(path);
    static const char plugins[] = "/PlugIns/";
    if (!sep || strncmp(sep, plugins, sizeof(plugins)-1)) return false;
    const char *bundle = sep + sizeof(plugins)-1;
    const char *end = strchr(bundle, '/');
    return end && end-bundle > 6 && !memcmp(end-6, ".appex", 6) && DOCompatExecutableName(end+1);
}

// 扩展标识必须以完整宿主标识和分隔点开头。
static inline bool DOCompatExtensionIdentifier(const char *host, const char *identifier)
{
    if (!DOCompatIdentifier(host) || !DOCompatIdentifier(identifier)) return false;
    size_t length = strlen(host);
    return !strncmp(host, identifier, length) && identifier[length] == '.';
}
