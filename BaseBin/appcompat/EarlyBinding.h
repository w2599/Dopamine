#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#define DO_COMPAT_EARLY_EXEC "_DOPA_APPCOMPAT_EXEC"
#define DO_COMPAT_ROUTES_ENV "_MYENCORE_ROUTES_V1"
#define DO_COMPAT_INSERTS_ENV "_MYENCORE_INSERTS_V1"
#define DO_COMPAT_ROUTE_HEADER "myEncore/2\n"
#define DO_COMPAT_ROUTE_HEADER_V1 "myEncore/1\n"
#define DO_COMPAT_LOCAL_PREFIX "/usr/lib/AppCompat16/versions/"
#define DO_COMPAT_MAX_TEXT 32768
#define DO_COMPAT_MAX_LOADS 16
#define DO_COMPAT_MAX_ROUTES 128
#define DO_COMPAT_MAX_INSERTS 8192

typedef struct {
    char kind;
    const char *source;
    unsigned provider;
} DOCompatRoute;

typedef struct {
    char storage[DO_COMPAT_MAX_TEXT];
    char inserts[DO_COMPAT_MAX_INSERTS];
    const char *loads[DO_COMPAT_MAX_LOADS];
    DOCompatRoute routes[DO_COMPAT_MAX_ROUTES];
    unsigned loadCount, routeCount, formatVersion;
} DOCompatRoutes;

// 父进程核对包身份，早期入口另比对内核提供的主程序路径。
static inline bool DOCompatEarlyMatches(const char *marked, const char *actual)
{
    if (!marked || !actual || !marked[0] || !actual[0]) return false;
    if (!strncmp(marked, "/private/var/", 13)) marked += 8;
    if (!strncmp(actual, "/private/var/", 13)) actual += 8;
    return !strncmp(marked, "/var/containers/Bundle/Application/",
                    sizeof("/var/containers/Bundle/Application/") - 1) && !strcmp(marked, actual);
}

// 早期 dyld 无需调用 libc 的字符查找入口；仅寻找协议分隔符。
static inline char *DOCompatFindDelimiter(const char *text, char delimiter)
{
    for (const volatile char *p = text; *p; ++p)
        if (*p == delimiter) return (char *)p;
    return NULL;
}

// 协议路径不接受空段、父级跳转、环境分隔符或非文件名字符。
static inline bool DOCompatRoutePath(const char *path)
{
    if (!path || path[0] != '/' || strlen(path) >= 1024) return false;
    const char *part = path + 1;
    for (const char *p = part;; ++p) {
        if (!*p || *p == '/') {
            size_t n = (size_t)(p - part);
            if (!n || (n == 1 && part[0] == '.') || (n == 2 && part[0] == '.' && part[1] == '.')) return false;
            if (!*p) return true;
            part = p + 1;
        } else if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
                     (*p >= '0' && *p <= '9') || *p == '_' || *p == '-' || *p == '.' || *p == '+')) return false;
    }
}

// 仅校验插件指定来源的系统目录边界，具体库名单由插件的 L/S 路由声明。
static inline bool DOCompatSystemPath(const char *path)
{
    return DOCompatRoutePath(path) && (!strncmp(path, "/System/Library/Frameworks/", 27) ||
           !strncmp(path, "/System/Library/PrivateFrameworks/", 34) ||
           (!strncmp(path, "/usr/lib/", 9) && strlen(path) > 15 &&
            !strcmp(path + strlen(path) - 6, ".dylib")));
}

// 本地提供库必须位于独立的不可变版本目录。
static inline bool DOCompatLocalPath(const char *path)
{
    return DOCompatRoutePath(path) &&
           !strncmp(path, DO_COMPAT_LOCAL_PREFIX, sizeof(DO_COMPAT_LOCAL_PREFIX) - 1) &&
           DOCompatFindDelimiter(path + sizeof(DO_COMPAT_LOCAL_PREFIX) - 1, '/');
}

// 原生提供库仅接受 Swift 扩展，文件存在性由父进程核对。
static inline bool DOCompatNativeOverlay(const char *path)
{
    return DOCompatRoutePath(path) && !strncmp(path, "/usr/lib/swift/libswift", 23) &&
           !DOCompatFindDelimiter(path + 15, '/') && strlen(path) > 6 && !strcmp(path + strlen(path) - 6, ".dylib");
}

// 解析有界、版本化的库级路由；不包含符号名称表或可执行配置。
static inline bool DOCompatParseRoutes(const char *text, DOCompatRoutes *out)
{
    if (!text || !out) return false;
    size_t size = 0;
    while (size < sizeof(out->storage) && text[size]) ++size;
    if (size == sizeof(out->storage) || size <= sizeof(DO_COMPAT_ROUTE_HEADER) - 1) return false;
    unsigned version = !strncmp(text, DO_COMPAT_ROUTE_HEADER, sizeof(DO_COMPAT_ROUTE_HEADER) - 1) ? 2 :
                       !strncmp(text, DO_COMPAT_ROUTE_HEADER_V1, sizeof(DO_COMPAT_ROUTE_HEADER_V1) - 1) ? 1 : 0;
    if (!version) return false;
    memset(out, 0, sizeof(*out));
    out->formatVersion = version;
    memcpy(out->storage, text, size + 1);
    char *line = out->storage + sizeof(DO_COMPAT_ROUTE_HEADER) - 1;
    unsigned runtime = 0;
    const char *release = NULL;
    size_t releaseLength = 0;
    while (*line) {
        char *end = DOCompatFindDelimiter(line, '\n');
        if (!end || end == line || line[1] != '\t') return false;
        *end = 0;
        char *source = line + 2;
        char *provider = DOCompatFindDelimiter(source, '\t');
        if (line[0] == 'I') {
            if (provider || out->routeCount || out->loadCount == DO_COMPAT_MAX_LOADS ||
                (!DOCompatLocalPath(source) && !DOCompatNativeOverlay(source))) return false;
            for (unsigned i = 0; i < out->loadCount; ++i)
                if (!strcmp(source, out->loads[i])) return false;
            if (DOCompatLocalPath(source)) {
                const char *slash = DOCompatFindDelimiter(source + sizeof(DO_COMPAT_LOCAL_PREFIX) - 1, '/');
                size_t length = (size_t)(slash - source + 1);
                if (release && (length != releaseLength || strncmp(release, source, length))) return false;
                release = source; releaseLength = length;
                if (!strcmp(slash + 1, "appcompat.dylib")) ++runtime;
            }
            size_t used = strlen(out->inserts), length = strlen(source);
            if (used + length + (used ? 1 : 0) + 1 > sizeof(out->inserts)) return false;
            if (used) out->inserts[used++] = ':';
            memcpy(out->inserts + used, source, length + 1);
            out->loads[out->loadCount++] = source;
        } else {
            if ((line[0] != 'L' && line[0] != 'S') || !provider ||
                out->routeCount == DO_COMPAT_MAX_ROUTES) return false;
            *provider++ = 0;
            if (!DOCompatSystemPath(source)) return false;
            unsigned index = 0;
            for (; index < out->loadCount; ++index) if (!strcmp(provider, out->loads[index])) break;
            if (index == out->loadCount || (line[0] == 'L' && !DOCompatLocalPath(provider))) return false;
            for (unsigned i = 0; i < out->routeCount; ++i) {
                DOCompatRoute *prior = &out->routes[i];
                if (prior->kind == line[0] && !strcmp(prior->source, source) &&
                    (line[0] == 'L' || prior->provider == index)) return false;
            }
            out->routes[out->routeCount++] = (DOCompatRoute){line[0], source, index};
        }
        line = end + 1;
    }
    return runtime == 1 && out->routeCount > 0;
}

// 只有路由声明的缺失依赖使用新路径，原加载器仍负责文件加载。
static inline const char *DOCompatEarlyLibrary(const DOCompatRoutes *routes, const char *path)
{
    if (!path) return path;
    for (unsigned i = 0; i < routes->routeCount; ++i)
        if (routes->routes[i].kind == 'L' && !strcmp(routes->routes[i].source, path))
            return routes->loads[routes->routes[i].provider];
    return path;
}

// 新协议支持真实的 C、Objective-C 和 Swift 导出，旧协议保持 Swift 查询范围。
static inline bool DOCompatSymbolQuery(const DOCompatRoutes *routes, const char *name, int mode)
{
    return mode == 0 && name && name[0] &&
           (routes->formatVersion == 2 || (!strncmp(name, "_$s", 3) && name[3]));
}

// 只移除这次父进程追加的完整前缀，保留原有插入项。
static inline const char *DOCompatOriginalInserts(const char *inserts, const char *prefix)
{
    if (!inserts || !prefix || !prefix[0]) return inserts;
    size_t length = strlen(prefix);
    if (strncmp(inserts, prefix, length)) return inserts;
    if (inserts[length] == ':') return inserts + length + 1;
    return inserts[length] ? inserts : inserts + length;
}
