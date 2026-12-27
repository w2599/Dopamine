#pragma once
#include "Marker.h"
#include "EarlyBinding.h"
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

extern XPC_RETURNS_RETAINED xpc_object_t xpc_create_from_plist(const void *, size_t);

// 读取单次快照。损坏、符号链接和过大的文件均不沿用缓存。
static inline xpc_object_t DOCompatSnapshot(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return NULL;
    xpc_object_t dict = NULL;
    struct stat st;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 1024 * 1024) {
        size_t length = (size_t)st.st_size;
        void *bytes = malloc(length);
        if (bytes && pread(fd, bytes, length, 0) == (ssize_t)length) {
            dict = xpc_create_from_plist(bytes, length);
            if (dict && xpc_get_type(dict) != XPC_TYPE_DICTIONARY) {
#if !__has_feature(objc_arc)
                xpc_release(dict);
#endif
                dict = NULL;
            }
        }
        free(bytes);
    }
    close(fd);
    return dict;
}

// 不接受含嵌入式空字符的 Info.plist 字段。
static inline const char *DOCompatField(xpc_object_t dict, const char *key)
{
    if (!dict || xpc_get_type(dict) != XPC_TYPE_DICTIONARY) return NULL;
    xpc_object_t obj = xpc_dictionary_get_value(dict, key);
    if (!obj || xpc_get_type(obj) != XPC_TYPE_STRING) return NULL;
    const char *s = xpc_string_get_string_ptr(obj);
    return s && s[0] && strlen(s) == xpc_string_get_length(obj) ? s : NULL;
}

// 启动前只认主程序自己的包信息。扩展、同名进程、嵌套程序均不匹配。
static inline bool DOCompatMarkedMain(const char *path, xpc_object_t info, xpc_object_t targets)
{
    if (!DOCompatMainPath(path) || !info || xpc_get_type(info) != XPC_TYPE_DICTIONARY) return false;
    const char *type = DOCompatField(info, "CFBundlePackageType");
    const char *executable = DOCompatField(info, "CFBundleExecutable");
    const char *identifier = DOCompatField(info, "CFBundleIdentifier");
    return type && !strcmp(type, "APPL") && executable && strcmp(executable, ".") &&
           strcmp(executable, "..") && !strcmp(executable, strrchr(path, '/') + 1) &&
           DOCompatRegistered(targets, identifier);
}

// 只允许系统的 /var 别名，不接受额外符号链接或不同主程序。
static inline bool DOCompatCanonicalMain(const char *path, const char *resolved)
{
    return path && DOCompatMainPath(resolved) &&
           (!strcmp(path, resolved) || !strcmp(path, resolved + strlen("/private")));
}

// 设置只能从已安装目录中删减提供库，不能指定路径或修改路由。
typedef struct {
    char catalog[65];
    unsigned count;
    char names[DO_COMPAT_MAX_LOADS][96];
} DOCompatSelection;

// 在指定层级按完整标识取清单，并核对该程序自己的路径和构建号。
static inline xpc_object_t DOCompatEntry(const char *path, xpc_object_t info, xpc_object_t plans)
{
    const char *identifier = DOCompatField(info, "CFBundleIdentifier");
    const char *build = DOCompatField(info, "CFBundleVersion");
    if (!identifier || !build || !plans || xpc_get_type(plans) != XPC_TYPE_DICTIONARY) return NULL;
    xpc_object_t entry = xpc_dictionary_get_value(plans, identifier);
    const char *savedPath = DOCompatField(entry, "path"), *savedBuild = DOCompatField(entry, "build");
    return savedPath && !strcmp(savedPath, path) && savedBuild && !strcmp(savedBuild, build) ? entry : NULL;
}

// 每个进程只能使用其独立清单中列出的库名。
static inline bool DOCompatProviders(xpc_object_t entry, DOCompatSelection *out)
{
    const char *catalog = DOCompatField(entry, "catalog");
    if (!out || !catalog || strlen(catalog) != 64 || strspn(catalog, "0123456789abcdef") != 64) return false;
    xpc_object_t providers = xpc_dictionary_get_value(entry, "providers");
    if (!providers || xpc_get_type(providers) != XPC_TYPE_ARRAY) return false;
    size_t count = xpc_array_get_count(providers);
    if (!count || count >= DO_COMPAT_MAX_LOADS) return false;
    for (size_t i = 0; i < count; ++i) {
        const char *name = xpc_array_get_string(providers, i);
        if (!name || !*name || strlen(name) >= sizeof(out->names[i]) || strchr(name, '/') ||
            !strcmp(name, "appcompat.dylib") || strlen(name) != xpc_string_get_length(xpc_array_get_value(providers, i))) return false;
        for (size_t j = 0; j < i; ++j) if (!strcmp(name, out->names[j])) return false;
        strlcpy(out->names[i], name, sizeof(out->names[i]));
    }
    memcpy(out->catalog, catalog, 65);
    out->count = (unsigned)count;
    return true;
}

// 保留 ABI 3 主程序的匹配规则，忽略任何扩展记录。
static inline bool DOCompatSelect(const char *mainPath, xpc_object_t info, xpc_object_t targets,
                                  xpc_object_t plans, DOCompatSelection *out)
{
    return DOCompatMarkedMain(mainPath, info, targets) &&
           DOCompatProviders(DOCompatEntry(mainPath, info, plans), out);
}

// 只认已标记宿主的通知服务。宿主即使无需补库，扩展也可以有自己的清单。
static inline bool DOCompatSelectNotification(const char *path, xpc_object_t host, xpc_object_t info,
                                              xpc_object_t targets, xpc_object_t plans, DOCompatSelection *out)
{
    if (!DOCompatExtensionPath(path)) return false;
    const char *main = DOCompatField(host, "CFBundleExecutable");
    const char *type = DOCompatField(info, "CFBundlePackageType");
    const char *executable = DOCompatField(info, "CFBundleExecutable");
    if (!DOCompatExecutableName(main) || !type || strcmp(type, "XPC!") ||
        !executable || strcmp(executable, strrchr(path, '/') + 1) ||
        !DOCompatExtensionIdentifier(DOCompatField(host, "CFBundleIdentifier"),
                                     DOCompatField(info, "CFBundleIdentifier"))) return false;
    xpc_object_t extension = xpc_dictionary_get_value(info, "NSExtension");
    const char *point = DOCompatField(extension, "NSExtensionPointIdentifier");
    if (!point || strcmp(point, DO_COMPAT_NOTIFICATION_POINT)) return false;

    char mainPath[PATH_MAX];
    int n = snprintf(mainPath, sizeof(mainPath), "%.*s/%s", (int)(DOCompatAppEnd(path) - path), path, main);
    if (n <= 0 || (size_t)n >= sizeof(mainPath) || !DOCompatMarkedMain(mainPath, host, targets)) return false;
    xpc_object_t parent = DOCompatEntry(mainPath, host, plans);
    if (!parent) return false;
    xpc_object_t services = xpc_dictionary_get_value(parent, DO_COMPAT_NOTIFICATION_PLANS);
    xpc_object_t entry = DOCompatEntry(path, info, services);
    const char *catalog = DOCompatField(parent, "catalog"), *selected = DOCompatField(entry, "catalog");
    const char *system = DOCompatField(parent, "system"), *saved = DOCompatField(entry, "system");
    return catalog && selected && !strcmp(catalog, selected) && system && saved && !strcmp(system, saved) &&
           DOCompatProviders(entry, out);
}

// 两个启动检查共享同一套筛选规则，未标记时不读应用清单。
static inline bool DOCompatMarkedExecutable(const char *path, const char *targetsPath,
                                            const char *plansPath, DOCompatSelection *out)
{
    if (!path || !targetsPath || !plansPath || !out) return false;
    char resolved[PATH_MAX], plist[PATH_MAX];
    if (!realpath(path, resolved)) return false;
    bool extension = DOCompatExtensionPath(resolved);
    if (extension) {
        if (strcmp(path, resolved) && strcmp(path, resolved + strlen("/private"))) return false;
    } else if (!DOCompatCanonicalMain(path, resolved)) return false;
    strlcpy(plist, resolved, sizeof(plist));
    plist[DOCompatAppEnd(resolved) - resolved + 1] = 0;
    if (strlcat(plist, "Info.plist", sizeof(plist)) >= sizeof(plist)) return false;
    xpc_object_t targets = DOCompatSnapshot(targetsPath);
    if (!targets) return false;
    xpc_object_t host = DOCompatSnapshot(plist);
    xpc_object_t plans = NULL, info = NULL;
    bool marked = false;
    if (DOCompatRegistered(targets, DOCompatField(host, "CFBundleIdentifier"))) {
        if (extension) {
            strlcpy(plist, resolved, sizeof(plist));
            strrchr(plist, '/')[1] = 0;
            if (strlcat(plist, "Info.plist", sizeof(plist)) < sizeof(plist)) info = DOCompatSnapshot(plist);
        }
        plans = DOCompatSnapshot(plansPath);
        marked = extension ? DOCompatSelectNotification(resolved, host, info, targets, plans, out)
                           : DOCompatSelect(resolved, host, targets, plans, out);
    }
#if !__has_feature(objc_arc)
    if (plans) xpc_release(plans);
    if (info) xpc_release(info);
    if (host) xpc_release(host);
    xpc_release(targets);
#endif
    return marked;
}

// 兼容目录只接受由系统所有者持有且组和其他用户不可修改的文件。
static inline bool DOCompatFixedItem(int fd, const char *name, bool directory, uid_t owner)
{
    struct stat st;
    return fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_uid == owner &&
           !(st.st_mode & (S_IWGRP | S_IWOTH)) &&
           (directory ? S_ISDIR(st.st_mode) : (S_ISREG(st.st_mode) && st.st_size > 0));
}

typedef struct {
    char text[DO_COMPAT_MAX_TEXT];
    DOCompatRoutes routes;
} DOCompatPlan;

// 逐层检查版本文件；安装器切换 active 后，已选择的版本文件仍保留。
static inline bool DOCompatVersionFile(int root, const char *relative, uid_t owner)
{
    int fd = dup(root);
    if (fd < 0) return false;
    const char *part = relative;
    bool valid = false;
    while (*part) {
        const char *slash = strchr(part, '/');
        size_t count = slash ? (size_t)(slash - part) : strlen(part);
        char name[1024];
        if (!count || count >= sizeof(name)) break;
        memcpy(name, part, count); name[count] = 0;
        if (!DOCompatFixedItem(fd, name, slash != NULL, owner)) break;
        if (!slash) { valid = true; break; }
        int next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(fd); fd = next;
        if (fd < 0) return false;
        part = slash + 1;
    }
    close(fd);
    return valid;
}

// 目录头绑定设置扫描的导出索引。交给现有 dyld 的仍是筛选后的 ABI 2 文本。
static inline bool DOCompatSubset(DOCompatPlan *plan, const DOCompatSelection *selection,
                                  bool (*nativeAvailable)(const char *))
{
    static const char prefix[] = "myEncore/3\t";
    size_t offset = sizeof(prefix) - 1;
    if (!plan || !nativeAvailable || !selection || !selection->count || selection->count >= DO_COMPAT_MAX_LOADS ||
        strncmp(plan->text, prefix, offset) || strncmp(plan->text + offset, selection->catalog, 64) ||
        plan->text[offset + 64] != '\n') return false;
    DOCompatRoutes *routes = &plan->routes;
    if (!DOCompatParseRoutes(plan->text + offset + 65, routes) || routes->formatVersion != 2) return false;
    bool included[DO_COMPAT_MAX_LOADS] = {false}, matched[DO_COMPAT_MAX_LOADS] = {false};
    size_t used = strlcpy(plan->text, DO_COMPAT_ROUTE_HEADER, sizeof(plan->text));
    for (unsigned i = 0; i < routes->loadCount; ++i) {
        const char *name = strrchr(routes->loads[i], '/') + 1;
        if (!strcmp(name, "appcompat.dylib")) included[i] = true;
        for (unsigned j = 0; j < selection->count; ++j) {
            if (strcmp(name, selection->names[j])) continue;
            if (matched[j]) return false;
            matched[j] = included[i] = true;
        }
        if (!included[i]) continue;
        int n = snprintf(plan->text + used, sizeof(plan->text) - used, "I\t%s\n", routes->loads[i]);
        if (n < 0 || (size_t)n >= sizeof(plan->text) - used) return false;
        used += n;
    }
    for (unsigned i = 0; i < selection->count; ++i) if (!matched[i]) return false;
    // 一个提供库可补充多个框架。系统已有的框架只移除对应的整库替代。
    bool filtered[DO_COMPAT_MAX_LOADS] = {false}, usedByRoute[DO_COMPAT_MAX_LOADS] = {false};
    for (unsigned i = 0; i < routes->routeCount; ++i) {
        const DOCompatRoute *r = &routes->routes[i];
        if (!included[r->provider]) continue;
        if (r->kind == 'L' && nativeAvailable(r->source)) {
            filtered[r->provider] = true;
            continue;
        }
        usedByRoute[r->provider] = true;
        int n = snprintf(plan->text + used, sizeof(plan->text) - used, "%c\t%s\t%s\n",
                         r->kind, r->source, routes->loads[r->provider]);
        if (n < 0 || (size_t)n >= sizeof(plan->text) - used) return false;
        used += n;
    }
    // 旧清单若选中了已无任何有效路由的库，等待设置重新扫描。
    for (unsigned i = 0; i < routes->loadCount; ++i)
        if (filtered[i] && !usedByRoute[i]) return false;
    return DOCompatParseRoutes(plan->text, routes);
}

// 每次启动读取一个不可变版本快照，错误、缺文件及未知 ABI 均停用兼容。
static inline bool DOCompatReadPlan(const char *directory, uid_t owner,
                                   bool (*nativeAvailable)(const char *), const DOCompatSelection *selection,
                                   DOCompatPlan *plan)
{
    if (!directory || !plan || !nativeAvailable) return false;
    int root = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (root < 0) return false;
    int manifest = -1;
    bool ok = false;
    struct stat st;
    if (!fstatat(root, "paused", &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT) goto done;
    if (!DOCompatFixedItem(root, ".", true, owner) ||
        !DOCompatFixedItem(root, "active", false, owner)) goto done;
    manifest = openat(root, "active", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (manifest < 0 || fstat(manifest, &st) || !S_ISREG(st.st_mode) || st.st_uid != owner ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) || st.st_size < 1 || st.st_size >= sizeof(plan->text)) goto done;
    size_t size = (size_t)st.st_size;
    if (pread(manifest, plan->text, size, 0) != (ssize_t)size || memchr(plan->text, 0, size)) goto done;
    plan->text[size] = 0;
    if (!DOCompatSubset(plan, selection, nativeAvailable)) goto done;
    for (unsigned i = 0; i < plan->routes.loadCount; ++i) {
        const char *path = plan->routes.loads[i];
        if (DOCompatLocalPath(path)) {
            if (!DOCompatVersionFile(root, path + sizeof(DO_SWIFT16_VISIBLE), owner)) goto done;
        } else if (!nativeAvailable(path)) goto done;
    }
    ok = true;
done:
    if (manifest >= 0) close(manifest);
    close(root);
    return ok;
}

// 只采用本环境目录的可见别名，不覆盖同名目录或沿用其他环境的旧映射。
static inline bool DOCompatSameDirectory(const char *source, const char *visible)
{
    struct stat a, b;
    return source && visible && !lstat(source, &a) && !lstat(visible, &b) &&
           S_ISDIR(a.st_mode) && S_ISDIR(b.st_mode) &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
