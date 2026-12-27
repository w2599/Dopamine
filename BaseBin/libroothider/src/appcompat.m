#import <Foundation/Foundation.h>
#include <libjailbreak/jbroot.h>
#include "common.h"
#include <mach-o/dyld.h>
#include "../../appcompat/SwiftLaunch.h"

// 查询系统实际提供的库，防止覆盖原生实现。
static bool native_library_available(const char *path)
{
    return _dyld_shared_cache_contains_path(path) || !access(path, F_OK);
}

// 只为允许注入的已标记应用及其通知服务选择兼容 dyld，保留原有开关和排除配置。
bool app_compatibility_needs_dyld(const char *path)
{
    if (!DOCompatRuntimeSupported()) return false;
    if (!path || (!string_has_prefix(path, "/private/var/containers/Bundle/Application/") &&
                  !string_has_prefix(path, "/var/containers/Bundle/Application/"))) return false;
    const char *targets = JBROOT_PATH(DO_COMPAT_TARGETS);
    const char *package = JBROOT_PATH(DO_COMPAT_PACKAGE);
    const char *safeMode = JBROOT_PATH("/basebin/.safe_mode");
    if (!targets || !package || !safeMode || access(package, F_OK) ||
        !access(safeMode, F_OK) || isBlacklistedPath(path)) return false;
    DOCompatSelection selection;
    if (!DOCompatMarkedExecutable(path, targets, JBROOT_PATH(DO_COMPAT_PLANS), &selection)) return false;

    xpc_object_t config = DOCompatSnapshot(JBROOT_PATH("/basebin/config.plist"));
    xpc_object_t excluded = config ? xpc_dictionary_get_value(config, "ProcessBlacklist") : NULL;
    if (excluded && xpc_get_type(excluded) == XPC_TYPE_ARRAY) {
        const char *normalized = !strncmp(path, "/private/var/", 13) ? path + 8 : path;
        for (size_t i = 0; i < xpc_array_get_count(excluded); ++i) {
            const char *entry = xpc_array_get_string(excluded, i);
            if (!entry) continue;
            if (!strncmp(entry, "/private/var/", 13)) entry += 8;
            if (!strcmp(entry, normalized)) return false;
        }
    }
    const char *directory = JBROOT_PATH(DO_SWIFT16_DIR);
    DOCompatPlan *plan = calloc(1, sizeof(*plan));
    bool ready = plan && directory && DOCompatSameDirectory(directory, DO_SWIFT16_VISIBLE) &&
                 DOCompatReadPlan(directory, 0, native_library_available, &selection, plan);
    free(plan);
    return ready;
}
