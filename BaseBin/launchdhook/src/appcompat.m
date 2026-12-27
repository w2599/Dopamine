#import <Foundation/Foundation.h>
#include <libjailbreak/libjailbreak.h>
#include <libroothider/libroothider.h>
#include "../../appcompat/SwiftLaunch.h"

// 创建并核对由 root 持有的稳定目录，更新插件时不替换目录本身。
static bool prepare_compatibility_directory(const char *path)
{
    if (!path || (mkdir(path, 0755) && errno != EEXIST)) return false;
    struct stat st;
    return !lstat(path, &st) && S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022);
}

// 即使插件尚未安装，也在越狱启动时准备稳定入口。目录可见不会加载其中的库。
void prepare_app_compatibility_visibility(void)
{
    if (DOCompatRuntimeSupported()) {
        const char *source = JBROOT_PATH(DO_SWIFT16_DIR);
        if (!prepare_compatibility_directory(JBROOT_PATH("/Library/myEncore")) ||
            !prepare_compatibility_directory(source)) {
            JBLogError("myEncore directory unavailable; skipping visibility setup");
            return;
        }
        if (DOCompatSameDirectory(source, DO_SWIFT16_VISIBLE)) return;
        struct stat existing;
        if (!lstat(DO_SWIFT16_VISIBLE, &existing) || errno != ENOENT) {
            JBLogError("myEncore visible path already belongs to another directory");
            return;
        }
        if (unsandbox("/usr/lib", source) != 0 || !DOCompatSameDirectory(source, DO_SWIFT16_VISIBLE))
            JBLogError("myEncore visibility setup failed; compatibility stays disabled");
    }
}
