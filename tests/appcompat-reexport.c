#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#define IOS 16
#include "../BaseBin/dyldhook/src/appcompat.c"

struct Loader { const char *path; };
struct Diagnostics { int unused; };
struct RuntimeState { int unused; };
struct LoadOptions { int unused; };
struct ResolvedSymbol { const Loader *provider; };
struct LoaderArray { int unused; };
struct MachOFile { int unused; };
static const Loader native = {"/System/Library/Frameworks/UIKit.framework/UIKit"};
static const Loader provider = {"/usr/lib/AppCompat16/versions/v1/Provider.dylib"};
static RuntimeState runtime;
static _Thread_local unsigned providerDepth;
static pthread_mutex_t rendezvousLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t rendezvousCondition = PTHREAD_COND_INITIALIZER;
static unsigned arrivals;
#define EXPORT MACHOMERGER_HOOK__ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE

// 本测试直接配置路由，不读取启动环境。
const char *_simple_getenv(char **env, char *key) { (void)env; (void)key; return NULL; }
// 返回模拟映像的稳定路径。
const char *DOCompatLoaderPath(const Loader *loader) { return loader->path; }
// 此处不测试节分类，保持原查询未命中。
bool MACHOMERGER_ORIG__ZNK5dyld39MachOFile10hasSectionEPKcS2_(const MachOFile *image, const char *segment, const char *section)
{ (void)image; (void)segment; (void)section; return false; }
// 此处不加载新映像，提供库由用例显式登记。
const Loader *MACHOMERGER_ORIG__ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE(
    Diagnostics *diag, RuntimeState *state, const char *path, const LoadOptions *options)
{ (void)diag; (void)state; (void)path; (void)options; return NULL; }

// 模拟真实 dyld 的重导出递归：保留结果对象，并再次进入生产 Hook。
bool MACHOMERGER_ORIG__ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE(
    const Loader *loader, Diagnostics *diag, RuntimeState *state, const char *name,
    int mode, ResolvedSymbol *result, LoaderArray *searched)
{
    if (loader == &native) {
        if (strcmp(name, "_NativeAlias")) return false;
        result->provider = loader;
        return true;
    }
    assert(loader == &provider && mode == 0);
    assert(++providerDepth <= 8);
    if (!strcmp(name, "_ParallelMissing")) {
        pthread_mutex_lock(&rendezvousLock);
        if (++arrivals >= 2) pthread_cond_broadcast(&rendezvousCondition);
        while (arrivals < 2) pthread_cond_wait(&rendezvousCondition, &rendezvousLock);
        pthread_mutex_unlock(&rendezvousLock);
    }
    bool found;
    if (!strcmp(name, "_ProviderDirect")) {
        result->provider = loader;
        found = true;
    } else {
        const char *target = !strcmp(name, "_ProviderAlias") ? "_NativeAlias" : name;
        found = EXPORT(&native, diag, state, target, mode, result, searched);
    }
    --providerDepth;
    return found;
}

// 两个线程必须同时进入各自的提供库查询，验证不会互相跳过或持锁调用 dyld。
static void *parallelQuery(void *unused)
{
    (void)unused;
    Diagnostics diag = {0};
    ResolvedSymbol result = {0};
    assert(!EXPORT(&native, &diag, &runtime, "_ParallelMissing", 0, &result, NULL));
    assert(providerDepth == 0 && result.provider == NULL);
    return NULL;
}

// 覆盖重导出循环、改名别名、原库优先、查询收尾和并发隔离。
int main(void)
{
    const char *routes = "myEncore/2\n"
        "I\t/usr/lib/AppCompat16/versions/v1/appcompat.dylib\n"
        "I\t/usr/lib/AppCompat16/versions/v1/Provider.dylib\n"
        "S\t/System/Library/Frameworks/UIKit.framework/UIKit\t/usr/lib/AppCompat16/versions/v1/Provider.dylib\n";
    assert(DOCompatParseRoutes(routes, &compatRoutes));
    compatEnabled = true;
    atomic_store(&providers[1], &provider);
    Diagnostics diag = {0};
    ResolvedSymbol result = {0};
    assert(!EXPORT(&native, &diag, &runtime, "_Missing", 0, &result, NULL));
    assert(result.provider == NULL && providerDepth == 0);
    assert(EXPORT(&native, &diag, &runtime, "_ProviderDirect", 0, &result, NULL));
    assert(result.provider == &provider);
    assert(EXPORT(&native, &diag, &runtime, "_ProviderAlias", 0, &result, NULL));
    assert(result.provider == &native);
    assert(EXPORT(&native, &diag, &runtime, "_NativeAlias", 0, &result, NULL));
    assert(result.provider == &native);
    result.provider = NULL;
    assert(!EXPORT(&native, &diag, &runtime, "_MissingAgain", 0, &result, NULL));
    assert(result.provider == NULL && providerDepth == 0);
    pthread_t first, second;
    assert(!pthread_create(&first, NULL, parallelQuery, NULL));
    assert(!pthread_create(&second, NULL, parallelQuery, NULL));
    assert(!pthread_join(first, NULL));
    assert(!pthread_join(second, NULL));
    assert(arrivals == 2);
    puts("PASS production re-export cycle, native alias, scope cleanup and concurrent lookups");
}
