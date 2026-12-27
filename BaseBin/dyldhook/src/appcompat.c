#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include "../../appcompat/EarlyBinding.h"
#include "machomerger_hook.h"
#include "dyld.h"

#if IOS == 16
// 只使用已核对接口，不读取私有对象布局，不自行构造绑定结果。
typedef struct Loader Loader;
typedef struct RuntimeState RuntimeState;
typedef struct Diagnostics Diagnostics;
typedef struct LoadOptions LoadOptions;
typedef struct ResolvedSymbol ResolvedSymbol;
typedef struct LoaderArray LoaderArray;
typedef struct MachOFile MachOFile;

extern const char *DOCompatLoaderPath(const Loader *);
extern bool ORIG(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(const MachOFile *, const char *, const char *);
extern const Loader *ORIG(_ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE)(Diagnostics *, RuntimeState *, const char *, const LoadOptions *);
extern bool ORIG(_ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE)(const Loader *, Diagnostics *, RuntimeState *, const char *, int, ResolvedSymbol *, LoaderArray *);

static bool compatEnabled;
// 合并器按文件内容拼接段；显式落盘，避免大 BSS 让内存与文件跨度分离。
__attribute__((section("__DATA,__appcompat"))) static DOCompatRoutes compatRoutes;
static _Atomic(const Loader *) providers[DO_COMPAT_MAX_LOADS];

typedef struct DOCompatSymbolScope {
    const RuntimeState *state;
    const ResolvedSymbol *result;
    struct DOCompatSymbolScope *next;
} DOCompatSymbolScope;
static atomic_flag compatSymbolLock = ATOMIC_FLAG_INIT;
static DOCompatSymbolScope *compatSymbolScopes;

// dyld 重导出沿用结果对象；同一次提供库查询不再嵌套兼容回退。
static bool enter_symbol_scope(DOCompatSymbolScope *scope)
{
    while (atomic_flag_test_and_set_explicit(&compatSymbolLock, memory_order_acquire)) {}
    for (DOCompatSymbolScope *entry = compatSymbolScopes; entry; entry = entry->next) {
        if (entry->state == scope->state && entry->result == scope->result) {
            atomic_flag_clear_explicit(&compatSymbolLock, memory_order_release);
            return false;
        }
    }
    scope->next = compatSymbolScopes;
    compatSymbolScopes = scope;
    atomic_flag_clear_explicit(&compatSymbolLock, memory_order_release);
    return true;
}

// 只在维护链表时持锁，允许其他线程独立解析，不持锁调用 dyld。
static void leave_symbol_scope(DOCompatSymbolScope *scope)
{
    while (atomic_flag_test_and_set_explicit(&compatSymbolLock, memory_order_acquire)) {}
    DOCompatSymbolScope **entry = &compatSymbolScopes;
    while (*entry && *entry != scope) entry = &(*entry)->next;
    if (*entry) *entry = scope->next;
    atomic_flag_clear_explicit(&compatSymbolLock, memory_order_release);
}

// 启动入口使用原始内核参数，避免依赖 Foundation、dlopen 和初始化函数。
void dyldhook_init_appcompat(uintptr_t kernelParams)
{
    uintptr_t argc = *(uintptr_t *)(kernelParams + sizeof(void *));
    char **envp = (char **)(kernelParams + 2 * sizeof(void *) + (argc + 1) * sizeof(void *));
    const char *marked = _simple_getenv(envp, DO_COMPAT_EARLY_EXEC);
    if (!marked) return;
    char **apple = envp;
    while (*apple) ++apple;
    ++apple;
    for (; *apple; ++apple) {
        const char prefix[] = "executable_path=";
        if (!strncmp(*apple, prefix, sizeof(prefix) - 1)) {
            compatEnabled = DOCompatEarlyMatches(marked, *apple + sizeof(prefix) - 1) &&
                DOCompatParseRoutes(_simple_getenv(envp, DO_COMPAT_ROUTES_ENV), &compatRoutes);
            return;
        }
    }
}

// 旧 dyld 用选择器节判断只读 ObjC；补全引用种类，仍由系统管理初始化前后的段权限。
bool HOOK(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(
    const MachOFile *image, const char *segment, const char *section)
{
    bool found = ORIG(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(image, segment, section);
    if (found || !compatEnabled || strcmp(segment, "__DATA_CONST") || strcmp(section, "__objc_selrefs"))
        return found;
    return ORIG(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(image, segment, "__objc_classrefs") ||
           ORIG(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(image, segment, "__objc_protorefs") ||
           ORIG(_ZNK5dyld39MachOFile10hasSectionEPKcS2_)(image, segment, "__objc_superrefs");
}

// 对标记进程使用明确的依赖路径，并记住已正常加载的提供库。
const Loader *HOOK(_ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE)(
    Diagnostics *diag, RuntimeState *state, const char *path, const LoadOptions *options)
{
    const Loader *loader = ORIG(_ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE)(
        diag, state, compatEnabled ? DOCompatEarlyLibrary(&compatRoutes, path) : path, options);
    if (compatEnabled && loader) {
        const char *actual = DOCompatLoaderPath(loader);
        for (unsigned i = 0; i < compatRoutes.loadCount; ++i)
            if (actual && !strcmp(actual, compatRoutes.loads[i]))
                atomic_store_explicit(&providers[i], loader, memory_order_relaxed);
    }
    return loader;
}

// 原库优先；按上游 movedProvider 的存在性判断，查询原生扩展及插件的实际导出。
bool HOOK(_ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE)(
    const Loader *loader, Diagnostics *diag, RuntimeState *state, const char *name,
    int mode, ResolvedSymbol *result, LoaderArray *searched)
{
    bool found = ORIG(_ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE)(loader, diag, state, name, mode, result, searched);
    if (found || !compatEnabled || !DOCompatSymbolQuery(&compatRoutes, name, mode)) return found;
    const char *source = DOCompatLoaderPath(loader);
    if (!source) return false;
    DOCompatSymbolScope scope = {.state = state, .result = result};
    if (!enter_symbol_scope(&scope)) return false;
    bool resolved = false;
    // 原生扩展优先，所有候选仍由原解析器查询真实导出。
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (unsigned i = 0; i < compatRoutes.routeCount; ++i) {
            const DOCompatRoute *route = &compatRoutes.routes[i];
            if (route->kind != 'S' || strcmp(source, route->source) ||
                DOCompatLocalPath(compatRoutes.loads[route->provider]) != (pass == 1)) continue;
            const Loader *provider = atomic_load_explicit(&providers[route->provider], memory_order_relaxed);
            // 仅本地聚合库遍历重导出；原生扩展保持浅查询，避免回到原系统库。
            int providerMode = compatRoutes.formatVersion == 2 && pass == 1 ? 0 : 1;
            if (provider && provider != loader &&
                ORIG(_ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE)(provider, diag, state, name, providerMode, result, NULL)) {
                resolved = true;
                goto done;
            }
        }
    }
done:
    leave_symbol_scope(&scope);
    return resolved;
}
#else
// 其他系统构建保留原行为。
void dyldhook_init_appcompat(uintptr_t kernelParams) { (void)kernelParams; }
#endif
