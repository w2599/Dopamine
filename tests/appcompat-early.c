#include <assert.h>
#include <stdio.h>
#include <string.h>
#define IOS 16
#include "../BaseBin/dyldhook/src/appcompat.c"

#define DO_COMPAT_UIKIT "/System/Library/Frameworks/UIKit.framework/UIKit"
#define DO_COMPAT_UIKIT_OVERLAY "/usr/lib/swift/libswiftUIKit.dylib"
#define DO_COMPAT_UIKIT_LOCAL "/usr/lib/AppCompat16/versions/v1/libUIKitCompat16.dylib"
#define DO_COMPAT_TIPKIT "/System/Library/Frameworks/TipKit.framework/TipKit"
#define DO_COMPAT_TIPKIT_LOCAL "/usr/lib/AppCompat16/versions/v1/TipKit.framework/TipKit"
#define DO_COMPAT_OBSERVATION "/usr/lib/swift/libswiftObservation.dylib"
#define DO_COMPAT_OBSERVATION_LOCAL "/usr/lib/AppCompat16/versions/v1/libswiftObservation.dylib"
#define DO_COMPAT_UIKIT_INSERTS DO_COMPAT_UIKIT_OVERLAY ":" DO_COMPAT_UIKIT_LOCAL
#define TEST_RUNTIME "/usr/lib/AppCompat16/versions/v1/appcompat.dylib"
#define TEST_ROUTES "myEncore/2\nI\t" DO_COMPAT_UIKIT_OVERLAY "\nI\t" DO_COMPAT_UIKIT_LOCAL "\nI\t" DO_COMPAT_TIPKIT_LOCAL "\nI\t" DO_COMPAT_OBSERVATION_LOCAL "\nI\t" TEST_RUNTIME "\nL\t" DO_COMPAT_TIPKIT "\t" DO_COMPAT_TIPKIT_LOCAL "\nL\t" DO_COMPAT_OBSERVATION "\t" DO_COMPAT_OBSERVATION_LOCAL "\nS\t" DO_COMPAT_UIKIT "\t" DO_COMPAT_UIKIT_LOCAL "\nS\t" DO_COMPAT_UIKIT "\t" DO_COMPAT_UIKIT_OVERLAY "\n"

#define DO_COMPAT_COLOR_PREFIX "_$s10Foundation15AttributeScopesO5UIKitE0D10AttributesV015ForegroundColorB0O"
#define DO_COMPAT_COLOR_PROTOCOL DO_COMPAT_COLOR_PREFIX "AA19AttributedStringKeyADMc"
#define DO_COMPAT_COLOR_METADATA DO_COMPAT_COLOR_PREFIX "N"
#define DO_COMPAT_COLOR_DESCRIPTOR DO_COMPAT_COLOR_PREFIX "Mn"

struct Loader { const char *path; bool present; };
struct Diagnostics { bool error; };
struct RuntimeState { int unused; };
struct LoadOptions { int sentinel; };
struct ResolvedSymbol { const Loader *provider; };
struct LoaderArray { int unused; };
struct MachOFile { unsigned dataConst; unsigned data; };
static unsigned sectionCalls;
static const char *referenceSections[] = {"__objc_selrefs", "__objc_classrefs", "__objc_protorefs", "__objc_superrefs"};
static struct Loader native = { DO_COMPAT_UIKIT, false };
static struct Loader overlay = { DO_COMPAT_UIKIT_OVERLAY, true };
static struct Loader compatibility = { DO_COMPAT_UIKIT_LOCAL, true };
static struct Loader tip = { DO_COMPAT_TIPKIT_LOCAL, true };
static struct Loader observation = { DO_COMPAT_OBSERVATION_LOCAL, true };
static const char *requested;
static bool compatibilityReexports;
static const LoadOptions *passedOptions;
static unsigned calls;
static const char *overlaySymbol;
static const char *compatibilitySymbol = "_$s5UIKit17UITraitDefinitionMp";

// 用真实节名模拟原始查询，统计额外调用并检查对象未被改写。
bool MACHOMERGER_ORIG__ZNK5dyld39MachOFile10hasSectionEPKcS2_(
    const MachOFile *image, const char *segment, const char *section)
{
    ++sectionCalls;
    unsigned mask = !strcmp(segment, "__DATA_CONST") ? image->dataConst :
                    !strcmp(segment, "__DATA") ? image->data : 0;
    for (unsigned i = 0; i < 4; ++i)
        if (!strcmp(section, referenceSections[i])) return (mask & (1u << i)) != 0;
    return false;
}
#define SECTION MACHOMERGER_HOOK__ZNK5dyld39MachOFile10hasSectionEPKcS2_

// 直接执行生产 Hook，检查全部布局、原结果、相似名称和进程隔离。
static void checkObjCSections(bool enabled)
{
    assert(compatEnabled == enabled);
    for (unsigned constant = 0; constant < 16; ++constant) {
        for (unsigned data = 0; data < 16; ++data) {
            const MachOFile image = {constant, data};
            sectionCalls = 0;
            assert(SECTION(&image, "__DATA_CONST", "__objc_selrefs") ==
                   (enabled ? constant != 0 : (constant & 1) != 0));
            assert(sectionCalls >= 1 && sectionCalls <= 4);
            if (!enabled || (constant & 1)) assert(sectionCalls == 1);
            for (unsigned i = 0; i < 4; ++i) {
                sectionCalls = 0;
                assert(SECTION(&image, "__DATA", referenceSections[i]) == ((data & (1u << i)) != 0));
                assert(sectionCalls == 1);
                if (i) {
                    sectionCalls = 0;
                    assert(SECTION(&image, "__DATA_CONST", referenceSections[i]) == ((constant & (1u << i)) != 0));
                    assert(sectionCalls == 1);
                }
            }
            assert(!SECTION(&image, "__DATA_CONST_EXTRA", "__objc_selrefs"));
            assert(!SECTION(&image, "__DATA_CONST", "__objc_selrefs_extra"));
            assert(!SECTION(&image, "__DATA_CONST", "__objc_imageinfo"));
            assert(image.dataConst == constant && image.data == data);
        }
    }
}

// 模拟启动环境读取，保持真实内核参数的数组布局。
const char *_simple_getenv(char **env, char *key)
{
    size_t length = strlen(key);
    for (; *env; ++env)
        if (!strncmp(*env, key, length) && (*env)[length] == '=') return *env + length + 1;
    return NULL;
}

// 返回模拟库的路径，无须复制真实 Loader 的私有结构。
const char *DOCompatLoaderPath(const Loader *loader) { return loader->path; }

// 记录原始加载器收到的路径和选项。
const Loader *MACHOMERGER_ORIG__ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE(
    Diagnostics *diag, RuntimeState *state, const char *path, const LoadOptions *options)
{
    (void)diag; (void)state;
    requested = path; passedOptions = options;
    if (!strcmp(path, overlay.path)) return &overlay;
    if (!strcmp(path, compatibility.path)) return &compatibility;
    if (!strcmp(path, tip.path)) return &tip;
    if (!strcmp(path, observation.path)) return &observation;
    return &native;
}

// 模拟原有导出查询，保留错误并报告真正选中的提供库。
bool MACHOMERGER_ORIG__ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE(
    const Loader *loader, Diagnostics *diag, RuntimeState *state, const char *name,
    int mode, ResolvedSymbol *result, LoaderArray *searched)
{
    (void)state; (void)mode; (void)searched;
    ++calls;
    if (diag->error || !loader->present) return false;
    if (loader == &overlay) {
        assert(mode == 1);
        if (!overlaySymbol || strcmp(name, overlaySymbol)) return false;
    }
    if (loader == &compatibility && (strcmp(name, compatibilitySymbol) || (compatibilityReexports && mode != 0))) return false;
    result->provider = loader;
    return true;
}
#define GET MACHOMERGER_HOOK__ZN5dyld46Loader9getLoaderER11DiagnosticsRNS_12RuntimeStateEPKcRKNS0_11LoadOptionsE
#define EXPORT MACHOMERGER_HOOK__ZNK5dyld46Loader17hasExportedSymbolER11DiagnosticsRNS_12RuntimeStateEPKcNS0_18ExportedSymbolModeEPNS0_14ResolvedSymbolEPN5dyld35ArrayIPKS0_EE

// 构造 argc、argv、envp、apple，直接运行生产代码的启动参数检查。
static void start(const char *mark, const char *actual)
{
    uintptr_t args[] = {0, 1, (uintptr_t)"GitHub", 0, (uintptr_t)(DO_COMPAT_ROUTES_ENV "=" TEST_ROUTES), (uintptr_t)mark, 0, (uintptr_t)actual, 0};
    if (!mark) { args[5] = 0; args[6] = (uintptr_t)actual; args[7] = 0; }
    compatEnabled = false;
    for (unsigned i = 0; i < DO_COMPAT_MAX_LOADS; ++i) atomic_store(&providers[i], NULL);
    dyldhook_init_appcompat((uintptr_t)args);
}

// 损坏、越界和混合版本配置不进入 dyld 的兼容路径。
static void checkProtocol(void)
{
    DOCompatRoutes plan;
    assert(DOCompatParseRoutes(TEST_ROUTES, &plan));
    assert(plan.loadCount == 5 && plan.routeCount == 4);
    assert(!DOCompatParseRoutes(NULL, &plan));
    assert(!DOCompatParseRoutes("myEncore/3\n", &plan));
    assert(plan.formatVersion == 2);
    assert(!DOCompatParseRoutes("myEncore/1\nI\t/usr/lib/AppCompat16/versions/v1/appcompat.dylib", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t/usr/lib/AppCompat16/versions/v1/../appcompat.dylib\n", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t/tmp/appcompat.dylib\n", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t" TEST_RUNTIME "\nI\t" TEST_RUNTIME "\n", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t" TEST_RUNTIME "\nI\t/usr/lib/AppCompat16/versions/v2/extra.dylib\n", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t" TEST_RUNTIME "\nS\t" DO_COMPAT_UIKIT "\t/unloaded/provider\n", &plan));
    assert(!DOCompatParseRoutes("myEncore/1\nI\t" DO_COMPAT_UIKIT_LOCAL "\nS\t" DO_COMPAT_UIKIT "\t" DO_COMPAT_UIKIT_LOCAL "\n", &plan));
    // 新模块清单可超过旧版 32 条；超过新上限时仍应拒绝整份配置。
    char many[DO_COMPAT_MAX_TEXT];
    size_t used = (size_t)snprintf(many, sizeof(many), "myEncore/2\nI\t" TEST_RUNTIME "\n");
    for (unsigned i = 0; i < DO_COMPAT_MAX_ROUTES; ++i)
        used += (size_t)snprintf(many + used, sizeof(many) - used,
            "S\t/System/Library/Frameworks/Fixture%u.framework/Fixture%u\t" TEST_RUNTIME "\n", i, i);
    assert(DOCompatParseRoutes(many, &plan) && plan.routeCount == DO_COMPAT_MAX_ROUTES);
    snprintf(many + used, sizeof(many) - used,
        "S\t/System/Library/Frameworks/Extra.framework/Extra\t" TEST_RUNTIME "\n");
    assert(!DOCompatParseRoutes(many, &plan));
    char tooLong[DO_COMPAT_MAX_TEXT + 1]; memset(tooLong, 'X', sizeof(tooLong)); tooLong[sizeof(tooLong)-1] = 0;
    assert(!DOCompatParseRoutes(tooLong, &plan));
    assert(!DOCompatRoutePath("/a//b") && !DOCompatRoutePath("/a/./b") && !DOCompatRoutePath("/a:b"));
    assert(DOCompatSystemPath("/usr/lib/libSystem.B.dylib"));
    assert(DOCompatSystemPath("/usr/lib/libc++.1.dylib"));
    assert(DOCompatSystemPath("/usr/lib/libc++abi.dylib"));
    assert(DOCompatSystemPath("/usr/lib/system/libsystem_malloc.dylib"));
    assert(DOCompatSystemPath("/usr/lib/PluginSelectedRuntime.dylib"));
    assert(!DOCompatSystemPath("/usr/lib/../tmp/PluginSelectedRuntime.dylib"));
    assert(!DOCompatSystemPath("/usr/lib/dyld"));
    assert(!DOCompatSystemPath("/usr/libexec/PluginSelectedRuntime.dylib"));
    assert(!DOCompatSystemPath("/tmp/PluginSelectedRuntime.dylib"));
    const char *pluginSource = "myEncore/2\nI\t" TEST_RUNTIME
        "\nL\t/usr/lib/PluginSelectedRuntime.dylib\t" TEST_RUNTIME "\n";
    assert(DOCompatParseRoutes(pluginSource, &plan));
    assert(!strcmp(DOCompatEarlyLibrary(&plan, "/usr/lib/PluginSelectedRuntime.dylib"), TEST_RUNTIME));
    assert(!strcmp(DOCompatEarlyLibrary(&plan, "/usr/lib/UnlistedRuntime.dylib"), "/usr/lib/UnlistedRuntime.dylib"));
    assert(DOCompatNativeOverlay(DO_COMPAT_UIKIT_OVERLAY));
    assert(!DOCompatNativeOverlay("/usr/lib/swift/libswiftUI/extra.dylib"));
}

// 验证主流程与未标记、子进程、非目标库、非目标符号和加载失败边界。
int main(void)
{
    checkProtocol();
    const char *mark = DO_COMPAT_EARLY_EXEC "=/private/var/containers/Bundle/Application/12345678-1234-1234-1234-123456789abc/GitHub.app/GitHub";
    const char *actual = "executable_path=/var/containers/Bundle/Application/12345678-1234-1234-1234-123456789abc/GitHub.app/GitHub";
    Diagnostics diag = {false}; RuntimeState state = {0}; LoadOptions options = {42};
    ResolvedSymbol result = {0};
    const char *symbols[] = { DO_COMPAT_COLOR_PROTOCOL, DO_COMPAT_COLOR_METADATA, DO_COMPAT_COLOR_DESCRIPTOR };
    const size_t symbolCount = sizeof(symbols) / sizeof(symbols[0]);
    start(NULL, actual);
    assert(!compatEnabled);
    checkObjCSections(false);
    GET(&diag, &state, DO_COMPAT_TIPKIT, &options);
    assert(!strcmp(requested, DO_COMPAT_TIPKIT));
    assert(!EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    start(mark, "executable_path=/usr/bin/child"); assert(!compatEnabled);
    checkObjCSections(false);
    start(mark, NULL); assert(!compatEnabled);
    // 宿主和通知服务即使来自同一安装包也不能互相继承早期配置。
    const char *serviceMark = DO_COMPAT_EARLY_EXEC "=/private/var/containers/Bundle/Application/12345678-1234-1234-1234-123456789abc/GitHub.app/PlugIns/Alert.appex/Service";
    const char *servicePath = "executable_path=/var/containers/Bundle/Application/12345678-1234-1234-1234-123456789abc/GitHub.app/PlugIns/Alert.appex/Service";
    start(mark, servicePath); assert(!compatEnabled);
    start(serviceMark, actual); assert(!compatEnabled);
    start(serviceMark, servicePath); assert(compatEnabled);
    start(mark, actual); assert(compatEnabled);
    checkObjCSections(true);
    assert(!EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    assert(GET(&diag, &state, DO_COMPAT_TIPKIT, &options) == &tip);
    assert(passedOptions == &options);
    assert(GET(&diag, &state, DO_COMPAT_OBSERVATION, &options) == &observation);
    GET(&diag, &state, DO_COMPAT_UIKIT_OVERLAY, &options);
    for (size_t i = 0; i < symbolCount; ++i) {
        calls = 0;
        overlaySymbol = symbols[i];
        assert(EXPORT(&native, &diag, &state, symbols[i], 0, &result, NULL));
        assert(calls == 2 && result.provider == &overlay);
    }
    native.present = true; calls = 0;
    assert(EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    assert(calls == 1 && result.provider == &native);
    native.present = false;
    overlaySymbol = DO_COMPAT_COLOR_DESCRIPTOR;
    assert(EXPORT(&native, &diag, &state, DO_COMPAT_COLOR_DESCRIPTOR, 0, &result, NULL));
    assert(!EXPORT(&native, &diag, &state, DO_COMPAT_COLOR_DESCRIPTOR "X", 0, &result, NULL));
    assert(!EXPORT(&native, &diag, &state, "_$s5UIKit17UITraitDefinitionMp", 0, &result, NULL));
    assert(!EXPORT(&native, &diag, &state, "_$sOtherUIKit", 0, &result, NULL));
    assert(!EXPORT(&native, &diag, &state, "_objc_Class", 0, &result, NULL));
    char novelSymbol[64];
    for (unsigned i = 0; i < 16; ++i) {
        snprintf(novelSymbol, sizeof(novelSymbol), "_$sUnlistedUIKitFixture%u", i);
        overlaySymbol = novelSymbol;
        assert(EXPORT(&native, &diag, &state, novelSymbol, 0, &result, NULL));
        assert(result.provider == &overlay);
    }
    const char *nativeSymbols[] = {"_objc_Class", "_OBJC_CLASS_$_CompatibilityFixture", "_CompatibilityCFunction", "_CompatibilityData"};
    for (unsigned i = 0; i < sizeof(nativeSymbols) / sizeof(nativeSymbols[0]); ++i) {
        overlaySymbol = nativeSymbols[i];
        assert(EXPORT(&native, &diag, &state, overlaySymbol, 0, &result, NULL));
        assert(result.provider == &overlay);
        compatRoutes.formatVersion = 1;
        assert(!EXPORT(&native, &diag, &state, overlaySymbol, 0, &result, NULL));
        compatRoutes.formatVersion = 2;
    }
    overlaySymbol = symbols[0];
    for (int mode = 1; mode <= 3; ++mode) {
        calls = 0;
        assert(!EXPORT(&native, &diag, &state, symbols[0], mode, &result, NULL));
        assert(calls == 1);
    }
    native.path = "/System/Library/Frameworks/Foundation.framework/Foundation";
    assert(!EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    native.path = DO_COMPAT_UIKIT;
    overlay.present = false;
    assert(!EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    overlay.present = true; diag.error = true;
    assert(!EXPORT(&native, &diag, &state, symbols[0], 0, &result, NULL));
    assert(diag.error);
    diag.error = false;
    GET(&diag, &state, DO_COMPAT_UIKIT_LOCAL, &options);
    assert(EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    assert(result.provider == &compatibility);
    overlaySymbol = compatibilitySymbol;
    assert(EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    assert(result.provider == &overlay);
    native.present = true;
    assert(EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    assert(result.provider == &native);
    native.present = false; overlay.present = false; compatibility.present = false;
    assert(!EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    compatibility.present = true;
    compatibilityReexports = true;
    assert(EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    compatRoutes.formatVersion = 1;
    assert(!EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    compatRoutes.formatVersion = 2;
    compatibilityReexports = false;
    assert(!EXPORT(&native, &diag, &state, "_$sUnavailableTrait", 0, &result, NULL));
    start(NULL, actual);
    checkObjCSections(false);
    GET(&diag, &state, DO_COMPAT_UIKIT_LOCAL, &options);
    assert(!EXPORT(&native, &diag, &state, compatibilitySymbol, 0, &result, NULL));
    assert(!strcmp(DOCompatOriginalInserts(DO_COMPAT_UIKIT_INSERTS ":/a:/b", DO_COMPAT_UIKIT_INSERTS), "/a:/b"));
    assert(!strcmp(DOCompatOriginalInserts(DO_COMPAT_UIKIT_INSERTS, DO_COMPAT_UIKIT_INSERTS), ""));
    assert(!strcmp(DOCompatOriginalInserts(DO_COMPAT_UIKIT_INSERTS "Other", DO_COMPAT_UIKIT_INSERTS), DO_COMPAT_UIKIT_INSERTS "Other"));
    assert(!strcmp(DOCompatOriginalInserts(DO_COMPAT_UIKIT_OVERLAY, DO_COMPAT_UIKIT_INSERTS), DO_COMPAT_UIKIT_OVERLAY));
    assert(!strcmp(DOCompatOriginalInserts("/a:/b", DO_COMPAT_UIKIT_INSERTS), "/a:/b"));
    assert(!strcmp(DOCompatOriginalInserts(DO_COMPAT_UIKIT_INSERTS ":" DO_COMPAT_UIKIT_INSERTS, DO_COMPAT_UIKIT_INSERTS), DO_COMPAT_UIKIT_INSERTS));
    assert(DOCompatOriginalInserts(NULL, DO_COMPAT_UIKIT_INSERTS) == NULL);
    assert(DOCompatEarlyLibrary(&compatRoutes, NULL) == NULL);
    assert(!strcmp(DOCompatEarlyLibrary(&compatRoutes, "/System/Library/Frameworks/TipKit.framework/Other"), "/System/Library/Frameworks/TipKit.framework/Other"));
    puts("PASS early scope, ObjC section classification, exact paths and symbols, native priority, missing provider, error and environment preservation");
}
