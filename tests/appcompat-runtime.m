// 在独立 macOS 进程检查实际 XPC 读取和 Objective-C 运行时，不需要越狱环境。
#import <Foundation/Foundation.h>
#import <objc/message.h>
#include "Marker.h"
#include "SwiftLaunch.h"
#include "_configuration.h"
#include <assert.h>
#include <unistd.h>

// 使用启动流程中的真实配置读取函数验证标记的增删。
static void checkConfig(NSString *path)
{
    NSDictionary *entries = @{@"org.example.A":@"runtime", @"org.example.B":@"123",
                              @"org.example.Bad":@YES, @"org.example.C":@"234", @"org.example.D":@"234"};
    assert([entries writeToFile:path atomically:YES]);
    xpc_object_t dict = zqbb_read_dictionary(path.fileSystemRepresentation);
    assert(dict);
    assert(DOCompatRegistered(dict, "org.example.A"));
    assert(DOCompatRegistered(dict, "org.example.B"));
    assert(!DOCompatRegistered(dict, "org.example.Bad"));
    assert(!DOCompatRegistered(dict, "org.example.C"));
    assert(!DOCompatRegistered(dict, "org.example.A.Widget"));
    assert(!DOCompatRegistered(dict, "org.example.a"));
    xpc_release(dict);
    assert([@{} writeToFile:path atomically:YES]);
    dict = zqbb_read_dictionary(path.fileSystemRepresentation);
    assert(dict && !DOCompatRegistered(dict, "org.example.A"));
    xpc_release(dict);
    assert(unlink(path.fileSystemRepresentation) == 0);
    assert(!DOCompatRegistered(zqbb_read_dictionary(path.fileSystemRepresentation), "org.example.A"));
}

// 以主程序的 Info.plist 和当前标记文件共同决定是否启用兼容库。
static void checkLaunch(NSString *path)
{
    const char *exe = "/private/var/containers/Bundle/Application/12345678-1234-1234-1234-1234567890AB/Test.app/Test";
    assert(DOCompatCanonicalMain(exe, exe));
    assert(DOCompatCanonicalMain(exe + strlen("/private"), exe));
    assert(!DOCompatCanonicalMain("/tmp/Test", exe));
    assert(!DOCompatCanonicalMain(NULL, exe));
    assert(!DOCompatCanonicalMain(exe, NULL));
    assert(!DOCompatCanonicalMain(exe, [@(exe) stringByAppendingString:@"2"].UTF8String));
    DOCompatSelection selection;
    assert(!DOCompatMarkedExecutable(path.fileSystemRepresentation, path.fileSystemRepresentation, NULL, &selection));
    assert(!DOCompatMarkedExecutable(exe, NULL, NULL, &selection));
    NSDictionary *input = @{@"CFBundleIdentifier":@"org.example.A", @"CFBundleExecutable":@"Test",
                            @"CFBundlePackageType":@"APPL", @"CFBundleVersion":@"42"};
    assert([input writeToFile:path atomically:YES]);
    xpc_object_t info = DOCompatSnapshot(path.fileSystemRepresentation);
    assert(info);
    NSString *catalog = [@"a" stringByPaddingToLength:64 withString:@"a" startingAtIndex:0];
    NSDictionary *entry = @{@"path":@(exe), @"build":@"42", @"catalog":catalog, @"providers":@[@"libUIKitCompat16.dylib"]};
    assert([@{@"org.example.A":entry} writeToFile:path atomically:YES]);
    xpc_object_t plans = DOCompatSnapshot(path.fileSystemRepresentation);
    for (NSDictionary *record in @[@{@"org.example.A":@"123"}, @{@"org.example.A":@"runtime"},
                                     @{@"org.example.B":@"123"}, @{@"org.example.A.widget":@"123"},
                                     @{@"org.example.A":@"123", @"org.example.B":@"123"}, @{}]) {
        assert([record writeToFile:path atomically:YES]);
        xpc_object_t entries = DOCompatSnapshot(path.fileSystemRepresentation);
        bool expected = record.count == 1 && record[@"org.example.A"] != nil;
        assert(DOCompatMarkedMain(exe, info, entries) == expected);
        assert(DOCompatSelect(exe, info, entries, plans, &selection) == expected);
        assert(!DOCompatSelect(exe, info, entries, NULL, &selection));
        if (expected) {
            for (NSDictionary *invalid in @[@{@"build":@"43"}, @{@"path":@"old"}, @{@"catalog":@"old"},
                    @{@"providers":@[]}, @{@"providers":@[@"../file"]}, @{@"providers":@[@1]},
                    @{@"providers":@[@"a",@"a"]}, @{@"providers":@[@"appcompat.dylib"]}]) {
                NSMutableDictionary *bad = entry.mutableCopy;
                [bad addEntriesFromDictionary:invalid];
                assert([@{@"org.example.A":bad} writeToFile:path atomically:YES]);
                xpc_object_t stale = DOCompatSnapshot(path.fileSystemRepresentation);
                assert(!DOCompatSelect(exe, info, entries, stale, &selection));
                xpc_release(stale);
            }
        }
        assert(!DOCompatMarkedMain("/Applications/Test.app/Test", info, entries));
        assert(!DOCompatMarkedMain([@(exe) stringByAppendingString:@"2"].UTF8String, info, entries));
        xpc_release(entries);
    }
    xpc_release(plans);
    xpc_release(info);
    assert([@"corrupt" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(!DOCompatSnapshot(path.fileSystemRepresentation));
    assert(!unlink(path.fileSystemRepresentation));
}

// 用二进制 plist 构造与启动时相同的 XPC 字典。
static xpc_object_t snapshot(NSDictionary *dict)
{
    NSData *bytes = [NSPropertyListSerialization dataWithPropertyList:dict format:NSPropertyListBinaryFormat_v1_0
                                                              options:0 error:nil];
    xpc_object_t object = xpc_create_from_plist(bytes.bytes, bytes.length);
    assert(object);
    return object;
}

// 通知服务只能取已标记宿主下的同一版本记录，主程序、同名扩展和其他扩展类型互不借用。
static void checkNotification(void)
{
    NSString *app = @"/private/var/containers/Bundle/Application/12345678-1234-1234-1234-1234567890AB/Mail.app";
    NSString *main = [app stringByAppendingString:@"/Mail"];
    NSString *path = [app stringByAppendingString:@"/PlugIns/Alert.appex/Service"];
    NSString *hostID = @"org.example.Mail", *serviceID = @"org.example.Mail.Alert";
    NSString *catalog = [@"a" stringByPaddingToLength:64 withString:@"a" startingAtIndex:0];
    NSDictionary *host = @{@"CFBundleIdentifier":hostID, @"CFBundleVersion":@"42",
                           @"CFBundleExecutable":@"Mail", @"CFBundlePackageType":@"APPL"};
    NSDictionary *info = @{@"CFBundleIdentifier":serviceID, @"CFBundleVersion":@"17",
                           @"CFBundleExecutable":@"Service", @"CFBundlePackageType":@"XPC!",
                           @"NSExtension":@{@"NSExtensionPointIdentifier":@"com.apple.usernotifications.service"}};
    NSDictionary *parent = @{@"path":main, @"build":@"42", @"catalog":catalog, @"system":@"17", @"providers":@[]};
    NSDictionary *entry = @{@"path":path, @"build":@"17", @"catalog":catalog, @"system":@"17", @"providers":@[@"Service.dylib"]};
    BOOL (^select)(NSString *,NSDictionary *,NSDictionary *,NSDictionary *,NSDictionary *,NSDictionary *) =
        ^BOOL(NSString *exe, NSDictionary *appInfo, NSDictionary *plugin, NSDictionary *markers,
              NSDictionary *record, NSDictionary *children) {
            NSMutableDictionary *plan = record.mutableCopy;
            if (children) plan[@"notificationServices"] = children;
            xpc_object_t a = snapshot(appInfo), b = snapshot(plugin), c = snapshot(markers);
            xpc_object_t d = snapshot(@{hostID:plan});
            DOCompatSelection result;
            bool ok = DOCompatSelectNotification(exe.UTF8String, a, b, c, d, &result);
            if (ok) assert(result.count == 1 && !strcmp(result.names[0], "Service.dylib"));
            assert(!DOCompatSelect(exe.UTF8String, b, c, d, &result));
            xpc_release(a); xpc_release(b); xpc_release(c); xpc_release(d);
            [plan release];
            return ok;
        };
    NSDictionary *marked = @{hostID:@"runtime"}, *children = @{serviceID:entry};
    assert(select(path, host, info, marked, parent, children));
    assert(select(path, host, info, @{hostID:@"123"}, parent, children));
    assert(!select(path, host, info, marked, parent, nil));
    assert(!select(path, host, info, marked, parent, @{@"org.example.Other.Alert":entry}));
    assert(!select(main, host, info, marked, parent, children));
    assert(!select([app stringByAppendingString:@"/PlugIns/Other.appex/Service"], host, info, marked, parent, children));
    assert(!select(path, host, info, @{serviceID:@"runtime"}, parent, children));
    assert(!select(path, host, info, (@{hostID:@"123",@"org.other.App":@"123"}), parent, children));
    for (NSDictionary *update in @[@{@"CFBundleVersion":@"43"}, @{@"CFBundleExecutable":@"../Mail"},
                                   @{@"CFBundlePackageType":@"XPC!"}, @{@"CFBundleIdentifier":@"org.other.Mail"}]) {
        NSMutableDictionary *changed = [NSMutableDictionary dictionaryWithDictionary:host];
        [changed addEntriesFromDictionary:update];
        assert(!select(path, changed, info, marked, parent, children));
    }
    for (NSDictionary *update in @[@{@"CFBundleVersion":@"18"}, @{@"CFBundleExecutable":@"Other"},
                                   @{@"CFBundlePackageType":@"APPL"}, @{@"NSExtension":@"bad"},
                                   @{@"NSExtension":@{@"NSExtensionPointIdentifier":@"com.apple.usernotifications.content-extension"}},
                                   @{@"NSExtension":@{@"NSExtensionPointIdentifier":@"com.apple.widgetkit-extension"}}]) {
        NSMutableDictionary *changed = [NSMutableDictionary dictionaryWithDictionary:info];
        [changed addEntriesFromDictionary:update];
        assert(!select(path, host, changed, marked, parent, children));
    }
    NSMutableDictionary *sibling = [NSMutableDictionary dictionaryWithDictionary:info];
    sibling[@"CFBundleIdentifier"] = @"org.example.Mail2.Alert";
    assert(!select(path, host, sibling, marked, parent, @{sibling[@"CFBundleIdentifier"]:entry}));
    for (NSDictionary *update in @[@{@"path":main}, @{@"system":@"16"}, @{@"build":@"16"}, @{@"providers":@[]},
                                   @{@"catalog":[catalog stringByReplacingOccurrencesOfString:@"a" withString:@"b"]},
                                   @{@"providers":@[@"../file"]}]) {
        NSMutableDictionary *changed = [NSMutableDictionary dictionaryWithDictionary:entry];
        [changed addEntriesFromDictionary:update];
        assert(!select(path, host, info, marked, parent, @{serviceID:changed}));
    }
    NSMutableDictionary *different = [NSMutableDictionary dictionaryWithDictionary:parent];
    different[@"providers"] = @[@"Main.dylib"];
    assert(select(path, host, info, marked, different, children));
    different[@"path"] = [main stringByAppendingString:@"Old"];
    assert(!select(path, host, info, marked, different, children));
    puts("PASS: notification service identity, host marker, isolated providers, missing and stale records");
}

// 测试中只认可一个原生扩展，其他依赖视为系统缺失。
static bool nativeAvailable(const char *path)
{
    return !strcmp(path, "/usr/lib/swift/libswiftUIKit.dylib");
}

// 模拟 iOS 17 已有部分框架，同一个提供库仍要补齐其余依赖和符号。
static bool native17(const char *path)
{
    return nativeAvailable(path) || !strcmp(path, "/System/Library/Frameworks/TipKit.framework/TipKit");
}

// 读 active 后验证不可变版本；原子更新必须保持旧版本可供已启动进程使用。
static void checkDirectory(NSString *path)
{
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *release = [path stringByAppendingPathComponent:@"versions/v1"];
    NSString *framework = [release stringByAppendingPathComponent:@"TipKit.framework"];
    assert([fm createDirectoryAtPath:framework withIntermediateDirectories:YES attributes:nil error:nil]);
    NSData *data = [@"test" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *file in @[@"appcompat.dylib", @"libUIKitCompat16.dylib", @"libswiftObservation.dylib", @"TipKit.framework/TipKit"])
        assert([data writeToFile:[release stringByAppendingPathComponent:file] atomically:YES]);
    NSString *active = [path stringByAppendingPathComponent:@"active"];
    NSString *text = @"myEncore/1\nI\t/usr/lib/swift/libswiftUIKit.dylib\nI\t/usr/lib/AppCompat16/versions/v1/appcompat.dylib\nI\t/usr/lib/AppCompat16/versions/v1/libUIKitCompat16.dylib\nS\t/System/Library/Frameworks/UIKit.framework/UIKit\t/usr/lib/swift/libswiftUIKit.dylib\nS\t/System/Library/Frameworks/UIKit.framework/UIKit\t/usr/lib/AppCompat16/versions/v1/libUIKitCompat16.dylib\n";
    DOCompatSelection selection = {.count=1, .names={"libUIKitCompat16.dylib"}};
    memset(selection.catalog, 'a', 64);
    text = [NSString stringWithFormat:@"myEncore/3\t%s\n%@", selection.catalog,
            [text stringByReplacingOccurrencesOfString:@"myEncore/1" withString:@"myEncore/2"]];
    DOCompatPlan plan;
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert([text writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(DOCompatSameDirectory(path.fileSystemRepresentation, path.fileSystemRepresentation));
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert(plan.routes.loadCount == 2 && !strstr(plan.text, "libswiftUIKit.dylib"));
    NSString *tip = @"/System/Library/Frameworks/TipKit.framework/TipKit";
    NSString *market = @"/System/Library/Frameworks/MarketplaceKit.framework/MarketplaceKit";
    NSString *provider = @"/usr/lib/AppCompat16/versions/v1/libUIKitCompat16.dylib";
    NSString *mixed = [text stringByAppendingFormat:@"L\t%@\t%@\nL\t%@\t%@\n", tip, provider, market, provider];
    assert([mixed writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert(plan.routes.routeCount == 3 && !strcmp(DOCompatEarlyLibrary(&plan.routes, tip.UTF8String), provider.UTF8String));
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), native17, &selection, &plan));
    assert(plan.routes.routeCount == 2 && !strstr(plan.text, tip.UTF8String));
    assert(!strcmp(DOCompatEarlyLibrary(&plan.routes, tip.UTF8String), tip.UTF8String));
    assert(!strcmp(DOCompatEarlyLibrary(&plan.routes, market.UTF8String), provider.UTF8String));
    assert(strstr(plan.text, "S\t/System/Library/Frameworks/UIKit.framework/UIKit\t"));
    // 如果清单还指向已被系统完全取代的库，不能将它随其他提供库一同加载。
    NSString *stale = [text stringByReplacingOccurrencesOfString:
        [NSString stringWithFormat:@"S\t/System/Library/Frameworks/UIKit.framework/UIKit\t%@\n", provider]
        withString:[NSString stringWithFormat:@"L\t%@\t%@\n", tip, provider]];
    assert([stale writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    DOCompatSelection combined = selection;
    combined.count = 2;
    strlcpy(combined.names[1], "libswiftUIKit.dylib", sizeof(combined.names[1]));
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &combined, &plan));
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), native17, &combined, &plan));
    assert([text writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    DOCompatSelection other = selection;
    strlcpy(other.names[0], "libswiftUIKit.dylib", sizeof(other.names[0]));
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &other, &plan));
    assert(plan.routes.loadCount == 2 && !strstr(plan.text, "libUIKitCompat16.dylib"));
    other.catalog[0] = 'b';
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &other, &plan));
    other = selection;
    strlcpy(other.names[0], "unknown.dylib", sizeof(other.names[0]));
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &other, &plan));
    NSString *paused = [path stringByAppendingPathComponent:@"paused"];
    assert([data writeToFile:paused atomically:YES]);
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert(!unlink(paused.fileSystemRepresentation));
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid()+1, nativeAvailable, &selection, &plan));
    NSString *lib = [release stringByAppendingPathComponent:@"libUIKitCompat16.dylib"];
    assert(!chmod(lib.fileSystemRepresentation, 0666));
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert(!chmod(lib.fileSystemRepresentation, 0644));
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    NSString *newRelease = [path stringByAppendingPathComponent:@"versions/v2"];
    assert([fm copyItemAtPath:release toPath:newRelease error:nil]);
    NSString *next = [text stringByReplacingOccurrencesOfString:@"/v1/" withString:@"/v2/"];
    assert([next writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert(strstr(plan.routes.loads[1], "/v2/"));
    assert(!access(lib.fileSystemRepresentation, R_OK));
    assert([@"myEncore/2\n" writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert([text writeToFile:active atomically:YES encoding:NSUTF8StringEncoding error:nil]);
    assert(!unlink(lib.fileSystemRepresentation) && !symlink("appcompat.dylib", lib.fileSystemRepresentation));
    assert(!DOCompatReadPlan(path.fileSystemRepresentation, getuid(), nativeAvailable, &selection, &plan));
    assert([fm removeItemAtPath:path error:nil]);
}

// 使用脚本提供的临时目录运行，避免接触用户配置。
int main(int argc, const char **argv)
{
    @autoreleasepool {
        assert(argc == 2);
        checkConfig(@(argv[1]));
        checkLaunch(@(argv[1]));
        checkNotification();
        checkDirectory(@(argv[1]));
        puts("PASS: launch metadata, opt-in isolation, removal, immutable versions, atomic switch and directory constraints");
    }
    return 0;
}
