#include "common.h"
#include "_zqbb.h"
#include <errno.h>
#include <limits.h>
#include "../roothider.h"
#include <xpc/xpc.h>
#include <xpc_private.h>
#include <mach-o/dyld.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sandbox.h>
#include <paths.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include "envbuf.h"
#include "../../../appcompat/SwiftLaunch.h"
#include "../../../appcompat/EarlyBinding.h"
#include "private.h"
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/jbserver_domains.h>
#include <libjailbreak/util.h>
#include <libjailbreak/jbroot.h>
#include <libjailbreak/hookd.h>
#include <libroothider/_configuration.h>
#include <libkern/OSCacheControl.h>

bool string_has_prefix(const char *str, const char* prefix)
{
	if (!str || !prefix) {
		return false;
	}

	size_t str_len = strlen(str);
	size_t prefix_len = strlen(prefix);

	if (str_len < prefix_len) {
		return false;
	}

	return !strncmp(str, prefix, prefix_len);
}

bool string_has_suffix(const char* str, const char* suffix)
{
	if (!str || !suffix) {
		return false;
	}

	size_t str_len = strlen(str);
	size_t suffix_len = strlen(suffix);

	if (str_len < suffix_len) {
		return false;
	}

	return !strcmp(str + str_len - suffix_len, suffix);
}

// 独立保存分段状态，允许回调重入并保留调用方的 strtok 状态。
void string_enumerate_components(const char *string, const char *separator, void (^enumBlock)(const char *pathString, bool *stop))
{
	char *stringCopy = strdup(string);
	if (!stringCopy) return;
	char *state = NULL;
	char *curString = strtok_r(stringCopy, separator, &state);
	while (curString != NULL) {
		bool stop = false;
		enumBlock(curString, &stop);
		if (stop) break;
		curString = strtok_r(NULL, separator, &state);
	}
	free(stringCopy);
}

// 独立持有配置值，避免并发刷新时释放正在遍历的黑名单。
static XPC_RETURNS_RETAINED xpc_object_t jbuserconfig_copy_value(const char *key)
{
	xpc_object_t config = zqbb_read_dictionary(JBROOT_PATH("/basebin/config.plist"));
	if (!config) return NULL;
	xpc_object_t value = xpc_dictionary_get_value(config, key);
	if (value) xpc_retain(value);
	xpc_release(config);
	return value;
}

// 根据黑名单和注入白名单确定进程启动策略。
static kSpawnConfig spawn_config_for_executable(const char* path, char *const argv[restrict])
{
	// Blacklist to ensure general system stability
	// I don't like this but for some processes it seems neccessary
	const char *processBlacklist[] = {
		"/System/Library/Frameworks/GSS.framework/Helpers/GSSCred",
		"/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd",
		"/System/Library/PrivateFrameworks/IDSBlastDoorSupport.framework/XPCServices/IDSBlastDoorService.xpc/IDSBlastDoorService",
		"/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService",
	};
	size_t blacklistCount = sizeof(processBlacklist) / sizeof(processBlacklist[0]);
	for (size_t i = 0; i < blacklistCount; i++)
	{
		if (!strcmp(processBlacklist[i], path)) return 0;
	}

	xpc_object_t userBlacklist = jbuserconfig_copy_value("ProcessBlacklist");
	if (userBlacklist && xpc_get_type(userBlacklist) == XPC_TYPE_ARRAY) {
		size_t userBlacklistCount = xpc_array_get_count(userBlacklist);
		for (size_t i = 0; i < userBlacklistCount; i++) {
			const char *blacklistedPath = xpc_array_get_string(userBlacklist, i);
			if (blacklistedPath && !strcmp(blacklistedPath, path)) {
				xpc_release(userBlacklist);
				return kSpawnConfigTrust;
			}
		}
	}
	if (userBlacklist) xpc_release(userBlacklist);

    // 白名单文件存在时，仅允许匹配的进程注入。
    const char *injectPath = JBROOT_PATH("/var/mobile/Library/RootHide/cn.zqbb.inject.plist");
    if (access(injectPath, F_OK) == 0) {
        const char *exec = strrchr(path, '/');
        if ((!exec || !zqbb_wantInject(exec + 1, injectPath)) && !zqbb_isWhiteList(path))
            return 0;
    }
	return (kSpawnConfigInject | kSpawnConfigTrust);
}

kSpawnConfig roothide_spawn_config_for_executable(const char* path, char *const argv[restrict])
{
	return spawn_config_for_executable(path, argv);
}

// 查询系统实际提供的库，保留原生依赖。
static bool compat_native_library_available(const char *path)
{
    return _dyld_shared_cache_contains_path(path) || !access(path, F_OK);
}

// 已标记应用和它的通知服务各自核对启动依赖。
static bool use_swift16_early_binding(const char *path, const char **env, DOCompatPlan **output)
{
	if (!DOCompatRuntimeSupported()) return false;
	if (getpid() != 1 || (!string_has_prefix(path, "/private/var/containers/Bundle/Application/") &&
	    !string_has_prefix(path, "/var/containers/Bundle/Application/"))) return false;
	if (envbuf_getenv(env, DO_COMPAT_EARLY_EXEC)) return false;
	const char *disabled = envbuf_getenv(env, "DISABLE_TWEAKS");
	if (disabled && !strcmp(disabled, "1")) return false;
	const char *targetsPath = JBROOT_PATH(DO_COMPAT_TARGETS);
	if (!targetsPath || access(targetsPath, R_OK) || access(JBROOT_PATH(DO_COMPAT_PACKAGE), F_OK) ||
	    !access(JBROOT_PATH("/basebin/.safe_mode"), F_OK)) return false;

	DOCompatSelection selection;
	if (!DOCompatMarkedExecutable(path, targetsPath, JBROOT_PATH(DO_COMPAT_PLANS), &selection)) return false;

	const char *directory = JBROOT_PATH(DO_SWIFT16_DIR);
	if (!directory || !DOCompatSameDirectory(directory, DO_SWIFT16_VISIBLE)) return false;
	*output = calloc(1, sizeof(**output));
	return *output && DOCompatReadPlan(directory, 0, compat_native_library_available, &selection, *output);
}

// 1. Ensure the binary about to be spawned and all of it's dependencies are trust cached
// 2. Insert "DYLD_INSERT_LIBRARIES=/usr/lib/systemhook.dylib" into all binaries spawned
// 3. Increase Jetsam limit to more sane value (Multipler defined as JETSAM_MULTIPLIER)
// 4. Fix spawning as root via persona entitlement on iOS 17.6+

// 统一处理启动环境和权限，仅在成功取得子进程后修复 persona。
static int spawn_exec_hook_common(bool isExec,
						   const char *path,
						   char *const argv[restrict],
						   char *const envp[restrict],
		struct _posix_spawn_args_desc *desc,
								 int (*trust_binary)(const char *path),
								double jetsamMultiplier,
								 int (^orig)(pid_t *pid, char *const envp[restrict]))
{
	if (!path) {
		return orig(NULL, envp);
	}

	bool personaFixNeedsResume = true;
	int personaFixUid = -1;
	int personaFixGid = -1;
	struct _posix_spawn_persona_info *modifiedPersona = NULL;
	short personaOriginalFlags = 0;
	posix_spawnattr_t attr = NULL;
	if (desc) attr = desc->attrp;

	// We need to track every modification we make to attr and revert them before returning
	// This is because the caller may reuse the struct for another posix_spawn call
	int memlimitActiveOrig = -1, memlimitInactiveOrig = -1;

	kSpawnConfig spawnConfig = spawn_config_for_executable(path, argv);

	if (spawnConfig & kSpawnConfigTrust) {
		// Upload binary to trustcache if needed
		trust_binary(path);
	}

	const char *existingLibraryInserts = envbuf_getenv((const char **)envp, "DYLD_INSERT_LIBRARIES");
	__block bool systemHookAlreadyInserted = false;
	if (existingLibraryInserts) {
		string_enumerate_components(existingLibraryInserts, ":", ^(const char *existingLibraryInsert, bool *stop) {
			if (!strcmp(existingLibraryInsert, HOOK_DYLIB_PATH)) {
				systemHookAlreadyInserted = true;
			}
		});
	}

	int JBEnvAlreadyInsertedCount = (int)systemHookAlreadyInserted;

	// Check if we can find at least one reason to not insert jailbreak related environment variables
	// In this case we also need to remove pre existing environment variables if they are already set
	bool shouldInsertJBEnv = true;
	bool hasSafeModeVariable = false;
	do {
		if (!(spawnConfig & kSpawnConfigInject)) {
			shouldInsertJBEnv = false;
			break;
		}

		// Check if we can find a _SafeMode or _MSSafeMode variable
		// In this case we do not want to inject anything
		const char *safeModeValue = envbuf_getenv((const char **)envp, "_SafeMode");
		const char *msSafeModeValue = envbuf_getenv((const char **)envp, "_MSSafeMode");
		if (safeModeValue) {
			if (!strcmp(safeModeValue, "1")) {
				if(!allowInjectWithSafeMode(path)) shouldInsertJBEnv = false;
				hasSafeModeVariable = true;
				break;
			}
		}
		if (msSafeModeValue) {
			if (!strcmp(msSafeModeValue, "1")) {
				if(!allowInjectWithSafeMode(path)) shouldInsertJBEnv = false;
				hasSafeModeVariable = true;
				break;
			}
		}

		int proctype = 0;
		if (posix_spawnattr_getprocesstype_np(&attr, &proctype) == 0) {
			if (proctype == POSIX_SPAWN_PROC_TYPE_DRIVER) {
				// Do not inject hook into DriverKit drivers
				shouldInsertJBEnv = false;
				break;
			}
		}

		if (access(HOOK_DYLIB_PATH, F_OK) != 0) {
			// If the hook dylib doesn't exist, don't try to inject it (would crash the process)
			shouldInsertJBEnv = false;
			break;
		}
	} while (0);

	uint8_t *attrStruct = (uint8_t *)attr;
	if (attrStruct) {
		// 注入进程按配置增加内存额度，保留无限额设置。
		if (shouldInsertJBEnv) {
			if (jetsamMultiplier == 0 || !isfinite(jetsamMultiplier)) jetsamMultiplier = 3; // default value (3x)
			if (jetsamMultiplier > 1) {
				double configuredAddend = zqbb_getJetsamAddend(path) + round(jetsamMultiplier * 10);
				int jetsamAddend = configuredAddend >= INT_MAX ? INT_MAX : (int)configuredAddend;
				int memlimitActive = *(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE);
				if (memlimitActive != -1) {
					memlimitActiveOrig = memlimitActive;
					*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE) = (int)min((int64_t)INT_MAX, (int64_t)memlimitActive + jetsamAddend);
				}
				int memlimitInactive = *(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE);
				if (memlimitInactive != -1) {
					memlimitInactiveOrig = memlimitInactive;
					*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE) = (int)min((int64_t)INT_MAX, (int64_t)memlimitInactive + jetsamAddend);
				}
			}
		}

		// On iOS 17.6 and up, Apple neutered persona overwrites to block going from (non root) -> (root)
		// Since jailbreak infra relies on this, we need to reenable it via our patches
		// To do this we will spawn the process as suspended, modify the ucred to the desired uid/gid and resume it
		// POSIX_SPAWN_SETEXEC is not a concern since using it together with POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE is not supported anyways
		if (__builtin_available(iOS 17.6, *)) {
			bool hasExecFlag = false;
			short flags = 0;
			if (posix_spawnattr_getflags(&attr, &flags) == 0) {
				if (flags & POSIX_SPAWN_SETEXEC) {
					hasExecFlag = true;
				}
			}
			if (!hasExecFlag && !isExec && getuid() != 0) {
				struct _posix_spawn_persona_info *personaInfo = *(struct _posix_spawn_persona_info **)(attrStruct + POSIX_SPAWNATTR_OFF_PERSONA);
				if (personaInfo) {
					if (personaInfo->pspi_id == 99 && (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE)) {
						if (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_UID) {
							personaFixUid = personaInfo->pspi_uid;
						}
						if (personaInfo->pspi_flags & POSIX_SPAWN_PERSONA_GID) {
							personaFixGid = personaInfo->pspi_gid;
						}
					}
				}

				if (personaFixUid == 0 || personaFixGid == 0) {
					modifiedPersona = personaInfo;
					personaOriginalFlags = flags;
					// 将临时身份恢复为调用者的 uid/gid，避免启动被拒绝。
					if (personaFixUid == 0) personaInfo->pspi_uid = getuid();
					if (personaFixGid == 0) personaInfo->pspi_gid = getgid();

					if (flags & POSIX_SPAWN_START_SUSPENDED) {
						personaFixNeedsResume = false;
					}
					else {
						posix_spawnattr_setflags(&attr, flags | POSIX_SPAWN_START_SUSPENDED);
					}
				}
			}
		}
	}

	int r = -1;
	int spawnError = 0;

	pid_t childPid = -1;

	int beforeLookup = errno;
	bool swift16 = false;
	DOCompatPlan *compatPlan = NULL;
	if (__builtin_available(iOS 16.0, *)) {
		if (shouldInsertJBEnv && !hasSafeModeVariable && getpid() == 1) {
			swift16 = use_swift16_early_binding(path, (const char **)envp, &compatPlan);
		}
	}
	errno = beforeLookup;
	if ((shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 1 && !swift16) || (!shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 0 && !hasSafeModeVariable)) {
		// we're already good, just call orig
		r = orig(&childPid, envp);
		spawnError = errno;
	}
	else {
		// the state we want to be in is not the state we are in right now

		char **envc = envbuf_mutcopy((const char **)envp);

		// 将已核对的执行路径传给早期入口，子进程路径不符时不启用兼容。
		if (swift16) {
			envbuf_setenv(&envc, DO_COMPAT_EARLY_EXEC, path);
			envbuf_setenv(&envc, DO_COMPAT_ROUTES_ENV, compatPlan->text);
			envbuf_setenv(&envc, DO_COMPAT_INSERTS_ENV, compatPlan->routes.inserts);
		}

		if (shouldInsertJBEnv) {
			if (!systemHookAlreadyInserted) {
				char newLibraryInsert[strlen(HOOK_DYLIB_PATH) + (existingLibraryInserts ? (strlen(existingLibraryInserts) + 1) : 0) + 1];
				strcpy(newLibraryInsert, HOOK_DYLIB_PATH);
				if (existingLibraryInserts) {
					strcat(newLibraryInsert, ":");
					strcat(newLibraryInsert, existingLibraryInserts);
				}
				envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);
			}
		}
		else {
			if (systemHookAlreadyInserted && existingLibraryInserts) {
				if (!strcmp(existingLibraryInserts, HOOK_DYLIB_PATH)) {
					envbuf_unsetenv(&envc, "DYLD_INSERT_LIBRARIES");
				}
				else {
					char *newLibraryInsert = malloc(strlen(existingLibraryInserts)+1);
					newLibraryInsert[0] = '\0';

					__block bool first = true;
					string_enumerate_components(existingLibraryInserts, ":", ^(const char *existingLibraryInsert, bool *stop) {
						if (strcmp(existingLibraryInsert, HOOK_DYLIB_PATH) != 0) {
							if (first) {
								strcpy(newLibraryInsert, existingLibraryInsert);
								first = false;
							}
							else {
								strcat(newLibraryInsert, ":");
								strcat(newLibraryInsert, existingLibraryInsert);
							}
						}
					});
					envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);

					free(newLibraryInsert);
				}
			}
			envbuf_unsetenv(&envc, "_SafeMode");
			envbuf_unsetenv(&envc, "_MSSafeMode");
		}

		// 按同一版本快照加载提供库，保留调用方已有的插入项。
		if (swift16) {
			const char *inserts = envbuf_getenv((const char **)envc, "DYLD_INSERT_LIBRARIES");
			char libraries[strlen(compatPlan->routes.inserts) + 1 + (inserts ? strlen(inserts) + 1 : 0)];
			strcpy(libraries, compatPlan->routes.inserts);
			if (inserts && inserts[0]) {
				strcat(libraries, ":");
				strcat(libraries, inserts);
			}
			envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", libraries);
		}
		r = orig(&childPid, envc);
		spawnError = errno;

		envbuf_free(envc);
	}

	free(compatPlan);

	// 无论启动是否成功，都还原调用者的 persona 和临时挂起标志。
	if (memlimitActiveOrig != -1) {
		*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE) = memlimitActiveOrig;
	}
	if (memlimitInactiveOrig != -1) {
		*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE) = memlimitInactiveOrig;
	}
	if (modifiedPersona) {
		if (personaFixUid == 0) modifiedPersona->pspi_uid = personaFixUid;
		if (personaFixGid == 0) modifiedPersona->pspi_gid = personaFixGid;
		if (personaFixNeedsResume) posix_spawnattr_setflags(&attr, personaOriginalFlags);
	}

	if (r == 0 && childPid > 0 && (personaFixUid == 0 || personaFixGid == 0)) {
		jbclient_persona_fix(childPid, personaFixUid, personaFixGid);
		if (personaFixNeedsResume) {
			kill(childPid, SIGCONT);
		}
	}

	// 底层失败通过 errno 返回，清理和子进程修复不能覆盖它。
	errno = spawnError;
	return r;
}

// 传递启动结果，并为调用者主动挂起的子进程启用调试映射。
int posix_spawn_hook_shared(pid_t *restrict pid, 
					   const char *restrict path,
			 struct _posix_spawn_args_desc *desc,
						  	    char *const argv[restrict],
					   			char *const envp[restrict],
					   				  void *orig,
					   				  int (*trust_binary)(const char *path),
					   				  int (*set_process_debugged)(uint64_t pid, bool fullyDebugged),
					   				 double jetsamMultiplier)
{
	int (*posix_spawn_orig)(pid_t *restrict, const char *restrict, struct _posix_spawn_args_desc *, char *const[restrict], char *const[restrict]) = orig;

	int r = spawn_exec_hook_common(false, path, argv, envp, desc, trust_binary, jetsamMultiplier, ^int(pid_t *pidOut, char *const envp_patched[restrict]) {
		int rr = posix_spawn_orig(pid ?: pidOut, path, desc, argv, envp_patched);
		if (rr == 0 && pid && pidOut) {
			*pidOut = *pid;
		}
		return rr;
	});
	int spawnError = errno;

	if (r == 0 && pid && desc) {
		posix_spawnattr_t attr = desc->attrp;
		short flags = 0;
		if (posix_spawnattr_getflags(&attr, &flags) == 0) {
			if (flags & POSIX_SPAWN_START_SUSPENDED) {
				// If something spawns a process as suspended, ensure mapping invalid pages in it is possible
				// Normally it would only be possible after systemhook.dylib enables it
				// Fixes Frida issues
				set_process_debugged(*pid, false);
			}
		}
	}

	errno = spawnError;
	return r;
}

kern_return_t vm_allocate_nearby(vm_map_t target_task, vm_address_t from_area, vm_size_t from_area_size, vm_address_t *address, vm_size_t size, uint64_t limit)
{
	if (from_area != 0 && from_area_size > 0 && address) {
		// Make sure allocation is within limit for every single page in the area
		uint64_t realLimit = limit - (from_area_size / 2);

		for (uint64_t off = 0; off < realLimit; off += vm_page_size) {
			vm_address_t tmp = (from_area + from_area_size) + off;
			kern_return_t kr = vm_allocate(target_task, &tmp, size, VM_FLAGS_FIXED);
			if (kr == KERN_SUCCESS) {
				*address = tmp;
				return kr;
			}

			tmp = (from_area - size) - off;
			kr = vm_allocate(target_task, &tmp, size, VM_FLAGS_FIXED);
			if (kr == KERN_SUCCESS) {
				*address = tmp;
				return kr;
			}
		}
	}

	return KERN_NO_SPACE;
}

int execve_hook_shared(const char *path,
					   char *const argv[],
					   char *const envp[],
			 				 void *orig,
			 				 int (*trust_binary)(const char *path))
{
	int (*execve_orig)(const char *, char *const[], char *const[]) = orig;

	int r = spawn_exec_hook_common(true, path, argv, envp, NULL, trust_binary, 0, ^int(pid_t *pidOut, char *const envp_patched[restrict]){
		return execve_orig(path, argv, envp_patched);
	});

	return r;
}

__attribute__((noinline, naked)) volatile void *get_tpidrr0_el0(void)
{
	asm("MRS X0, TPIDRRO_EL0");
	asm("RET");
}

kern_return_t litehook_hook_memory_hookd(void *target, void *source, size_t sourceSize)
{
	kern_return_t kr = hookd_hook(mach_task_self_, (uint64_t)target, source, sourceSize);
	if (kr == KERN_SUCCESS) {
		sys_icache_invalidate(target, sourceSize);
	}
	return kr;
}

kern_return_t mach_vm_protect_fixed(mach_port_name_t task, mach_vm_address_t address, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection)
{
	kern_return_t rv;

	bool skipped = false;
	if (!skipped) {
		if ((new_protection & VM_PROT_EXECUTE) || (new_protection & VM_PROT_COPY)) {
			rv = hookd_vm_protect(task, address, size, set_maximum, new_protection);
		}
		else {
			rv = _kernelrpc_mach_vm_protect_trap(task, address, size, set_maximum, new_protection);
			if (rv == MACH_SEND_INVALID_DEST) {
				rv = _kernelrpc_mach_vm_protect(task, address, size, set_maximum, new_protection);
			}
		}
	}

	return rv;
}
