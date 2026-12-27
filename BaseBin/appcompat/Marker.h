#pragma once
#include "Policy.h"
#include <xpc/xpc.h>

// 精确匹配标记，拒绝错误类型或同一商品编号对应多个应用的配置。
static inline bool DOCompatRegistered(xpc_object_t targets, const char *identifier)
{
    if (!targets || xpc_get_type(targets) != XPC_TYPE_DICTIONARY || !DOCompatIdentifier(identifier)) return false;
    xpc_object_t value = xpc_dictionary_get_value(targets, identifier);
    if (!value || xpc_get_type(value) != XPC_TYPE_STRING) return false;
    const char *marker = xpc_string_get_string_ptr(value);
    if (xpc_string_get_length(value) != strlen(marker) || !DOCompatMarked(identifier, marker)) return false;
    if (!strcmp(marker, DO_COMPAT_RUNTIME)) return true;
    return xpc_dictionary_apply(targets, ^bool(const char *key, xpc_object_t entry) {
        return !strcmp(key, identifier) || !xpc_equal(value, entry);
    });
}
