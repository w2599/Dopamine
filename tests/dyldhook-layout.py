#!/usr/bin/env python3
"""核对合并器输入的段布局；不把一般 Mach-O 的零填充尾部误称为无效格式。"""
from pathlib import Path
import struct
import sys


def check(path):
    """将输入限制为此前可用构建采用的连续文件与地址布局。"""
    data = Path(path).read_bytes()
    if len(data) < 32:
        raise ValueError("truncated header")
    magic, _, _, kind, count, size, _, _ = struct.unpack_from("<8I", data)
    if magic != 0xFEEDFACF or kind != 6 or size > len(data) - 32:
        raise ValueError("expected a thin 64-bit dylib")
    offset = 32
    segments = 0
    for _ in range(count):
        if offset + 8 > 32 + size:
            raise ValueError("truncated load command")
        command, length = struct.unpack_from("<II", data, offset)
        if length < 8 or offset + length > 32 + size:
            raise ValueError("invalid load command size")
        if command == 0x19:
            if length < 72:
                raise ValueError("truncated segment")
            _, _, name, vm, vm_size, file_offset, file_size, _, _, _, _ = struct.unpack_from("<II16sQQQQiiII", data, offset)
            name = name.split(b"\0", 1)[0].decode()
            if file_offset + file_size > len(data):
                raise ValueError(f"{name}: segment exceeds file")
            if name != "__LINKEDIT":
                if vm != file_offset or vm_size != file_size:
                    raise ValueError(f"{name}: non-contiguous merger input: vm={vm:#x}/{vm_size:#x}, file={file_offset:#x}/{file_size:#x}")
                segments += 1
        offset += length
    if offset != 32 + size or not segments:
        raise ValueError("invalid segment table")


def main():
    """构建阶段直接检查实际链接产物，失败时停止打包。"""
    for path in sys.argv[1:]:
        try:
            check(path)
        except (ValueError, OSError, struct.error) as error:
            print(f"FAIL merger layout: {path}: {error}", file=sys.stderr)
            return 1
        print(f"PASS merger layout: {Path(path).name}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: dyldhook-layout.py <dylib> [...]")
    sys.exit(main())
