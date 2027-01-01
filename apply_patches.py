#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FL Studio 26.2.3.5893 x64 全插件版补丁脚本（单文件，幂等）。

用法：
  python apply_patches.py --dir "C:\\Program Files\\Image-Line\\FL Studio 2026" --apply
  可选：
    --no-rsa-skip    不叠加 0x45ff90 预制明文桩（注册表 ILRegKey 能被 FL26 模数解开时才需要）
    --plain "名字"   自定义注册名/明文（默认 User:72222:20991231:|31045:20991231|）

默认 dry-run：只校验原字节不写入。--apply 才写。
写入前自动备份 *.pre_fl26crack.bak（不覆盖已有备份）。
每处补丁接受"原始字节"或"已打过的字节"两种输入，重复运行安全。
"""
import argparse
import os
import struct
import sys


def pe_sections(data):
    e = struct.unpack_from('<I', data, 0x3C)[0]
    nsec = struct.unpack_from('<H', data, e + 6)[0]
    osz = struct.unpack_from('<H', data, e + 20)[0]
    secs = []
    for i in range(nsec):
        o = e + 24 + osz + i * 40
        name = data[o:o + 8].rstrip(b'\x00').decode('ascii')
        vs, va, rs, ro = struct.unpack_from('<IIII', data, o + 8)
        secs.append((name, va, vs, ro, rs))
    return secs


def rva_to_off(secs, rva):
    for name, va, vs, ro, rs in secs:
        if rs and va <= rva < va + rs:
            return ro + (rva - va)
    raise ValueError(f'RVA 0x{rva:x} 不在任何有文件数据的节内')


def checksum5(k):
    s = k + ':'
    for _ in range(5):
        total = 0
        for ch in s:
            c = ord(ch)
            if 0x61 <= c <= 0x7A:
                c &= 0xFFDF
            total += c
        s += str(total)[-1]
    return s[len(k) + 1:]


def rel32(from_va, to_va):
    return struct.pack('<i', to_va - (from_va + 5))


def build_rsa_stub(plain_str):
    """0x46305f 挂钩跳 .text 尾部空洞 0xf9cb30，ObjAppendChar 逐字符灌明文。"""
    cave_rva = 0xF9CB30
    base_va = 0x140000000
    pbytes = plain_str.encode('ascii')
    code_len = 7 + 5 + 19 + 5
    lea_rel = code_len - 7
    call_site_va = base_va + cave_rva + 7 + 5 + 4 + 3
    back_jmp_va = base_va + cave_rva + code_len - 5

    code = bytearray()
    code += bytes.fromhex('48 8d 1d') + struct.pack('<i', lea_rel)
    code += bytes.fromhex('BE') + struct.pack('<I', len(pbytes))
    loop_pos = len(code)
    code += bytes.fromhex('48 8B 4D 58')
    code += bytes.fromhex('0F B6 13')
    code += b'\xE8' + rel32(call_site_va, base_va + 0x1465C0)
    code += bytes.fromhex('48 FF C3')
    code += bytes.fromhex('FF CE')
    jnz_next = cave_rva + len(code) + 2
    code += bytes([0x75, (cave_rva + loop_pos - jnz_next) & 0xFF])
    code += b'\xE9' + rel32(back_jmp_va, base_va + 0x46311C)
    assert len(code) == code_len

    full = bytes(code) + pbytes
    # 0xF9CB78 起紧邻 flags 清试用位代码洞，因此本洞总长上限固定为 72 字节
    if len(full) > 72:
        raise ValueError(f'明文过长：含桩代码共 {len(full)} > 72 字节上限（纯明文最多 36 字符）')
    hook_new = b'\xE9' + rel32(base_va + 0x46305F, base_va + cave_rva) + b'\x90\x90'
    return hook_new, full


def build_flags_stub():
    """0xf2a4ad 挂钩跳 .text 代码洞 0xf9cb78：清 flags 的 0x8000 试用位后跳回原 mov eax 返回。"""
    base_va = 0x140000000
    cave_rva = 0xF9CB78
    # lea rcx,[rbp+0x38]; call 0x1a9d0; and [rbp+0x34],0xffff7fff;
    # 用 rcx 间接清 info->flags 的 0x8000 位（不破坏 rax）; 最后跳回 0xf2a4b6 原 mov eax,[rbp+0x34]
    code = bytearray(bytes.fromhex('48 8D 4D 38'))
    code += b'\xE8' + rel32(base_va + cave_rva + len(code), base_va + 0x1A9D0)
    code += bytes.fromhex('81 65 34 FF 7F FF FF')
    code += bytes.fromhex('48 8B 4D 48 48 85 C9 74 10 48 8B 49 10 48 85 C9 74 07 81 61 14 FF 7F FF FF')
    code += b'\xE9' + rel32(base_va + cave_rva + len(code), base_va + 0xF2A4B6)
    assert len(code) == 46
    code += b'\x90\x90'  # 补齐到固定 48 字节，保证幂等输出字节确定
    hook_new = b'\xE9' + rel32(base_va + 0xF2A4AD, base_va + cave_rva) + b'\x90' * 4
    assert len(hook_new) == 9
    # 旧版有缺陷的 cave 桩（本地曾写入，需能幂等升级覆盖）
    old_cave_hex = ('48 8d 4d 38 e8 4f de 07 ff 8b 45 34 25 ff 7f ff ff 48 8b 45 48 48 85 c0 74 10 '
                    '48 8b 40 10 48 85 c0 74 07 81 60 14 ff 7f ff ff e9 12 d9 f8 ff ff')
    return hook_new.hex(' '), bytes(code).hex(' '), old_cave_hex


def build_patches(with_rsa_skip, custom_plain):
    # (rva, [可接受的原字节], 新字节, 理由)
    fl64 = [
        (0x73D0,
         ['40 55 53 56 57 41 54 41 55 41 56 41 57 48 8d ac',                      # 原始序言
          '48 b8 b9 7c 05 40 01 00 00 00 48 89 02 31 c0 c3'],                      # 旧假对象桩
         '40 55 53 56 57 41 54 41 55 41 56 41 57 48 8d ac',
         '0x73d0 原序言（CreateFruityInstance 入口），撤假对象桩'),
        (0x7AD2,
         ['0f 85 2b 05 00 00',                                                      # 原始 jne
          '90 90 2b 05 00 00',                                                      # 残缺 NOP
          '90 90 90 90 90 90'],                                                     # 已补全
         '90 90 90 90 90 90',
         '跳过 WinVerifyTrust 失败跳转，6 字节全 NOP'),
        (0x8053,
         ['84 db', '31 db'],
         '31 db',
         'test bl,bl -> xor ebx,ebx，强制走加载 FLEngine 路径'),
    ]
    fle = [
        (0xCD33DD,
         ['e8 5e dc ff ff', 'b8 ff ff ff 7f'],
         'b8 ff ff ff 7f',
         '0x10dee34 恒正，跳过 Trial 弹窗/判定'),
        (0xCD3BDE,
         ['c6 00 00', 'c6 00 01'],
         'c6 00 01',
         'StationID 旁路字节 0xff8390 初始化恒为 1'),
        (0xCD3D5D,
         ['c6 00 40', 'c6 00 44'],
         'c6 00 44',
         '默认等级字节 0x40 -> 0x44（顶级档）'),
        (0xCDD2E3,
         ['c6 01 3f', 'c6 01 44'],
         'c6 01 44',
         '0xcdd290 Trial 等级回退 0x3f -> 0x44'),
        (0xE5423D,
         ['48 0f b6 85 5f 03 00 00', 'b8 04 00 00 00 90 90 90'],
         'b8 04 00 00 00 90 90 90',
         '0xe51230 epilogue 恒返回 4（All Plugins）'),
        (0x10DEDE0,
         ['60 25 76 40 01 00 00 00', '54 50 e5 40 01 00 00 00'],
         '54 50 e5 40 01 00 00 00',
         '等级表 0x44 槽指向官方 All Plugins 字面量 0x140e55054'),
        (0xF6EE39,
         ['75 0f', 'eb 0f'],
         'eb 0f',
         'CreateFruityInstance 第一处签名校验 jne->jmp，跳过返回 -2'),
        (0xF6F28E,
         ['75 0f', 'eb 0f'],
         'eb 0f',
         '第二处同构签名校验 jne->jmp'),
        (0xDB3EF0,
         ['0f 84 fe 00 00 00', 'e9 ff 00 00 00 90'],
         'e9 ff 00 00 00 90',
         '退出时盗版举报跳转分支：je 0xDB3FF4 改无条件 jmp 0xDB3FF4（跳过打开 reportpiracy 网页）'),
    ]

    flags_hook, flags_cave, old_flags_cave = build_flags_stub()
    fle.append((0xF2A4AD,
                ['48 8d 4d 38 e8 1a 05 0f ff', flags_hook],
                flags_hook,
                '0xf2a4ad flags 获取函数尾部挂钩到清试用位代码洞'))
    fle.append((0xF9CB78,
                [' '.join(['00'] * 48), flags_cave, old_flags_cave],
                flags_cave,
                '代码洞：清返回 flags 与 info->flags 的 0x8000 试用位，返回原 mov eax'))

    # 反篡改破坏写入遍布全模块，不止 sub_140B0F5D0：
    #   字节家族（62 处）：mov dl,40h; sub dl,[rax]; imul dl; add [rcx],al
    #     [rcx] 为各对象指针/字段（ToolbarForm+0x770/0x788 PatBtn/RecBtn、edition、
    #     其他全局与栈对象）。签名唯一，可整体 NOP。
    #   qword 家族（3 处）：imul ecx,imm32; movsxd rcx,ecx; add [rax],rcx
    #     直接对 ToolbarForm+0x788/+0x7E8 指针做 qword 加法破坏。
    # 全部 NOP 后，即使校验失败也不会再破坏任何 UI 状态。
    trap_patches = [
        (0xB0FA00, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(1/6)'),
        (0xB0FA22, '48 01 08', '90 90 90', '反篡改：禁用 RecBtn 指针破坏(1/2)'),
        (0xB0FC7E, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(2/6)'),
        (0xB0FC8F, '66 01 08', '90 90 90', '反篡改：禁用全局 WORD 回写破坏'),
        (0xB0FF03, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(3/6)'),
        (0xB0FF21, '48 01 08', '90 90 90', '反篡改：禁用 PatBtn 指针破坏(1/2)'),
        (0xB13E54, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(4/6)'),
        (0xB13EA3, '01 08', '90 90', '反篡改：禁用 PatBtn DWORD 破坏(2/2)'),
        (0xB14116, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(5/6)'),
        (0xB14146, '01 08', '90 90', '反篡改：禁用全局对象 DWORD 破坏'),
        (0xB143A1, '00 01', '90 90', '反篡改：禁用 edition 回写破坏(6/6)'),
        (0xB143D0, '00 01', '90 90', '反篡改：禁用 RecBtn 字节破坏(2/2)'),
        (0x9BB805, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x790 破坏'),
        (0x9BBA7D, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x790 破坏'),
        (0x9BBD1D, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x78b 破坏'),
        (0x9BBF93, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0x9BC210, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAE5BF4, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x9e1 破坏'),
        (0xAE5E6A, '00 01', '90 90', '反篡改：NOP 全局 0x11f52f0+0x7a2 破坏'),
        (0xAE60E2, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x7eb 破坏'),
        (0xAEA049, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAEA2EC, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAFAF63, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAFEEC6, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAFF19F, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xAFF417, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x773 破坏'),
        (0xAFF68D, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xBBE6A9, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xBC260B, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xBC28C6, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xBC2B54, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xC032A5, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xC071FF, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xC074AB, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x78a 破坏'),
        (0xC0772B, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x792 破坏'),
        (0xC079C9, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xC07C53, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xC07EDF, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xD6730F, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xD6755E, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xD7386F, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDA66B2, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDA6937, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDAA8C8, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDB3EDA, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDCA291, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDCA535, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x792 破坏'),
        (0xDCA7AC, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDCAA4E, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDCACE5, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x773 破坏'),
        (0xDCAF07, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x9e0 破坏'),
        (0xDD66DE, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDD6975, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDD6C06, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDD6E77, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDD7112, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x772 破坏'),
        (0xDD7389, '00 01', '90 90', '反篡改：NOP 全局 0x11f72e8+0xd2f 破坏'),
        (0xDDA6FC, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDF216F, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xDF2798, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xE7B5C5, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xE7B831, '00 01', '90 90', '反篡改：NOP 全局 0x11f52f0+0x7a0 破坏'),
        (0xE7F790, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xE7FA27, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xE7FCCC, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x7e8 破坏'),
        (0xE7FF4A, '00 01', '90 90', '反篡改：NOP 全局 0x11f72e8+0xd2d 破坏'),
        (0xF555C4, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xF66C45, '00 01', '90 90', '反篡改：NOP 栈对象破坏'),
        (0xE7F7CB, '48 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x788 RecBtn qword 破坏'),
        (0xE7FCEE, '48 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x7e8 qword 破坏'),
        # 篡改校验点成对出现：第一段 add [rcx],al 之后还有第二段加法破坏写，
        # 落在 ToolbarForm 字段（+0x772/+0x773/+0x78a/+0x78b/+0x790/+0x792/+0x9e0/
        # +0x9e1/+0x7eb）、其他全局对象和全局 0x1412cc958 状态块上。
        # 其中 +0x78a（word）和 +0x78b（byte）位于 ToolbarForm+0x788 的 RecBtn 指针
        # 字节范围内，周期性触发后指针被写坏（崩溃 0x140DB7396 读 FFFFFFFFFFFFFFFF）。
        (0x9BB821, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x790 word 破坏(第二段)'),
        (0x9BBA99, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x790 word 破坏(第二段)'),
        (0x9BBD38, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x78b byte 破坏(RecBtn 指针第3字节)'),
        (0x9BBFB4, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1412cab68+0xd2e word 破坏(第二段)'),
        (0xAE5C0F, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x9e1 byte 破坏(第二段)'),
        (0xAE5E86, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f52f0+0x7a2 word 破坏(第二段)'),
        (0xAE60FD, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x7eb byte 破坏(第二段)'),
        (0xAFF1BB, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f4e50 对象 word 破坏(第二段)'),
        (0xAFF432, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x773 byte 破坏(第二段)'),
        (0xC074CF, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x78a word 破坏(RecBtn 指针第2-3字节)'),
        (0xC07746, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x792 byte 破坏(第二段)'),
        (0xDCA550, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x792 word 破坏(第二段)'),
        (0xDCAD00, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x773 byte 破坏(第二段)'),
        (0xDCAF2D, '48 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x9e0 qword 破坏(第二段)'),
        (0xDD697F, '00 05 d5 5f 4f 00', '90 90 90 90 90 90', '反篡改：NOP 全局 0x1412cc95a byte 破坏'),
        (0xDD6C17, '66 01 05 3d 5d 4f 00', '90 90 90 90 90 90 90', '反篡改：NOP 全局 0x1412cc95b word 破坏'),
        (0xDD712D, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x772 word 破坏(第二段)'),
        (0xDD73A5, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f72e8+0xd2f word 破坏(第二段)'),
        (0xE7B5D6, '00 01', '90 90', '反篡改：NOP 全局 0x1411f4e50 对象 byte 破坏(第二段)'),
        (0xE7B84D, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f52f0+0x7a0 word 破坏(第二段)'),
        (0xE7FF6E, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f72e8+0xd2d word 破坏(第二段)'),
        # 第二段写还有随机索引变体：先 call sub_14000C6D0 得随机数 0..n，
        # 再 lea reg,[对象+rax*1+字段偏移]，add 到字段内的随机字节/双字。
        # 覆盖 ToolbarForm+0x770/+0x788（RecBtn 指针任意字节）/+0x790/+0x7e8/+0x9e0
        # 及其他全局对象。全部 NOP。
        (0x9BC243, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x770+idx dword 破坏(索引变体)'),
        (0xAEA091, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x7e8+idx byte 破坏(索引变体)'),
        (0xAEA31B, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x788+idx byte 破坏(RecBtn 指针,索引变体)'),
        (0xAFAF94, '01 08', '90 90', '反篡改：NOP 全局 0x1411f4708+idx dword 破坏(索引变体)'),
        (0xAFEF0E, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x788+idx byte 破坏(RecBtn 指针,索引变体)'),
        (0xAFF6C0, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x790+idx dword 破坏(索引变体)'),
        (0xBBE6D9, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x770+idx dword 破坏(索引变体)'),
        (0xBC2653, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x770+idx byte 破坏(索引变体)'),
        (0xBC28F9, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x9e0+idx dword 破坏(索引变体)'),
        (0xBC2B83, '00 01', '90 90', '反篡改：NOP 全局 0x1411f52f0+0x7a0+idx byte 破坏(索引变体)'),
        (0xC032CD, '00 01', '90 90', '反篡改：NOP 全局 0x1411f4e50+idx byte 破坏(索引变体)'),
        (0xC0723B, '48 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x7e8 qword 破坏(第二段)'),
        (0xC079F8, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x7e8+idx byte 破坏(索引变体)'),
        (0xC07C84, '01 08', '90 90', '反篡改：NOP 全局 0x1411f4708+idx dword 破坏(索引变体)'),
        (0xC07F0E, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x788+idx byte 破坏(RecBtn 指针,索引变体)'),
        (0xDCA2C5, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f72e8+0xd2e word 破坏(第二段)'),
        (0xDCA7DF, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x7e8+idx dword 破坏(索引变体)'),
        (0xDCAA76, '00 01', '90 90', '反篡改：NOP 全局 0x1412cc9e8+idx byte 破坏(索引变体)'),
        (0xDD6719, '66 01 08', '90 90 90', '反篡改：NOP ToolbarForm+0x793 word 破坏(第二段)'),
        (0xDD6EA6, '00 01', '90 90', '反篡改：NOP ToolbarForm+0x9e0+idx byte 破坏(索引变体)'),
        (0xDDA71F, '66 01 08', '90 90 90', '反篡改：NOP 全局 0x1411f4788+1 word 破坏(第二段)'),
        (0xE7FA5A, '01 08', '90 90', '反篡改：NOP ToolbarForm+0x770+idx dword 破坏(索引变体)'),
        # 另有 3 个结构变体（mov rcx,[rax]; sub dl,[rcx]；第二段为 qword add）
        (0xBB2277, '00 01', '90 90', '反篡改：NOP 变体块首段 add [rcx],al'),
        (0xBB228C, '48 01 08', '90 90 90', '反篡改：NOP 变体块第二段 qword 破坏'),
        (0xE22E54, '00 01', '90 90', '反篡改：NOP 变体块首段 add [rcx],al'),
        (0xE22E66, '48 01 08', '90 90 90', '反篡改：NOP 变体块第二段 qword 破坏'),
        (0xF55A6A, '00 01', '90 90', '反篡改：NOP 变体块首段 add [rcx],al'),
        # 校验失败惩罚分支中的毁灭性写入
        (0xD7390C, '81 08 00 80 00 00', '90 90 90 90 90 90', '反篡改：NOP 惩罚分支设置 trial 位 0x8000'),
        (0xDF217A, '48 c7 05 d3 a7 4d 00 00 00 00 00', '90 90 90 90 90 90 90 90 90 90 90', '反篡改：NOP 惩罚分支清空全局 0x1412cc958'),
        (0xDF27A3, '48 c7 05 aa a1 4d 00 00 00 00 00', '90 90 90 90 90 90 90 90 90 90 90', '反篡改：NOP 惩罚分支清空全局 0x1412cc958'),
        (0xE22EAF, '48 c7 05 9e 9a 4a 00 00 00 00 00', '90 90 90 90 90 90 90 90 90 90 90', '反篡改：NOP 惩罚分支清空全局 0x1412cc958'),
        (0xF55AB5, '48 c7 00 20 00 00 00', '90 90 90 90 90 90 90', '反篡改：NOP 惩罚分支把全局 0x1411f52f0 对象首 qword 写成 0x20'),
        (0xDDA72C, 'c6 80 15 0c 00 00 00', '90 90 90 90 90 90 90', '反篡改：NOP 篡改块内清零对象 +0xc15 字节'),
    ]
    for rva, old_hex, new_hex, reason in trap_patches:
        fle.append((rva, [old_hex, new_hex], new_hex, reason))

    if with_rsa_skip:
        if custom_plain is None:
            plain = 'User:72222:20991231:|31045:20991231|'
        elif ':' in custom_plain:
            plain = custom_plain
        else:
            plain = f'{custom_plain}:{checksum5(custom_plain)}:20991231:|31045:20991231|'
        hook_new, cave_bytes = build_rsa_stub(plain)
        fle.append((0x46305F,
                    ['83 bd f0 03 00 00 00', hook_new.hex(' ')],
                    hook_new.hex(' '),
                    f'0x46305f 挂钩跳代码洞灌预制明文: {plain}'))
        fle.append((0xF9CB30,
                    [' '.join(['00'] * len(cave_bytes)), cave_bytes.hex(' ')],
                    cave_bytes.hex(' '),
                    '代码洞：ObjAppendChar 循环 + 明文字符串'))
    return fl64, fle


def verify_and_apply(path, patches, apply):
    data = bytearray(open(path, 'rb').read())
    secs = pe_sections(data)
    print(f'\n== {path} ({"APPLY" if apply else "DRY-RUN"}) ==')
    all_ok = True
    plan = []
    for rva, acceptable, new_s, reason in patches:
        new = bytes.fromhex(new_s)
        off = rva_to_off(secs, rva)
        cur = bytes(data[off:off + len(new)])
        ok = any(cur == bytes.fromhex(a) for a in acceptable)
        already = cur == new
        if not ok and not already:
            all_ok = False
        tag = 'DONE' if already else ('OK' if ok else 'MISMATCH')
        print(f'  [{tag}] RVA=0x{rva:08x} OFF=0x{off:08x} len={len(new):2d} {reason}')
        if not ok and not already:
            print(f'       acceptable: {[a for a in acceptable]}')
            print(f'       current   : {cur.hex(" ")}')
        plan.append((off, new))

    if not all_ok:
        print('存在不匹配，未写入。确认是 FL Studio 26.2.3.5893 x64 原版或旧补丁状态。')
        return False
    if not apply:
        print('预检通过（dry-run）。')
        return True

    backup = path + '.pre_fl26crack.bak'
    if not os.path.exists(backup):
        with open(backup, 'wb') as f:
            f.write(data)
        print(f'已备份: {backup}')
    else:
        print(f'备份已存在不覆盖: {backup}')

    for off, new in plan:
        data[off:off + len(new)] = new
    with open(path, 'wb') as f:
        f.write(data)

    v = open(path, 'rb').read()
    for off, new in plan:
        assert v[off:off + len(new)] == new, f'复核失败 @ 0x{off:x}'
    print('写入完成并复核通过。')
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dir', default=r'E:\Image-Line\FL Studio 2026', help='FL 安装目录')
    ap.add_argument('--apply', action='store_true', help='实际写入（默认 dry-run）')
    ap.add_argument('--no-rsa-skip', action='store_true', help='不叠加预制明文桩')
    ap.add_argument('--plain', default=None, help='自定义注册名或完整明文')
    args = ap.parse_args()

    fl64_path = os.path.join(args.dir, 'FL64.exe')
    fle_path = os.path.join(args.dir, 'FLEngine_x64.dll')
    fl_patches, fle_patches = build_patches(not args.no_rsa_skip, args.plain)
    ok1 = verify_and_apply(fl64_path, fl_patches, args.apply)
    ok2 = verify_and_apply(fle_path, fle_patches, args.apply)
    sys.exit(0 if (ok1 and ok2) else 1)


if __name__ == '__main__':
    main()