#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
qq_wrapped.py — 把本机 NTQQ 聊天记录导出成 ChatLog Wrapped 能吃的 .txt

流程(全程只读, 不改 QQ、不重启 QQ、不联网):
  1. 扫描 QQ.exe 进程内存, 收集 16 位 ASCII 候选串
  2. 用它们逐个试开本机 nt_msg.db (SQLCipher), 命中即为数据库密钥(只在内存里, 不落盘)
  3. 剥掉 nt_msg.db 头部 1024 字节, 读出群聊 group_msg_table / 私聊 c2c_msg_table
  4. 解析 40800 消息体 (protobuf) 提取文本/图片/回复等
  5. 按会话写出 txt: "YYYY-MM-DD HH:MM:SS 昵称(QQ号): 内容"

用法:
  pip install sqlcipher3-wheels
  python qq_wrapped.py                        # 自动找本机 QQ 数据
  python qq_wrapped.py --db-dir "D:/Tencent Files/123456/nt_qq/nt_db"
  python qq_wrapped.py --out "D:/导出" --top 30
  python qq_wrapped.py --key ",4$]'-n%AXY<8!x8"   # 已知密钥可直接给

只支持 Windows + 正在登录的 QQ(NTQQ 版本)。
"""
import argparse
import collections
import ctypes
import ctypes.wintypes as wt
import datetime
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

# ---------------------------------------------------------------- SQLCipher
try:
    import sqlcipher3
except ImportError:
    print('缺少依赖, 请先运行:  pip install sqlcipher3-wheels')
    sys.exit(1)

PRAGMAS = (
    'PRAGMA cipher_page_size = 4096;',
    'PRAGMA kdf_iter = 4000;',
    'PRAGMA cipher_hmac_algorithm = HMAC_SHA1;',
    'PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;',
)
HEADER_LEN = 1024


def open_sqlcipher(path, key):
    conn = sqlcipher3.connect(str(path))
    conn.execute('PRAGMA cipher_page_size = 4096;')
    conn.execute("PRAGMA key = '%s';" % key.replace("'", "''"))
    for p in PRAGMAS[1:]:
        conn.execute(p)
    conn.execute('SELECT count(*) FROM sqlite_master;').fetchone()
    return conn


def strip_header(src, dst):
    with open(src, 'rb') as f, open(dst, 'wb') as o:
        f.seek(HEADER_LEN)
        shutil.copyfileobj(f, o, 8 << 20)


# ---------------------------------------------------------------- 内存扫描
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}


class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD), ('PartitionId', wt.WORD),
                ('RegionSize', ctypes.c_size_t), ('State', wt.DWORD),
                ('Protect', wt.DWORD), ('Type', wt.DWORD)]


k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wt.BOOL
k32.OpenProcess.restype = wt.HANDLE
k32.CloseHandle.argtypes = [wt.HANDLE]


def qq_pids():
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq QQ.exe', '/FO', 'CSV', '/NH'],
                         capture_output=True, text=True).stdout
    pids = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) > 1 and parts[0].lower() == 'qq.exe':
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def scan_qq_memory(cand_pat):
    """返回按出现顺序去重的候选字符串列表"""
    pids = qq_pids()
    if not pids:
        return [], 0
    seen = {}
    total = 0
    for pid in pids:
        h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not h:
            continue
        mbi = MBI()
        addr = 0
        while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            if mbi.State == MEM_COMMIT and (mbi.Protect & 0xff) in READABLE and size < (1 << 31):
                pos, end = base, base + size
                while pos < end:
                    chunk = min(4 << 20, end - pos)
                    buf = ctypes.create_string_buffer(chunk)
                    n = ctypes.c_size_t(0)
                    if k32.ReadProcessMemory(h, ctypes.c_void_p(pos), buf, chunk, ctypes.byref(n)) and n.value:
                        data = buf.raw[:n.value]
                        total += n.value
                        for m in cand_pat.finditer(data):
                            s = m.group().decode('ascii')
                            if s not in seen:
                                seen[s] = None
                        pos += n.value
                    else:
                        pos += 65536
            addr = base + size
            if addr >= 0x7FFFFFFF0000:
                break
        k32.CloseHandle(h)
        print('  已扫描 %d MB, 候选 %d 个' % (total // 1048576, len(seen)), flush=True)
    return list(seen), total


def find_key(clear_db_path, pattern=r'(?<![!-~])[!-~]{16}(?![!-~])'):
    cands, _ = scan_qq_memory(__import__('re').compile(pattern.encode()))
    print('  共 %d 个候选, 开始验证...' % len(cands), flush=True)

    # 屏蔽 sqlcipher 失败时刷屏的 C 层日志
    try:
        saved = os.dup(2)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)
    except Exception:
        saved = None
    found = None
    t0 = time.time()
    try:
        for i, k in enumerate(cands):
            try:
                conn = open_sqlcipher(clear_db_path, k)
                conn.close()
                found = k
                print('  命中密钥(第 %d/%d 个候选, %.1fs)' % (i + 1, len(cands), time.time() - t0))
                break
            except Exception:
                pass
    finally:
        if saved is not None:
            os.dup2(saved, 2)
            os.close(saved)
    return found


# ---------------------------------------------------------------- protobuf
def _vi(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7f) << s
        if not x & 0x80:
            return r, i
        s += 7
        if s > 70:
            raise ValueError('varint too long')


def pb_fields(b):
    """宽松解析 protobuf: [(field_no, wire_type, value)]; 坏数据直接截断"""
    out = []
    i, n = 0, len(b)
    while i < n:
        try:
            tag, i = _vi(b, i)
            f, w = tag >> 3, tag & 7
            if f == 0:
                break
            if w == 0:
                v, i = _vi(b, i)
            elif w == 1:
                v = b[i:i + 8]; i += 8
            elif w == 2:
                ln, i = _vi(b, i)
                v = b[i:i + ln]; i += ln
            elif w == 5:
                v = b[i:i + 4]; i += 4
            else:
                break
            out.append((f, w, v))
        except Exception:
            break
    return out


def _utf8(v):
    try:
        s = v.decode('utf-8')
        return s if all(ch.isprintable() or ch in '\n\r\t' for ch in s) else None
    except Exception:
        return None


def _elem_text(eb, depth=0):
    """一条 element protobuf -> 文本"""
    if depth > 4:
        return ''
    fs = pb_fields(eb)
    nums, by = {}, {}
    for f, w, v in fs:
        by.setdefault(f, []).append((w, v))
        if w == 0:
            nums.setdefault(f, v)
    ty = nums.get(45002, -1)

    def texts(field):
        return [s for w, v in by.get(field, ()) if w == 2 for s in [_utf8(v)] if s]

    if ty == 1:                                   # 纯文本
        return ''.join(texts(45101))
    if ty == 7:                                   # 引用回复
        parts = []
        for w, v in by.get(47423, ()):            # 被引用的原消息
            if w == 2:
                t = _elem_text(v, depth + 1)
                if t:
                    parts.append(t)
        reply = ' / '.join(parts)
        # 回复自身的文本在 47423 之后的普通元素里(同一个外层包)
        return ('[回复 %s]' % reply) if reply else ''
    if ty == 2:
        return '[图片]'
    if ty == 3 or ty == 6:
        return '[文件]'
    if ty == 4:
        return '[语音]'
    if ty == 5:
        return '[视频]'
    if ty == 8:
        return '[戳一戳]'
    if ty == 21:
        t = texts(48153) or texts(48157)
        return '[通话] %s' % (t[0] if t else '')
    if ty == 11:                                  # 表情包
        t = texts(80900)
        return t[0] if t else '[表情]'
    if ty == 14:                                  # 伪 markdown 图文 (文本是 % 编码)
        raw = texts(48701)
        if raw:
            dec = urllib.parse.unquote(raw[0])
            if any('\u4e00' <= c <= '\u9fff' for c in dec):
                return '[图文] ' + dec[:80]
        return '[图文]'
    if ty == 16:
        return '[卡片消息]'
    if ty == 17:
        t = texts(48751)
        return ('[表情回应] ' + t[0]) if t else '[表情回应]'
    if ty == 10:                                  # markdown 卡片
        raw = texts(47901)
        if raw:
            try:
                obj = json.loads(raw[0])
                md = obj.get('markdown') or obj.get('content') or ''
                m = __import__('re').search(r'"markdown"\s*:\s*"((?:[^"\\]|\\.)*)"', raw[0])
                if m and not md:
                    md = json.loads('"%s"' % m.group(1))
                if md:
                    return '[Markdown] ' + md[:100].replace('\n', ' ')
            except Exception:
                pass
        return '[Markdown]'
    if ty == 9:
        return '[分享]'
    # 兜底: 找任何像正文的字段
    for f in (45101, 48153, 47713, 48751):
        t = texts(f)
        if t:
            return ''.join(t[:1])
    return '[消息]'


def body_text(blob):
    if not blob:
        return ''
    if isinstance(blob, str):
        blob = blob.encode('utf-8', 'ignore')
    blob = bytes(blob)
    parts = []
    for f, w, v in pb_fields(blob):
        if w == 2 and isinstance(v, (bytes, bytearray)):
            # 可能是 element(45002) 或 40800 包裹的一层
            inner = pb_fields(v)
            if inner and any(x == 45002 for x, ww, vv in inner if ww == 0):
                t = _elem_text(v)
            else:
                t = body_text(v)
            if t:
                parts.append(t)
    return ''.join(parts)


# ---------------------------------------------------------------- 读库
def load_names(tmp, db_dir, key):
    """群名 + 昵称映射"""
    group_names, names = {}, {}
    for fn, queries in (
        ('group_info.db', [('group_list', ('60001', '60007'), lambda code, name: group_names.__setitem__(int(code), name))]),
        ('profile_info.db', [('profile_info_v6', ('1002', '20002'), lambda uin, nick: names.__setitem__(int(uin), nick))]),
    ):
        src = Path(db_dir) / fn
        if not src.exists():
            continue
        clear = Path(tmp) / (fn + '.clear')
        strip_header(src, clear)
        try:
            conn = open_sqlcipher(clear, key)
            for table, (ka, kb), cb in queries:
                try:
                    for row in conn.execute('select "%s","%s" from "%s"' % (ka, kb, table)):
                        if row[0] and row[1]:
                            cb(row[0], row[1] if isinstance(row[1], str) else str(row[1], 'utf-8', 'replace'))
                except Exception:
                    pass
            conn.close()
        except Exception:
            pass
    return group_names, names


def export_all(db_dir, key, out_dir, top=0):
    tmp = tempfile.mkdtemp(prefix='qqw_')
    try:
        clear = Path(tmp) / 'nt_msg.clear'
        strip_header(Path(db_dir) / 'nt_msg.db', clear)
        conn = open_sqlcipher(clear, key)

        group_names, names = load_names(tmp, db_dir, key)

        # 自己 QQ 号: 私聊里 40033 出现过但不作为 40030(对端) 出现的号
        senders = {r[0] for r in conn.execute('select distinct "40033" from c2c_msg_table')}
        peers = {r[0] for r in conn.execute('select distinct "40030" from c2c_msg_table')}
        me = (senders - peers) or {0}
        me = max(me, key=lambda u: conn.execute('select count(*) from c2c_msg_table where "40033"=?', (u,)).fetchone()[0])
        my_name = names.get(me) or ('我(%d)' % me)

        convs = collections.defaultdict(list)   # key -> [(ts, sender, text)]

        # 群聊
        for gid, sender, ts, nick, blob in conn.execute(
                'select "40027","40033","40050","40093","40800" from group_msg_table order by "40050"'):
            if not ts:
                continue
            text = body_text(blob)
            if not text:
                continue
            if sender == 0:
                continue  # 系统消息
            uname = nick if nick and isinstance(nick, str) and nick.strip() else (names.get(sender) or 'QQ%d' % sender)
            convs[('群聊', gid)].append((ts, '%s(%d)' % (uname, sender), text))

        # 私聊
        for peer, sender, ts, nick, blob in conn.execute(
                'select "40030","40033","40050","40093","40800" from c2c_msg_table order by "40050"'):
            if not ts:
                continue
            text = body_text(blob)
            if not text:
                continue
            if sender == me:
                sname = '%s(%d)' % (my_name, me)
            else:
                pname = (nick if nick and isinstance(nick, str) and nick.strip() else None) or names.get(peer) or 'QQ%d' % peer
                sname = '%s(%d)' % (pname, peer)
            convs[('私聊', peer)].append((ts, sname, text))
        conn.close()

        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        items = sorted(convs.items(), key=lambda kv: -len(kv[1]))
        if top and top > 0:
            items = items[:top]
        total_msgs = 0
        print('\n导出 %d 个会话 -> %s' % (len(items), out))
        for (kind, cid), msgs in items:
            if kind == '群聊':
                title = group_names.get(cid) or ('群%d' % cid)
                fname = 'QQ_群聊_%s.txt' % _safe(title)
            else:
                title = names.get(cid) or ('QQ%d' % cid)
                fname = 'QQ_私聊_%s.txt' % _safe(title)
            path = out / fname
            with open(path, 'w', encoding='utf-8') as f:
                for ts, sname, text in msgs:
                    t = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
                    f.write('%s %s: %s\n' % (t, sname, text.replace('\r', '')))
            total_msgs += len(msgs)
            print('  %-6s %-28s %5d 条  %s' % (kind, title[:28], len(msgs), fname))
        print('\n合计 %d 条消息。把 txt 拖进 ChatLog Wrapped 就能出年度报告。' % total_msgs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _safe(s):
    for c in '\\/:*?"<>|\r\n\t':
        s = s.replace(c, '_')
    return s.strip()[:40] or '未命名'


# ---------------------------------------------------------------- 入口
def guess_db_dirs():
    """所有账号的 nt_db 目录, 按 nt_msg.db 修改时间从新到旧"""
    home = Path.home()
    roots = [home / 'Documents' / 'Tencent Files', home / '文档' / 'Tencent Files',
             Path('C:/Tencent Files'), Path('D:/Tencent Files')]
    for d in 'EFGHIJKLMNOPQRSTUVWXYZ':
        roots.append(Path('%s:/Tencent Files' % d))
    found = []
    for r in roots:
        if r.is_dir():
            for sub in r.iterdir():
                db = sub / 'nt_qq' / 'nt_db'
                if (db / 'nt_msg.db').exists():
                    found.append(db)
    found.sort(key=lambda d: (d / 'nt_msg.db').stat().st_mtime, reverse=True)
    return found


def main():
    ap = argparse.ArgumentParser(description='QQ(NTQQ) 聊天记录导出 -> ChatLog Wrapped')
    ap.add_argument('--db-dir', default='', help='nt_db 目录, 默认自动找本机 QQ 数据')
    ap.add_argument('--out', default='wrapped_export', help='输出目录, 默认 ./wrapped_export')
    ap.add_argument('--key', default='', help='已知 SQLCipher 密钥(16 位), 不给就自动从 QQ 内存找')
    ap.add_argument('--top', type=int, default=0, help='只导出消息最多的前 N 个会话, 默认全部')
    args = ap.parse_args()

    cands = [Path(args.db_dir)] if args.db_dir else guess_db_dirs()
    cands = [d for d in cands if (d / 'nt_msg.db').exists()]
    if not cands:
        print('没找到 nt_msg.db, 请用 --db-dir 指定 (…/nt_qq/nt_db)')
        sys.exit(1)
    print('候选 QQ 数据库:', ', '.join(str(d) for d in cands))

    tmp = tempfile.mkdtemp(prefix='qqw_')
    cleared = {}
    try:
        for d in cands:
            c = Path(tmp) / ('nt_msg_%s.clear' % d.parent.parent.name)
            strip_header(d / 'nt_msg.db', c)
            cleared[d] = c
        key = args.key.strip()
        db_dir = None
        if key:
            for d, c in cleared.items():
                try:
                    open_sqlcipher(c, key).close()
                    db_dir = d
                    break
                except Exception:
                    pass
            if not db_dir:
                print('密钥打不开任何一个 nt_msg.db')
                sys.exit(1)
        else:
            print('扫描 QQ 进程内存找密钥...')
            key = find_key(cleared[cands[0]])
            if not key:
                print('没能在 QQ 内存里找到密钥。确认 QQ 已登录并正在运行(NTQQ), 或换 --key。')
                sys.exit(1)
            db_dir = cands[0]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print('使用数据库:', db_dir)
    export_all(db_dir, key, args.out, args.top)


if __name__ == '__main__':
    if os.name != 'nt':
        print('本脚本只支持 Windows (需要读取 QQ.exe 内存)')
        sys.exit(1)
    main()