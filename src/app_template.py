# -*- coding: utf-8 -*-
"""
ChatLog Wrapped 桌面版 —— 双击后：
  1. 在 127.0.0.1 找一个空闲端口，启动临时本地服务
  2. 自动用默认浏览器打开前端页面（任何现代浏览器都行）
  3. 后台自动扫描本机 QQ 内存取密钥 → 解密 nt_msg.db → 把会话列表提供给页面
  4. 用户在页面里点一个会话，或直接拖入 QQ/微信导出的 txt，立刻出年度报告

全程只读 QQ 数据、不联网、不写聊天记录到磁盘。
"""
import base64
import ctypes
import ctypes.wintypes as wt
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import sqlcipher3
except ImportError:
    sqlcipher3 = None

INDEX_B64 = "__INDEX_B64__"
HEADER_LEN = 1024
PRAGMAS = (
    'PRAGMA cipher_page_size = 4096;',
    'PRAGMA kdf_iter = 4000;',
    'PRAGMA cipher_hmac_algorithm = HMAC_SHA1;',
    'PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;',
)

STATE = {'stage': 'starting', 'msg': '正在启动…', 'convs': []}
CHATS = {}          # id -> txt
LOCK = threading.Lock()


def set_state(**kw):
    with LOCK:
        STATE.update(kw)


# ---------------------------------------------------------------- SQLCipher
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

CAND_RE = re.compile(rb'(?<![!-~])[!-~]{16}(?![!-~])')


def qq_pids():
    try:
        out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq QQ.exe', '/FO', 'CSV', '/NH'],
                             capture_output=True, text=True, creationflags=0x08000000).stdout
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) > 1 and parts[0].lower() == 'qq.exe':
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def scan_qq_memory(progress=None):
    pids = qq_pids()
    if not pids:
        return []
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
                        for m in CAND_RE.finditer(data):
                            seen.setdefault(m.group().decode('ascii'), None)
                        pos += n.value
                    else:
                        pos += 65536
                    if progress:
                        progress(total >> 20, len(seen))
            addr = base + size
            if addr >= 0x7FFFFFFF0000:
                break
        k32.CloseHandle(h)
    return list(seen)


def find_key(clear_db, progress=None):
    cands = scan_qq_memory(progress)
    if not cands:
        return None
    if progress:
        progress(-1, len(cands))
    try:
        saved = os.dup(2)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)
    except Exception:
        saved = None
    found = None
    try:
        for k in cands:
            try:
                open_sqlcipher(clear_db, k).close()
                found = k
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

    if ty == 1:
        return ''.join(texts(45101))
    if ty == 7:
        parts = []
        for w, v in by.get(47423, ()):
            if w == 2:
                t = _elem_text(v, depth + 1)
                if t:
                    parts.append(t)
        reply = ' / '.join(parts)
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
    if ty == 11:
        t = texts(80900)
        return t[0] if t else '[表情]'
    if ty == 14:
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
    if ty == 10:
        raw = texts(47901)
        if raw:
            try:
                obj = json.loads(raw[0])
                md = obj.get('markdown') or obj.get('content') or ''
                if md:
                    return '[Markdown] ' + str(md)[:100].replace('\n', ' ')
            except Exception:
                pass
        return '[Markdown]'
    if ty == 9:
        return '[分享]'
    for f in (45101, 48153, 47713, 48751):
        t = texts(f)
        if t:
            return t[0]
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
            inner = pb_fields(v)
            if inner and any(x == 45002 for x, ww, vv in inner if ww == 0):
                t = _elem_text(v)
            else:
                t = body_text(v)
            if t:
                parts.append(t)
    return ''.join(parts)


# ---------------------------------------------------------------- 找到 QQ 库
def guess_db_dirs():
    home = Path.home()
    roots = [home / 'Documents' / 'Tencent Files', home / '文档' / 'Tencent Files',
             Path('C:/Tencent Files'), Path('D:/Tencent Files')]
    for d in 'EFGHIJKLMNOPQRSTUVWXYZ':
        try:
            roots.append(Path('%s:/Tencent Files' % d))
        except Exception:
            pass
    found = []
    for r in roots:
        if not r.is_dir():
            continue
        try:
            subs = list(r.iterdir())
        except Exception:
            continue
        for sub in subs:
            db = sub / 'nt_qq' / 'nt_db'
            if (db / 'nt_msg.db').exists():
                found.append(db)
    found.sort(key=lambda d: (d / 'nt_msg.db').stat().st_mtime, reverse=True)
    return found


def load_names(tmp, db_dir, key):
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
                            v = row[1] if isinstance(row[1], str) else str(row[1], 'utf-8', 'replace')
                            cb(row[0], v)
                except Exception:
                    pass
            conn.close()
        except Exception:
            pass
    return group_names, names


def _safe(s):
    for c in '\\/:*?"<>|\r\n\t':
        s = s.replace(c, '_')
    return s.strip()[:40] or '未命名'


def collect_chats(db_dir, key, tmp):
    """返回 [(id, kind, title, count, txt)]"""
    clear = Path(tmp) / 'nt_msg.clear'
    strip_header(Path(db_dir) / 'nt_msg.db', clear)
    conn = open_sqlcipher(clear, key)
    group_names, names = load_names(tmp, db_dir, key)

    senders = {r[0] for r in conn.execute('select distinct "40033" from c2c_msg_table')}
    peers = {r[0] for r in conn.execute('select distinct "40030" from c2c_msg_table')}
    me_set = (senders - peers) or {0}
    me = max(me_set, key=lambda u: conn.execute('select count(*) from c2c_msg_table where "40033"=?', (u,)).fetchone()[0])
    my_name = names.get(me) or ('我(%d)' % me)

    convs = {}
    for gid, sender, ts, nick, blob in conn.execute(
            'select "40027","40033","40050","40093","40800" from group_msg_table order by "40050"'):
        if not ts or sender == 0:
            continue
        text = body_text(blob)
        if not text:
            continue
        uname = nick if nick and isinstance(nick, str) and nick.strip() else (names.get(sender) or 'QQ%d' % sender)
        convs.setdefault(('群聊', gid), []).append(
            (ts, '%s(%d)' % (uname, sender), text))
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
        convs.setdefault(('私聊', peer), []).append((ts, sname, text))
    conn.close()

    out = []
    for (kind, cid), msgs in sorted(convs.items(), key=lambda kv: -len(kv[1])):
        if kind == '群聊':
            title = group_names.get(cid) or ('群%d' % cid)
            cid_s = 'g%d' % cid
        else:
            title = names.get(cid) or ('QQ%d' % cid)
            cid_s = 'c%d' % cid
        lines = []
        for ts, sname, text in msgs:
            t = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
            lines.append('%s %s: %s' % (t, sname, text.replace('\r', '')))
        days = len({datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d') for ts, _, _ in msgs})
        out.append((cid_s, kind, title, len(msgs), days, '\n'.join(lines) + '\n'))
    return out


def prepare():
    """后台线程: 找 KEY -> 解密 -> 填充 CHATS / STATE"""
    if os.name != 'nt':
        set_state(stage='error', msg='本程序只支持 Windows。你仍然可以拖入导出的 .txt 文件使用。')
        return
    if sqlcipher3 is None:
        set_state(stage='error', msg='缺少 sqlcipher3 组件（请使用打包好的 exe）。你仍然可以拖入 .txt 文件使用。')
        return
    cands = guess_db_dirs()
    if not cands:
        set_state(stage='error', msg='没有找到本机 QQ 数据（Tencent Files\\…\\nt_qq\\nt_db）。你仍然可以拖入 .txt 文件使用。')
        return
    tmp = tempfile.mkdtemp(prefix='clw_')
    try:
        cleared = {}
        for d in cands:
            c = Path(tmp) / ('nt_msg_%s.clear' % d.parent.parent.name)
            try:
                strip_header(d / 'nt_msg.db', c)
                cleared[d] = c
            except Exception:
                pass
        if not cleared:
            set_state(stage='error', msg='读取 QQ 数据库失败。你仍然可以拖入 .txt 文件使用。')
            return

        set_state(stage='scanning', msg='正在扫描 QQ 内存，寻找数据库密钥…（大约 1 分钟）')
        last = [0.0]

        def prog(mb, ncand):
            now = time.time()
            if now - last[0] < 0.8:
                return
            last[0] = now
            if mb >= 0:
                set_state(msg='正在扫描 QQ 内存… 已扫描 %d MB，候选密钥 %d 个' % (mb, ncand))
            else:
                set_state(stage='verifying', msg='扫描完成，共 %d 个候选，正在验证密钥…' % ncand)

        key = None
        db_dir = None
        for d in cleared:
            k = find_key(cleared[d], prog)
            if k:
                key, db_dir = k, d
                break
        if not key:
            set_state(stage='error', msg='没能从 QQ 内存找到密钥：请确认 QQ 已登录并正在运行，或重新打开 QQ 后再启动本程序。你仍然可以拖入 .txt 文件使用。')
            return

        set_state(stage='decrypting', msg='已拿到密钥，正在解密并解析聊天记录…')
        chats = collect_chats(db_dir, key, tmp)
        convs = []
        for i, (cid, kind, title, count, days, txt) in enumerate(chats):
            CHATS[cid] = txt
            convs.append({'id': cid, 'kind': kind, 'title': title, 'count': count, 'days': days})
        if not convs:
            set_state(stage='error', msg='解密成功，但库里没有可显示的消息。你仍然可以拖入 .txt 文件使用。')
            return
        set_state(stage='ready', msg='已读取 %d 个会话，共 %d 条消息' % (len(convs), sum(c['count'] for c in convs)), convs=convs)
    except Exception as e:
        set_state(stage='error', msg='读取 QQ 记录出错：%s。你仍然可以拖入 .txt 文件使用。' % str(e)[:120])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- 本地服务
FRONT_JS = r'''
/* ---- local app bridge (injected by ChatLogWrapped.exe) ---- */
const __localMode = (location.hostname === '127.0.0.1' || location.hostname === 'localhost');
if (__localMode) {
  const lb = document.createElement('div');
  lb.className = 'drop';
  lb.id = 'localbox';
  lb.innerHTML = '<div style="font-size:15px;font-weight:800;margin-bottom:10px">本机 QQ 聊天记录 <span style="font-size:11px;font-weight:500;color:#8b93b5">自动读取 · 只读 · 不上传</span></div>' +
    '<div id="lstatus" style="font-size:13px;color:#aab3d6;line-height:1.7">正在启动…</div>' +
    '<div id="llist" style="display:flex;flex-direction:column;gap:8px;margin-top:10px;max-height:260px;overflow:auto"></div>' +
    '<div style="margin-top:14px"><button id="lquit" class="ghost" style="font-size:12px;padding:6px 12px">退出程序</button></div>';
  $('#drop').parentNode.insertBefore(lb, $('#drop'));
  const lstatus = lb.querySelector('#lstatus'), llist = lb.querySelector('#llist');
  let lrendered = false;
  async function lp() {
    try {
      const s = await (await fetch('/api/state')).json();
      lstatus.textContent = s.msg || '';
      if (s.stage === 'ready' && !lrendered) {
        lrendered = true;
        s.convs.forEach(c => {
          const b = document.createElement('button');
          b.className = 'ghost';
          b.style.cssText = 'text-align:left;display:flex;justify-content:space-between;gap:8px;align-items:center;padding:10px 12px;font-size:13px';
          b.innerHTML = '<span>' + (c.kind === '群聊' ? '👥 ' : '💬 ') + c.title + '</span><span style="color:#8b93b5;font-size:12px;white-space:nowrap">' + c.count + ' 条</span>';
          b.onclick = async () => {
            lstatus.textContent = '正在载入「' + c.title + '」…';
            const r = await fetch('/api/chat/' + encodeURIComponent(c.id));
            if (!r.ok) { lstatus.textContent = '载入失败'; return; }
            const t = await r.text();
            lstatus.textContent = s.msg;
            start(parseChat(t));
          };
          llist.appendChild(b);
        });
      }
    } catch (e) {}
  }
  lp(); setInterval(lp, 900);
  lb.querySelector('#lquit').onclick = async () => { try { await fetch('/api/quit', {method: 'POST'}); } catch (e) {} window.close(); };
}
'''


def build_page():
    html = base64.b64decode(INDEX_B64).decode('utf-8')
    marker = "window.__exportCard = () => report && exportCard(report);"
    if marker in html:
        html = html.replace(marker, marker + "\n" + FRONT_JS)
    else:
        html = html.replace('</body>', '<script>' + FRONT_JS + '</script></body>')
    return html


PAGE = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if p.path == '/' or p.path == '/index.html':
            self._send(200, PAGE, 'text/html; charset=utf-8')
        elif p.path == '/api/state':
            with LOCK:
                data = json.dumps(STATE, ensure_ascii=False)
            self._send(200, data, 'application/json; charset=utf-8')
        elif p.path.startswith('/api/chat/'):
            cid = urllib.parse.unquote(p.path[len('/api/chat/'):])
            t = CHATS.get(cid)
            if t is None:
                self._send(404, 'not found', 'text/plain; charset=utf-8')
            else:
                self._send(200, t, 'text/plain; charset=utf-8')
        else:
            self._send(404, 'not found', 'text/plain; charset=utf-8')

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path == '/api/quit':
            self._send(200, 'bye', 'text/plain; charset=utf-8')
            threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start()
        else:
            self._send(404, 'not found', 'text/plain; charset=utf-8')


def free_port():
    import socket
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def open_window(url):
    """用系统自带的 WebView2 打开独立应用窗口（不借浏览器）。"""
    try:
        import webview
        webview.create_window('ChatLog Wrapped · 聊天记录年度报告', url,
                              width=1120, height=860, min_size=(820, 600),
                              background_color='#0b0a1f')
        webview.start()
        return True
    except Exception:
        return False


def main():
    global PAGE
    PAGE = build_page()
    port = free_port()
    srv = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=prepare, daemon=True).start()
    url = 'http://127.0.0.1:%d/' % port
    if '--no-open' not in sys.argv:
        if open_window(url):
            os._exit(0)
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()