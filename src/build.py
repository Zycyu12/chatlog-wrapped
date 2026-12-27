# -*- coding: utf-8 -*-
"""构建 ChatLogWrapped.exe: 把 index.html 内嵌进单文件 Python, 再 PyInstaller 打包"""
import base64
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

html = (HERE / 'index.html').read_bytes()
tpl = (HERE / 'app_template.py').read_text(encoding='utf-8')
out = tpl.replace('__INDEX_B64__', base64.b64encode(html).decode('ascii'))
(HERE / 'ChatLogWrapped.py').write_text(out, encoding='utf-8')
print('生成', HERE / 'ChatLogWrapped.py')

cmd = [sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onefile', '--noconsole',
       '--name', 'ChatLogWrapped',
       '--distpath', str(ROOT), '--workpath', str(HERE / 'build'), '--specpath', str(HERE / 'build'),
       '--collect-all', 'sqlcipher3',
       '--hidden-import', 'sqlcipher3', '--hidden-import', 'sqlcipher3.dbapi2',
       '--collect-submodules', 'webview', '--collect-all', 'webview',
       '--hidden-import', 'clr', '--hidden-import', 'clr_loader',
       '--hidden-import', 'webview.platforms.edgechromium',
       '--hidden-import', 'webview.platforms.winforms',
       str(HERE / 'ChatLogWrapped.py')]
print(' '.join(cmd))
subprocess.check_call(cmd)
print('完成:', ROOT / 'ChatLogWrapped.exe')