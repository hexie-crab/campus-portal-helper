#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
if ! /usr/bin/python3 -I __main__.py --check; then
    /usr/bin/kdialog --sorry '请检查 Python 3.11+、python3-tkinter、python3-gobject、NetworkManager 和密码库工具。'
    exit 1
fi
exec /usr/bin/python3 -I __main__.py
