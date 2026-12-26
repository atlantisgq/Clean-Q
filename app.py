"""Clean-Q —— AI 桌面端保守清理与文件管理器启动入口。"""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from ai_cleaner.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], workspace_dir=ROOT_DIR))
