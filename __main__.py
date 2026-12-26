"""Local launcher, also usable directly as a Python zip application."""
import sys
from pathlib import Path
if Path(__file__).is_file():
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from src.app import main
raise SystemExit(main(sys.argv[1:]))
