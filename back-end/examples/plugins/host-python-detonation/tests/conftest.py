import sys
from pathlib import Path

# main.py lives in the plugin directory, not a package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
