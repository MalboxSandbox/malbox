import sys
from pathlib import Path

# main.py and configextractor_host.py live in the plugin directory, not a package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
