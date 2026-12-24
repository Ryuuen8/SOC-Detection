import sys
import os
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Active-response tests only enqueue allowlisted tasks in isolated test Redis.
os.environ["ALLOW_ACTIVE_RESPONSE"] = "true"
