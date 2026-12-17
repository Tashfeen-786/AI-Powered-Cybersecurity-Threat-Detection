#!/usr/bin/env python
from pathlib import Path
import sys, json
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.models.train import train_all
if __name__ == '__main__':
    result = train_all(force=True)
    print(json.dumps({'status':'trained','models':list(result['models'])}, indent=2))
