"""Seed the local database with results produced by the real model and safe simulations."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
from src.detection.engine import get_engine
from src.simulation.scenarios import run_scenario
from src import db

def main():
    db.init_db(); engine=get_engine()
    # Seed a balanced, labelled demo view once; all values come from actual execution.
    for scenario, count in [('normal',4),('dos',5),('high_frequency',4),('login',6),('anomaly',4)]:
        run=run_scenario(engine, scenario, count)
        for result in run['results']:
            db.save_event(result, scenario)
            if result.get('prediction')=='Suspicious' or result.get('status')=='Anomalous': db.save_alert(result, scenario)
        db.save_simulation(run)
    print(db.dashboard_metrics())
if __name__=='__main__': main()
