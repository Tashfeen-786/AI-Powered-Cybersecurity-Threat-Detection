from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app import app
from src.data.nsl_kdd import FEATURE_NAMES,load_splits


def client():
    app.config.update(TESTING=True)
    c=app.test_client(); c.get('/guest'); return c


def test_health_and_guest_access():
    c=client()
    assert c.get('/health').status_code == 200
    assert c.get('/dashboard').status_code == 200
    assert b'Mohammad Tashfeen' in c.get('/profile').data


def test_predict_rejects_missing_features():
    c=client(); r=c.post('/api/predict',json={'duration':0})
    assert r.status_code == 422
    assert b'Missing required feature' in r.data


def test_predict_accepts_valid_event():
    train,_=load_splits(ROOT/'data/raw')
    event={k:(train.iloc[0][k].item() if hasattr(train.iloc[0][k], 'item') else train.iloc[0][k]) for k in FEATURE_NAMES}; event['event_id']='TEST-API-VALID'
    r=client().post('/api/predict',json=event)
    assert r.status_code == 200
    data=r.get_json(); assert data['event_id']=='TEST-API-VALID'; assert 'anomaly_score' in data


def test_simulation_endpoint_runs_safe_scenario():
    r=client().post('/api/simulation/run',json={'scenario':'login','count':3})
    assert r.status_code == 200
    data=r.get_json(); assert data['synthetic'] is True; assert len(data['results']) == 3


def test_predict_rejects_malformed_json_and_wrong_type():
    c=client()
    assert c.post('/api/predict',data='{',content_type='application/json').status_code == 400
    train,_=load_splits(ROOT/'data/raw')
    event={k:(train.iloc[0][k].item() if hasattr(train.iloc[0][k], 'item') else train.iloc[0][k]) for k in FEATURE_NAMES}
    event['src_bytes']='not-a-number'
    assert c.post('/api/predict',json=event).status_code == 422


def test_alert_status_validation():
    c=client()
    rows=c.get('/api/alerts').get_json()
    if rows:
        aid=rows[0]['alert_id']
        assert c.patch('/api/alerts/'+aid,json={'status':'Investigating'}).status_code == 200
        assert c.patch('/api/alerts/'+aid,json={'status':'not-valid'}).status_code == 422
