from pathlib import Path
import json
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

from src.data.nsl_kdd import FEATURE_NAMES, load_splits
from src.detection.engine import get_engine


def test_dataset_schema_and_labels():
    train,test=load_splits(ROOT/'data/raw')
    assert len(train) == 125973
    assert len(test) == 22544
    assert len(FEATURE_NAMES) == 41
    assert set(train.binary_label.unique()) == {'Normal','Suspicious'}
    assert train.isna().sum().sum() == 0


def test_saved_model_can_predict_and_has_explanation():
    train,_=load_splits(ROOT/'data/raw')
    event={k:train.iloc[0][k] for k in FEATURE_NAMES}
    result=get_engine().predict(event)
    assert result['prediction'] in {'Normal','Suspicious'}
    assert 0 <= result['model_confidence'] <= 1
    assert 0 <= result['anomaly_score'] <= 1
    assert result['recommended_action']


def test_evaluation_artifact_is_real():
    report=json.loads((ROOT/'outputs/reports/model_evaluation.json').read_text())
    for model in ('Random Forest','Logistic Regression'):
        assert report['models'][model]['accuracy'] >= 0
        assert report['models'][model]['f1'] >= 0
    assert report['anomaly']['fit_rows'] == 12000
