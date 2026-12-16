"""Тесты цифрового двойника (ЛР№5)."""
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.predictor import load_model, predict_time_ms
from app.training import synthetic_dataset, train

VALID = {"num_rules": 20, "num_lines": 500, "num_findings": 25}


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    path = tmp_path_factory.mktemp("model") / "model.joblib"
    data = synthetic_dataset()
    _, metrics, _ = train(data, str(path))
    return str(path), data, metrics


@pytest.fixture()
def api(trained, monkeypatch):
    monkeypatch.setenv("MODEL_PATH", trained[0])
    load_model.cache_clear()
    yield TestClient(app)
    load_model.cache_clear()


def test_dataset_structure(trained):
    data = trained[1]
    assert len(data) == 1000
    assert list(data.columns) == ["num_rules", "num_lines",
                                  "num_findings", "scan_time_ms"]
    assert (data["scan_time_ms"] > 0).all()


def test_model_quality(trained):
    metrics = trained[2]
    assert metrics["r2_test"] > 0.95
    assert metrics["mae_ms"] < 1.0
    assert metrics["test_size"] == 200


@pytest.mark.parametrize("field", ["num_rules", "num_lines"])
def test_prediction_grows(api, field):
    small = dict(VALID, **{field: 30})
    big = dict(VALID, **{field: 400})
    assert predict_time_ms(**big) > predict_time_ms(**small)


def test_predict_ok(api):
    response = api.post("/predict", json=VALID)
    assert response.status_code == 200
    assert response.json()["predicted_time_ms"] > 0
    assert response.json()["within_sla"] is True


@pytest.mark.parametrize("patch", [
    {"num_rules": 0}, {"num_lines": 20000}, {"num_findings": -1},
    {"num_rules": 1, "num_lines": 1, "num_findings": 5},
])
def test_predict_invalid_returns_422(api, patch):
    assert api.post("/predict", json=dict(VALID, **patch)).status_code == 422


def test_predict_without_model_returns_503(api, monkeypatch, tmp_path):
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "missing.joblib"))
    load_model.cache_clear()
    assert api.post("/predict", json=VALID).status_code == 503


def test_curve(api):
    points = api.get("/predict/curve?num_rules=20").json()
    assert len(points) == 20
    assert points[-1]["y"] > points[0]["y"]


def test_training_points(api):
    response = api.get("/predict/data?limit=5")
    assert response.status_code == 200
    assert len(response.json()) <= 5


def test_view_page(api):
    response = api.get("/predict/view")
    assert response.status_code == 200
    assert "<canvas" in response.text
