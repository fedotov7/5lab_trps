"""Маршруты цифрового двойника SAST-анализатора (ЛР№5)."""
import os

import pandas as pd
from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse
from prometheus_client import Counter
from pydantic import BaseModel, Field, model_validator

from .predict_page import PAGE
from .predictor import ModelNotReadyError, predict_time_ms

SLA_MS = 500.0
DATASET_PATH = "model/dataset.csv"
PREDICTIONS = Counter("sast_predictions_total",
                      "Число прогнозов цифрового двойника")
router = APIRouter(tags=["digital-twin"])


class PredictRequest(BaseModel):
    num_rules: int = Field(ge=1, le=500, examples=[20])
    num_lines: int = Field(ge=1, le=10000, examples=[500])
    num_findings: int = Field(ge=0, le=10000, examples=[25])

    @model_validator(mode="after")
    def check_findings(self):
        if self.num_findings > self.num_rules * self.num_lines:
            raise ValueError("num_findings не может превышать "
                             "num_rules * num_lines")
        return self


class PredictResponse(BaseModel):
    predicted_time_ms: float
    sla_ms: float
    within_sla: bool


def _predict(rules, lines, findings):
    try:
        return predict_time_ms(rules, lines, findings)
    except ModelNotReadyError as error:
        raise HTTPException(503, str(error))


@router.post("/predict", response_model=PredictResponse)
def predict(data: PredictRequest):
    # create endpoint for prediction of scan time using the model
    value = _predict(data.num_rules, data.num_lines, data.num_findings)
    PREDICTIONS.inc()
    return PredictResponse(predicted_time_ms=round(value, 3),
                           sla_ms=SLA_MS, within_sla=value <= SLA_MS)


@router.get("/predict/curve")
def curve(num_rules: int = 20, findings_share: float = 0.05):
    points = []
    for lines in range(50, 1001, 50):
        found = int(lines * findings_share)
        value = _predict(num_rules, lines, found)
        points.append({"x": lines, "y": round(value, 3)})
    return points


@router.get("/predict/data")
def training_points(limit: int = 300):
    if not os.path.exists(DATASET_PATH):
        return []
    data = pd.read_csv(DATASET_PATH).head(max(0, min(limit, 1000)))
    return data.to_dict(orient="records")


@router.get("/predict/view", response_class=HTMLResponse)
def view():
    return PAGE
