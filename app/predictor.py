"""Загрузка модели (с кэшем) и расчёт прогноза."""
import os
from functools import lru_cache

import joblib
import pandas as pd

from .features import FEATURES, build_features

DEFAULT_MODEL_PATH = "model/scan_time_model.joblib"


class ModelNotReadyError(RuntimeError):
    """Файл обученной модели не найден."""


def model_path():
    return os.getenv("MODEL_PATH", DEFAULT_MODEL_PATH)


@lru_cache(maxsize=2)
def load_model(path):
    if not os.path.exists(path):
        raise ModelNotReadyError(
            "Модель не найдена. Выполните: python scripts/train_model.py")
    return joblib.load(path)


def predict_time_ms(num_rules, num_lines, num_findings):
    model = load_model(model_path())
    row = pd.DataFrame([[num_rules, num_lines, num_findings]],
                       columns=FEATURES)
    return max(0.0, float(model.predict(build_features(row))[0]))
