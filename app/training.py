"""Датасет и обучение цифрового двойника SAST-анализатора (ЛР№5)."""
import json
import math
import os
import random
import re
import sqlite3
import time

import joblib
import pandas as pd
from sklearn.linear_model import LinearRegression
from sklearn.metrics import (mean_absolute_error, mean_squared_error,
                             r2_score)
from sklearn.model_selection import KFold, cross_val_score, train_test_split

from .features import FEATURES, TARGET, build_features

PATTERNS = [
    r"(execute|query)\s*\(.*(\+|%|f['\"]).*",
    r"innerHTML\s*=|document\.write\(",
    r"\beval\s*\(",
    r"(password|passwd|secret)\s*=\s*['\"].+['\"]",
]
CLEAN = ["import os", "x = 1", "def handler(request):",
         "    return render(request, context)", "total += item.price",
         "# comment about the business logic of this module"]
VULNERABLE = ['password = "admin123"', "result = eval(user_input)",
              'cursor.execute("SELECT * FROM t WHERE id=" + uid)',
              "element.innerHTML = data"]


def measure_scan_ms(num_rules, num_lines, share, rnd, repeats=3):
    """Реальный замер: regex-проход по коду и запись находок в SQLite."""
    patterns = list(PATTERNS[:num_rules])
    patterns += [rf"\bunsafe_call_{i}\s*\("
                 for i in range(num_rules - len(patterns))]
    lines = [rnd.choice(VULNERABLE if rnd.random() < share else CLEAN)
             for _ in range(num_lines)]
    best, findings = float("inf"), 0
    for _ in range(repeats):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE findings(line INT, snippet TEXT)")
        start = time.perf_counter()
        findings = 0
        for number, line in enumerate(lines, start=1):
            for pattern in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    db.execute("INSERT INTO findings VALUES (?, ?)",
                               (number, line))
                    findings += 1
        db.commit()
        best = min(best, (time.perf_counter() - start) * 1000)
        db.close()
    return best, findings


def build_dataset(n=1000, seed=42):
    """1000 сканирований со случайными параметрами и замером времени."""
    rnd = random.Random(seed)
    rows = []
    for _ in range(n):
        num_rules = rnd.randint(4, 100)
        num_lines = rnd.randint(10, 1000)
        share = rnd.uniform(0.0, 0.4)
        ms, findings = measure_scan_ms(num_rules, num_lines, share, rnd)
        rows.append((num_rules, num_lines, findings, round(ms, 4)))
    return pd.DataFrame(rows, columns=FEATURES + [TARGET])


def synthetic_dataset(n=1000, seed=42):
    """Детерминированные данные для тестов (без замеров времени)."""
    rnd = random.Random(seed)
    rows = []
    for _ in range(n):
        rules, lines = rnd.randint(4, 100), rnd.randint(10, 1000)
        found = rnd.randint(0, int(lines * 0.4))
        ms = (0.5 + 0.0004 * rules * lines + 0.002 * found
              + rnd.gauss(0, 0.5))
        rows.append((rules, lines, found, max(0.05, ms)))
    return pd.DataFrame(rows, columns=FEATURES + [TARGET])


def train(data, model_path, metrics_path=None, interaction=True):
    """Обучение 80/20, метрики на тесте и 5-блочная кросс-валидация."""
    x = build_features(data, interaction)
    y = data[TARGET]
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, shuffle=True, random_state=42)
    model = LinearRegression().fit(x_train, y_train)
    predicted = model.predict(x_test)
    folds = KFold(n_splits=5, shuffle=True, random_state=42)
    cv = cross_val_score(LinearRegression(), x, y, cv=folds, scoring="r2")
    metrics = {
        "r2_test": r2_score(y_test, predicted),
        "r2_train": r2_score(y_train, model.predict(x_train)),
        "r2_cv_mean": cv.mean(),
        "r2_cv_std": cv.std(),
        "mae_ms": mean_absolute_error(y_test, predicted),
        "rmse_ms": math.sqrt(mean_squared_error(y_test, predicted)),
        "mean_time_ms": y.mean(),
        "intercept": model.intercept_,
        "coef": dict(zip(x.columns, model.coef_)),
        "train_size": len(x_train),
        "test_size": len(x_test),
    }
    os.makedirs(os.path.dirname(model_path) or ".", exist_ok=True)
    joblib.dump(model, model_path)
    if metrics_path:
        with open(metrics_path, "w", encoding="utf-8") as file:
            json.dump(metrics, file, indent=2, default=float)
    return model, metrics, (y_test, predicted)
