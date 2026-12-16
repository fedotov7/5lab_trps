"""Обучение модели. Запуск: python scripts/train_model.py [--regenerate]"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd  # noqa: E402

from app.training import build_dataset, train  # noqa: E402

DATA = "model/dataset.csv"
MODEL = "model/scan_time_model.joblib"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--regenerate", action="store_true",
                        help="заново замерить 1000 примеров")
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()
    os.makedirs("model", exist_ok=True)
    if args.regenerate or not os.path.exists(DATA):
        print("Замер 1000 примеров (несколько минут)...")
        build_dataset().to_csv(DATA, index=False)
    data = pd.read_csv(DATA)
    _, base, _ = train(data, MODEL, interaction=False)
    _, m, (actual, predicted) = train(data, MODEL, "model/metrics.json")
    print(f"Примеров: {len(data)} (обучение {m['train_size']}, "
          f"тест {m['test_size']})")
    print(f"Базовая модель (3 признака):  R2={base['r2_test']:.3f}  "
          f"MAE={base['mae_ms']:.3f} мс")
    print(f"С признаком rule_checks:      R2={m['r2_test']:.3f}  "
          f"MAE={m['mae_ms']:.3f} мс  RMSE={m['rmse_ms']:.3f} мс")
    print(f"Кросс-валидация (cv=5):       R2={m['r2_cv_mean']:.3f} "
          f"+/- {m['r2_cv_std']:.3f}")
    print(f"Среднее время сканирования:   {m['mean_time_ms']:.2f} мс")
    print(f"Свободный член: {m['intercept']:.5f}")
    for name, value in m["coef"].items():
        print(f"  {name:13s} {value:.7f}")
    if not args.no_plots:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.figure(figsize=(7, 6))
        plt.scatter(actual, predicted, s=14, alpha=0.7)
        top = max(actual.max(), predicted.max())
        plt.plot([0, top], [0, top], "r--", label="идеальный прогноз")
        plt.xlabel("Фактическое время, мс")
        plt.ylabel("Прогноз модели, мс")
        plt.title(f"Прогноз против факта (R² = {m['r2_test']:.3f})")
        plt.legend()
        plt.tight_layout()
        plt.savefig("model/pred_vs_actual.png", dpi=150)
    print(f"Модель сохранена: {MODEL}")


if __name__ == "__main__":
    main()
