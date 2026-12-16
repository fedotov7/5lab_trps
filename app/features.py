"""Признаки модели цифрового двойника."""
FEATURES = ["num_rules", "num_lines", "num_findings"]
TARGET = "scan_time_ms"


def build_features(data, interaction=True):
    """Добавляет rule_checks = правила x строки: алгоритм O(L*R)."""
    x = data[FEATURES].copy()
    if interaction:
        x["rule_checks"] = x["num_rules"] * x["num_lines"]
    return x
