# SAST Analyzer API

Прототип статического анализатора безопасности (лабораторная работа №3, вариант 25).

Запуск: `docker compose up --build`, документация API: http://localhost:8000/docs

## ЛР№5: цифровой двойник

```
python scripts/train_model.py
uvicorn app.main:app --reload
```

Страница прогноза: http://localhost:8000/predict/view
