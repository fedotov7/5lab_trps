"""Генератор нагрузки для наполнения графиков Grafana.

Запуск:  python scripts/generate_traffic.py            (60 секунд)
         python scripts/generate_traffic.py --seconds 120
"""
import argparse
import json
import time
import urllib.error
import urllib.request
import uuid

BASE = "http://localhost:8000"

SAMPLE_CODE = (
    "import os\n"
    'password = "admin123"\n'
    "result = eval(user_input)\n"
    'cursor.execute("SELECT * FROM users WHERE id=" + uid)\n'
)


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as err:
        return err.code, None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()

    deadline = time.time() + args.seconds
    step = 0
    while time.time() < deadline:
        step += 1
        status, project = call("POST", "/projects/", {"name": f"load-{uuid.uuid4().hex[:8]}"})
        pid = project["id"] if project else None
        if pid:
            call("POST", f"/projects/{pid}/scans", {"code": SAMPLE_CODE})
            call("GET", f"/projects/{pid}/scans")
            call("GET", f"/projects/{pid}")
        call("GET", "/projects/")
        call("GET", "/rules/")
        call("GET", "/health")
        # намеренные ошибки: 404, 409, 422
        call("GET", "/projects/999999")
        call("POST", "/rules/", {"name": f"bad-{uuid.uuid4().hex[:6]}", "pattern": "(("})
        call("POST", "/projects/", {"name": "load-duplicate"})
        call("POST", "/projects/", {"name": "load-duplicate"})
        if step % 5 == 0:
            print(f"шаг {step}: осталось {int(deadline - time.time())} с")
        time.sleep(0.5)
    print("Готово: графики в Grafana заполнены.")


if __name__ == "__main__":
    main()
