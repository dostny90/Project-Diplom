"""
Симулятор сетевого трафика для демонстрации системы.

Берёт реальные потоки из датасета CSE-CIC-IDS2018 и по одному отправляет их
в API (/predict), как будто они приходят из сети организации. Интерфейс в это
время показывает обнаруженные аномалии в реальном времени.

В обработанных CSV CIC-IDS2018 нет IP-адресов, поэтому симулятор подставляет
демонстрационные адреса: обычный трафик — из локальной сети 192.168.1.0/24,
атаки — с нескольких «внешних» адресов, свой адрес на каждый тип атаки.
Настоящая метка из датасета передаётся в поле Label, чтобы на экране можно
было сравнить ответ модели с правдой.

Запуск (из корня проекта, сервис должен быть запущен):
    python simulator/replay.py
    python simulator/replay.py --rate 5 --count 300
    python simulator/replay.py --file data/02-15-2018.csv --attack-share 0.3

Только стандартная библиотека Python — ничего дополнительно ставить не нужно.
"""
import argparse
import csv
import json
import math
import random
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_FILE = Path(__file__).with_name("demo_flows.csv")

# «Атакующие» адреса для каждого типа атаки (из документационных диапазонов RFC 5737)
ATTACKERS = {
    "FTP-BruteForce": "203.0.113.10",
    "SSH-Bruteforce": "203.0.113.11",
    "DoS attacks-GoldenEye": "198.51.100.20",
    "DoS attacks-Slowloris": "198.51.100.21",
    "DDOS attack-HOIC": "198.51.100.30",
    "DDOS attack-LOIC-UDP": "198.51.100.31",
    "Bot": "192.0.2.50",
}
SERVER_IP = "192.168.1.10"  # «сервер организации», который атакуют
SKIP = {"Timestamp", "Flow ID", "Src IP", "Dst IP", "Src Port"}


def to_number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return int(number) if number.is_integer() else number


def load_flows(path):
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = []
        for row in reader:
            row = {k.strip(): v for k, v in row.items() if k}
            if row.get("Label") in (None, "", "Label"):
                continue  # повторный заголовок внутри файла
            rows.append(row)
    if not rows:
        raise SystemExit(f"В {path} нет потоков")
    return rows


def build_flow(row, rng):
    label = row["Label"].strip()
    flow = {}
    for key, value in row.items():
        if key in SKIP or key == "Label":
            continue
        number = to_number(value)
        if number is not None:
            flow[key] = number
    if label == "Benign":
        flow["Src IP"] = f"192.168.1.{rng.randint(20, 220)}"
        flow["Dst IP"] = SERVER_IP if rng.random() < 0.5 else f"10.0.0.{rng.randint(1, 50)}"
    else:
        flow["Src IP"] = ATTACKERS.get(label, "203.0.113.99")
        flow["Dst IP"] = SERVER_IP
    flow["Src Port"] = rng.randint(1024, 65535)
    flow["Timestamp"] = datetime.now(timezone.utc).isoformat()
    flow["Label"] = label
    return flow


def post(url, flow):
    req = urllib.request.Request(
        url, data=json.dumps(flow).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description="Отправляет потоки CIC-IDS2018 в API детекции аномалий")
    ap.add_argument("--url", default="http://127.0.0.1:8000", help="адрес API")
    ap.add_argument("--file", default=str(DEFAULT_FILE), help="CSV с потоками CIC-IDS2018")
    ap.add_argument("--rate", type=float, default=2.0, help="потоков в секунду")
    ap.add_argument("--count", type=int, default=0, help="сколько потоков отправить (0 — бесконечно)")
    ap.add_argument("--attack-share", type=float, default=0.2,
                    help="доля атак в отправляемом трафике (0–1)")
    ap.add_argument("--seed", type=int, default=None, help="зерно случайности для повторяемого прогона")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    rows = load_flows(args.file)
    benign = [r for r in rows if r["Label"].strip() == "Benign"]
    attacks = [r for r in rows if r["Label"].strip() != "Benign"]
    print(f"Загружено {len(rows)} потоков: норма {len(benign)}, атаки {len(attacks)}")
    print(f"Отправка в {args.url}/predict, {args.rate} поток/с. Остановить: Ctrl+C\n")

    url = args.url.rstrip("/") + "/predict"
    stats = {"sent": 0, "tp": 0, "tn": 0, "fp": 0, "fn": 0}
    try:
        while not args.count or stats["sent"] < args.count:
            pool = attacks if attacks and (not benign or rng.random() < args.attack_share) else benign
            flow = build_flow(rng.choice(pool), rng)
            try:
                result = post(url, flow)
            except urllib.error.HTTPError as exc:
                print(f"Ошибка API {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}")
                time.sleep(2)
                continue
            except (urllib.error.URLError, TimeoutError) as exc:
                print(f"API недоступен ({exc}). Запущен ли сервис? Повтор через 3 с...")
                time.sleep(3)
                continue

            truth = flow["Label"] != "Benign"
            said = bool(result.get("is_anomaly"))
            key = ("tp" if said else "fn") if truth else ("fp" if said else "tn")
            stats[key] += 1
            stats["sent"] += 1
            mark = {"tp": "АТАКА поймана", "tn": "норма", "fp": "ЛОЖНАЯ тревога", "fn": "ПРОПУСК атаки"}[key]
            saved = "" if result.get("saved") else "  (не сохранено: база не настроена)"
            print(f"#{stats['sent']:5d} {flow['Src IP']:>15} -> {flow['Dst IP']:<13} "
                  f"{flow['Label']:<24} модель: {result.get('status'):<7} "
                  f"{result.get('confidence', 0):6.2f}%  {mark}{saved}")
            time.sleep(1 / args.rate if args.rate > 0 else 0)
    except KeyboardInterrupt:
        pass

    n = stats["sent"]
    if n:
        acc = (stats["tp"] + stats["tn"]) / n
        print(f"\nОтправлено {n}: верно {acc:.1%}, поймано атак {stats['tp']}, "
              f"ложных тревог {stats['fp']}, пропусков {stats['fn']}")


if __name__ == "__main__":
    sys.exit(main())
