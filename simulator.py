# simulator.py
import random
from datetime import datetime, timedelta

def generate_traffic_batch(
    scenario="normal",
    steps=15,
    attack_count=10,
    ddos_min=1500, # минимальное кол-во пакетов
    ddos_max=3500 # максимальное кол-во пакетов 
):
    """
    Генерирует синтетические метаданные с настраиваемым числом атак и их силой.
    """
    logs = []
    base_time = datetime.now()

    normal_flows = [
        ("Абонент_1", "Базовая_станция", 443, "Сектор_А"),
        ("Абонент_2", "Базовая_станция", 443, "Сектор_Б"),
        ("Базовая_станция", "Маршрутизатор_ядра", 443, "Сектор_А"),
        ("Маршрутизатор_ядра", "Шлюз_БД", 5432, "ЦОД"),
        ("Маршрутизатор_ядра", "Сервер_управления", 443, "ЦОД"),
    ]

    # 1. Генерируем штатный трафик
    for i in range(steps):
        ts = (base_time + timedelta(seconds=i)).strftime("%H:%M:%S")
        src, dst, port, zone = random.choice(normal_flows)
        logs.append({
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "port": port,
            "zone": zone,
            "packets": random.randint(40, 120),
            "latency_ms": random.randint(4, 15),
            "is_attack": False,
            "attack_type": "none"
        })

    # 2. Генерируем ровно attack_count атак выбранного типа
    if scenario in ("ddos", "unauthorized_access"):
        for j in range(attack_count):
            ts = (base_time + timedelta(seconds=j % max(steps, 1))).strftime("%H:%M:%S")

            if scenario == "ddos":
                logs.append({
                    "timestamp": ts,
                    "src": "Абонент_1",
                    "dst": "Базовая_станция",
                    "port": 80,
                    "zone": "Сектор_А",
                    "packets": random.randint(ddos_min, ddos_max),
                    "latency_ms": random.randint(350, 900),
                    "is_attack": True,
                    "attack_type": "DDoS_Flood"
                })
            elif scenario == "unauthorized_access":
                logs.append({
                    "timestamp": ts,
                    "src": "Базовая_станция",
                    "dst": "Шлюз_БД",
                    "port": 22,
                    "zone": "ЦОД",
                    "packets": random.randint(15, 40),
                    "latency_ms": random.randint(10, 25),
                    "is_attack": True,
                    "attack_type": "Unauthorized_Access"
                })

    return logs