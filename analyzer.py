

def scan_vulnerabilities(topology):
    """
    1. Движок выявления уязвимостей.
    Проверяет версии ПО всех узлов сети по локальной базе уязвимостей.
    """
    found_vulns = []
    known_vulns = topology["vulnerabilities"]

    for node_name, info in topology["nodes"].items():
        sw = info["software"]
        if sw in known_vulns:
            found_vulns.append({
                "node": node_name,
                "software": sw,
                "description": known_vulns[sw]
            })
    return found_vulns

# analyzer.py
import copy

def scan_vulnerabilities(topology):
    """
    Шаг 1. Поиск уязвимостей (статический аудит).
    Сверяет установленное ПО на каждом узле со словарём известных уязвимостей.
    """
    found_vulns = []
    known_vulns = topology["vulnerabilities"]

    for node_name, info in topology["nodes"].items():
        sw = info["software"]
        if sw in known_vulns:
            found_vulns.append({
                "node": node_name,
                "software": sw,
                "description": known_vulns[sw]
            })
    return found_vulns


def analyze_and_defend(topology, logs, defense_enabled=False, ddos_threshold=500):
    """
    Шаг 2. Основной аналитический движок и модуль защиты.
    - topology: словарь сети из topology.py
    - logs: список событий из simulator.py
    - defense_enabled: включён ли контур защиты (True / False)
    """
    # Копируем топологию, чтобы не испортить исходный шаблон при смене статусов
    current_topology = copy.deepcopy(topology)
    allowed_rules = current_topology["allowed_rules"]

    detected_anomalies = []
    zone_activity = {}  # Счётчик трафика по условным секторам (обнаружение объектов без GPS)

    # Переменные для расчёта итоговой эффективности защиты
    total_attacks = 0
    blocked_attacks = 0
    normal_packets_total = 0
    normal_packets_delivered = 0

    # Проходим по каждой строке логов (метаданных)
    for entry in logs:
        src = entry["src"]
        dst = entry["dst"]
        port = entry["port"]
        packets = entry["packets"]
        zone = entry["zone"]
        is_real_attack = entry["is_attack"]

        # Агрегация трафика по секторам (моделирование обнаружения объектов по метаданным)
        zone_activity[zone] = zone_activity.get(zone, 0) + packets

        if is_real_attack:
            total_attacks += 1
        else:
            normal_packets_total += packets

        # --- ДЕТЕКТОР АНОМАЛИЙ (2 правила безопасности) ---
        anomaly_type = None

        # Правило 1: Резкий всплеск трафика (> 500 пакетов) -> признак DDoS
        if packets > ddos_threshold:
            anomaly_type = f"Аномальный объём трафика (DDoS > {ddos_threshold} пак.)"

        # Правило 2: Маршрут или порт не в белом списке -> признак взлома / НСД
        elif (src, dst) not in allowed_rules or port not in allowed_rules[(src, dst)]:
            anomaly_type = f"Запрещённое соединение {src} -> {dst} (порт {port})"

        # --- РЕАКЦИЯ СИСТЕМЫ НА АНОМАЛИЮ ---
        if anomaly_type:
            detected_anomalies.append({
                "time": entry["timestamp"],
                "type": anomaly_type,
                "target": dst,
                "blocked": defense_enabled
            })

            if defense_enabled:
                # ЗАЩИТА ВКЛЮЧЕНА: блокируем атаку и перестраиваем работу сети
                blocked_attacks += 1
                
                if "Запрещённое соединение" in anomaly_type:
                    # Изолируем скомпрометированный узел-источник, чтобы остановить НСД
                    current_topology["nodes"][src]["status"] = "isolated"
                elif "DDoS" in anomaly_type:
                    # Включаем фильтрацию на цели и переводим трафик на резервный маршрут
                    current_topology["nodes"][dst]["status"] = "protected"
                    current_topology["nodes"]["Резервный_маршрутизатор"]["status"] = "active_backup"
            else:
                # ЗАЩИТА ВЫКЛЮЧЕНА: целевой узел переходит в аварийное состояние
                current_topology["nodes"][dst]["status"] = "under_attack"
        else:
            # --- ОБРАБОТКА ОБЫЧНОГО ЛЕГИТИМНОГО ТРАФИКА ---
            if not is_real_attack:
                # Если узел сейчас под атакой без защиты, 60% обычных пакетов теряется
                if current_topology["nodes"][dst]["status"] == "under_attack":
                    normal_packets_delivered += int(packets * 0.4)
                else:
                    normal_packets_delivered += packets

    # --- РАСЧЁТ ИНДЕКСА ЭФФЕКТИВНОСТИ ЗАЩИТЫ (0 - 100%) ---
    block_rate = (blocked_attacks / total_attacks) if total_attacks > 0 else 1.0
    availability_rate = (
        (normal_packets_delivered / normal_packets_total)
        if normal_packets_total > 0 else 1.0
    )

    # Взвешенная оценка: 60% за отражение атак + 40% за сохранение связи для абонентов
    defense_score = round((0.6 * block_rate + 0.4 * availability_rate) * 100, 1)

    return {
        "topology": current_topology,
        "anomalies": detected_anomalies,
        "zone_activity": zone_activity,
        "metrics": {
            "total_attacks": total_attacks,
            "blocked_attacks": blocked_attacks,
            "availability_pct": round(availability_rate * 100, 1),
            "defense_score": defense_score
        }
    }


# Проверка работы 3-го блока в терминале
if __name__ == "__main__":
    from topology import get_initial_topology
    from simulator import generate_traffic_batch

    net = get_initial_topology()
    vulns = scan_vulnerabilities(net)
    print(f"Найдено уязвимостей до атаки: {len(vulns)}")

    # Прогоняем DDoS без защиты и с защитой
    ddos_logs = generate_traffic_batch(scenario="ddos", steps=10)
    off_res = analyze_and_defend(net, ddos_logs, defense_enabled=False)
    on_res = analyze_and_defend(net, ddos_logs, defense_enabled=True)

    print("Метрики БЕЗ защиты:", off_res["metrics"])
    print("Метрики С защитой:", on_res["metrics"])