# cli.py
from topology import get_initial_topology
from simulator import generate_traffic_batch
from analyzer import scan_vulnerabilities, analyze_and_defend

# Понятные подписи статусов для вывода в терминал
STATUS_LABELS = {
    "healthy": "[OK] Норма",
    "under_attack": "[!!] ПОД АТАКОЙ",
    "isolated": "[X] ИЗОЛИРОВАН ЗАЩИТОЙ",
    "protected": "[+] ФИЛЬТРАЦИЯ (ЗАЩИЩЁН)",
    "active_backup": "[~] РЕЗЕРВНЫЙ КАНАЛ АКТИВЕН"
}


def print_report(result, vulns):
    """Аккуратно выводит результаты моделирования в консоль."""
    topo = result["topology"]
    metrics = result["metrics"]
    anomalies = result["anomalies"]
    zones = result["zone_activity"]

    print("\n" + "=" * 60)
    print("ОТЧЁТ ЦИФРОВОГО ДВОЙНИКА ТЕЛЕКОМ-ИНФРАСТРУКТУРЫ")
    print("=" * 60)

    print(f"\n>>> ИТОГОВЫЙ ИНДЕКС ЗАЩИЩЁННОСТИ: {metrics['defense_score']}% <<<")
    print(f"    Доступность легитимной связи: {metrics['availability_pct']}%")
    print(f"    Отражено атак: {metrics['blocked_attacks']} из {metrics['total_attacks']}")

    print("\n--- 1. Состояние узлов сети ---")
    for node_name, info in topo["nodes"].items():
        status_text = STATUS_LABELS.get(info["status"], info["status"])
        print(f"  {node_name:<25} | {info['zone']:<10} | {status_text}")

    print("\n--- 2. Активность по условным секторам  ---")
    for zone, packets in zones.items():
        print(f"  {zone:<15}: {packets} пакетов")

    print("\n--- 3. Найденные уязвимости ПО ---")
    for v in vulns:
        print(f"  * {v['node']} ({v['software']}): {v['description']}")

    print("\n--- 4. Журнал обнаруженных аномалий ---")
    if not anomalies:
        print("  Аномалий не зафиксировано. Сеть работает штатно.")
    else:
        print(f"  Всего зафиксировано аномальных событий: {len(anomalies)}")
        # Показываем первые 3 для наглядности, чтобы не засорять экран
        for item in anomalies[:3]:
            action = "ЗАБЛОКИРОВАНО" if item["blocked"] else "ПРОПУЩЕНО (НЕТ ЗАЩИТЫ)"
            print(f"  [{item['time']}] {item['type']} -> {action}")
        if len(anomalies) > 3:
            print(f"  ... и ещё {len(anomalies) - 3} аналогичных событий.")

    print("=" * 60 + "\n")


def main():
    base_topology = get_initial_topology()
    vulns = scan_vulnerabilities(base_topology)
    defense_enabled = False

    while True:
        defense_state = "ВКЛЮЧЕНА" if defense_enabled else "ВЫКЛЮЧЕНА"
        print(f"Текущий режим защиты (SOAR): [{defense_state}]")
        print("Выберите действие:")
        print("  1 - Запустить штатный трафик (норма)")
        print("  2 - Сценарий 1: DDoS-атака на базовую станцию")
        print("  3 - Сценарий 2: Взлом узла и НСД к базе данных")
        print("  4 - Переключить защиту (Вкл / Выкл)")
        print("  0 - Выход")

        choice = input("\nВведите номер (0-4): ").strip()

        if choice == "0":
            print("Завершение работы полигона.")
            break
        elif choice == "4":
            defense_enabled = not defense_enabled
            print(f"\n--> Контур защиты теперь {'ВКЛЮЧЁН' if defense_enabled else 'ВЫКЛЮЧЕН'}.\n")
            continue
        elif choice in ("1", "2", "3"):
            scenario_map = {
                "1": "normal",
                "2": "ddos",
                "3": "unauthorized_access"
            }
            logs = generate_traffic_batch(scenario=scenario_map[choice], steps=15)
            result = analyze_and_defend(base_topology, logs, defense_enabled=defense_enabled)
            print_report(result, vulns)
        else:
            print("\nНеверный ввод, введите цифру от 0 до 4.\n")



def main():
    base_topology = get_initial_topology()
    vulns = scan_vulnerabilities(base_topology)
    defense_enabled = False

    # Настраиваемые параметры по умолчанию
    config = {
        "steps": 15,            # Кол-во шагов штатного трафика
        "attack_count": 10,     # Кол-во атак за прогон
        "ddos_threshold": 500,  # Порог срабатывания детектора DDoS
        "ddos_max": 3500        # Максимальная сила DDoS (пакетов)
    }

    while True:
        defense_state = "ВКЛЮЧЕНА" if defense_enabled else "ВЫКЛЮЧЕНА"
        print(f"Режим защиты (SOAR): [{defense_state}]")
        print(
            f"Параметры: шаги={config['steps']}, атак={config['attack_count']}, "
            f"порог DDoS={config['ddos_threshold']}, макс. DDoS={config['ddos_max']}"
        )
        print("Выберите действие:")
        print("  1 - Запустить штатный трафик (норма)")
        print("  2 - Сценарий 1: DDoS-атака на базовую станцию")
        print("  3 - Сценарий 2: Взлом узла и НСД к базе данных")
        print("  4 - Переключить защиту (Вкл / Выкл)")
        print("  5 - Настроить параметры симуляции")
        print("  0 - Выход")

        choice = input("\nВведите номер (0-5): ").strip()

        if choice == "0":
            print("Завершение работы полигона.")
            break
        elif choice == "4":
            defense_enabled = not defense_enabled
            print(f"\n--> Контур защиты теперь {'ВКЛЮЧЁН' if defense_enabled else 'ВЫКЛЮЧЕН'}.\n")
            continue
        elif choice == "5":
            print("\n--- Настройка параметров (Enter — оставить без изменений) ---")
            for key, label in [
                ("steps", "Количество шагов штатного трафика"),
                ("attack_count", "Количество атак за прогон"),
                ("ddos_threshold", "Порог детектора DDoS (пакетов)"),
                ("ddos_max", "Макс. интенсивность DDoS (пакетов)")
            ]:
                val = input(f"  {label} [{config[key]}]: ").strip()
                if val.isdigit() and int(val) > 0:
                    config[key] = int(val)
            print("--> Параметры обновлены.\n")
            continue
        elif choice in ("1", "2", "3"):
            scenario_map = {
                "1": "normal",
                "2": "ddos",
                "3": "unauthorized_access"
            }
            logs = generate_traffic_batch(
                scenario=scenario_map[choice],
                steps=config["steps"],
                attack_count=config["attack_count"],
                ddos_min=min(1500, config["ddos_max"]),
                ddos_max=config["ddos_max"]
            )
            result = analyze_and_defend(
                base_topology,
                logs,
                defense_enabled=defense_enabled,
                ddos_threshold=config["ddos_threshold"]
            )
            print_report(result, vulns)
        else:
            print("\nНеверный ввод, введите цифру от 0 до 5.\n")

if __name__ == "__main__":
    main()