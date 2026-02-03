import datetime
import os
from colorama import Fore, Style, init

init(autoreset=True)

class TrafficLogger:
    @staticmethod
    def log_info(message):
        print(f"{Fore.CYAN}[INFO] {datetime.datetime.now()} - {message}")

    @staticmethod
    def log_warning(message):
        print(f"{Fore.YELLOW}[WARNING] {datetime.datetime.now()} - {message}")

    @staticmethod
    def log_alert(anomaly_type, details):
        print(f"{Fore.RED}{Style.BRIGHT}[!!! ALERT !!!] {datetime.datetime.now()}")
        print(f"{Fore.RED}Type: {anomaly_type}")
        print(f"{Fore.RED}Details: {details}")
        print("-" * 50)

    @staticmethod
    def log_to_file(data, filename="traffic_log.csv"):
        # Append data to a CSV file for history
        file_exists = os.path.isfile(filename)
        data.to_csv(filename, mode='a', index=False, header=not file_exists)