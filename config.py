import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'webscan.db')

class Config:
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DB_PATH}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SECRET_KEY = "troque-esta-chave-por-uma-segura"  # para forms/CSRF se expandir
    # Timeouts e configs relacionados a nmap
    NMAP_SCAN_OPTS = "-sS -sV -Pn"  # opcoes padrões (SYN, version, sem ping)