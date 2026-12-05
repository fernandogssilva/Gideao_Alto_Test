import os
import secrets
from pathlib import Path
from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"
DATA_DIR.mkdir(exist_ok=True)
LOGS_DIR.mkdir(exist_ok=True)


class Settings(BaseSettings):
    app_name: str = "Gideão AutoTest"
    app_version: str = "1.0.0"
    debug: bool = False
    host: str = "127.0.0.1"
    port: int = 8470
    secret_key: str = secrets.token_urlsafe(32)
    access_token_expire_minutes: int = 480
    db_path: str = str(DATA_DIR / "datasec.db")
    audit_log_path: str = str(LOGS_DIR / "audit.jsonl")
    max_requests_per_second: int = 50
    default_engagement_timeout: int = 3600
    allowed_tools: list[str] = [
        "nmap", "nuclei", "httpx", "ffuf", "nikto", "whatweb",
        "gobuster", "wpscan", "sqlmap", "feroxbuster",
        "crackmapexec", "nxc", "testssl", "masscan",
        "enum4linux-ng", "enum4linux", "kerbrute",
        "impacket-GetNPUsers", "impacket-GetUserSPNs",
        "impacket-secretsdump", "ldapsearch", "responder",
    ]

    model_config = {"env_prefix": "DATASEC_"}


settings = Settings()
