import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    APP_NAME = "CyberShield"
    APP_VERSION = "1.0.0"
    API_V1_PREFIX = "/api/v1"
    DATABASE_URL = "sqlite:///./cybershield.db"

    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
    JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES = int(
        os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
    )

    ZAP_API_URL = os.getenv("ZAP_API_URL", "http://127.0.0.1:8081")
    ZAP_API_KEY = os.getenv("ZAP_API_KEY")
    ZAP_TIMEOUT_SECONDS = int(os.getenv("ZAP_TIMEOUT_SECONDS", "300"))

    if not JWT_SECRET_KEY:
        raise RuntimeError("JWT_SECRET_KEY is missing from the environment")


settings = Settings()