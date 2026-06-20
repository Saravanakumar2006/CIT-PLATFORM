"""
Application configuration loaded from environment variables.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Load variables from .env into the process environment
load_dotenv()

# Base directory for the backend package
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR.parent / "logs"
LOG_FILE = LOG_DIR / "app.log"


class Config:
    """Base configuration shared across all environments."""

    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
    DEBUG = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
    HOST = os.getenv("FLASK_HOST", "0.0.0.0")
    PORT = int(os.getenv("FLASK_PORT", "5000"))
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

    # CORS settings
    CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")

    # Valid severity levels for threat records
    VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})

    # Fields allowed during threat update operations
    UPDATABLE_FIELDS = frozenset({"severity", "description", "verification_status"})


class DevelopmentConfig(Config):
    """Development environment configuration."""

    DEBUG = True


class ProductionConfig(Config):
    """Production environment configuration."""

    DEBUG = False


class TestingConfig(Config):
    """Testing environment configuration."""

    TESTING = True
    DEBUG = True


# Map environment names to configuration classes
config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}


def get_config() -> type[Config]:
    """
    Resolve the active configuration class from FLASK_ENV.

    Returns:
        Configuration class matching the current environment.
    """
    env = os.getenv("FLASK_ENV", "development").lower()
    return config_by_name.get(env, DevelopmentConfig)
