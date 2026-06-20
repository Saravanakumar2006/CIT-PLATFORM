"""
Centralized logging configuration for the CTI platform backend.
"""

import logging
from logging.handlers import RotatingFileHandler

from config import LOG_DIR, LOG_FILE


def setup_logger(name: str = "cti_platform", level: str = "INFO") -> logging.Logger:
    """
    Configure and return an application logger with file and console handlers.

    Logs are written to logs/app.log with rotation to prevent unbounded growth.

    Args:
        name: Logger namespace identifier.
        level: Minimum log level (DEBUG, INFO, WARNING, ERROR, CRITICAL).

    Returns:
        Configured Logger instance ready for use across the application.
    """
    logger = logging.getLogger(name)

    if logger.handlers:
        return logger

    log_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(log_level)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Ensure the logs directory exists before writing
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(log_level)
    file_handler.setFormatter(formatter)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


def get_logger(name: str = "cti_platform") -> logging.Logger:
    """
    Retrieve an existing logger or create one with default settings.

    Args:
        name: Logger namespace identifier.

    Returns:
        Logger instance for the given namespace.
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        return setup_logger(name)
    return logger
