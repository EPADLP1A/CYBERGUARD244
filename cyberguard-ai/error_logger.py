"""Sistema de logs de erros — regista exceções e eventos de análise num ficheiro rotativo."""

import logging
import os
from logging.handlers import RotatingFileHandler

_LOG_DIR = os.path.join(os.path.dirname(__file__), 'logs')
_LOG_FILE = os.path.join(_LOG_DIR, 'cyberguard.log')
_MAX_BYTES = 1_048_576   # 1 MB por ficheiro
_BACKUP_COUNT = 5


def _build_logger() -> logging.Logger:
    os.makedirs(_LOG_DIR, exist_ok=True)

    logger = logging.getLogger('cyberguard')
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    fmt = logging.Formatter(
        '%(asctime)s [%(levelname)s] %(module)s — %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

    # Ficheiro rotativo
    fh = RotatingFileHandler(_LOG_FILE, maxBytes=_MAX_BYTES, backupCount=_BACKUP_COUNT, encoding='utf-8')
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    # Console — só WARNING e acima para não sujar o stdout do Flask
    ch = logging.StreamHandler()
    ch.setLevel(logging.WARNING)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    return logger


logger = _build_logger()


# ── API pública ──────────────────────────────────────────────────────────────

def log_analysis(analysis_type: str, target: str, risk_level: str) -> None:
    """Regista o resultado de uma análise."""
    logger.info('analysis type=%s risk=%s target=%.120r', analysis_type, risk_level, target)


def log_error(context: str, exc: Exception) -> None:
    """Regista uma exceção com contexto."""
    logger.error('%s: %s', context, exc, exc_info=True)


def log_warning(msg: str) -> None:
    logger.warning(msg)


def log_debug(msg: str) -> None:
    logger.debug(msg)


def get_recent_logs(n: int = 100) -> list[str]:
    """Devolve as últimas *n* linhas do ficheiro de log activo."""
    if not os.path.exists(_LOG_FILE):
        return []
    with open(_LOG_FILE, encoding='utf-8', errors='replace') as fh:
        lines = fh.readlines()
    return [l.rstrip() for l in lines[-n:]]
