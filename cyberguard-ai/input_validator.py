"""ValidaÃ§Ã£o centralizada de inputs para a API CyberGuard."""

import re
from dataclasses import dataclass

_URL_RE = re.compile(r'^(https?://)?[\w\-]+(\.[\w\-]+)+(/[\w\-._~:/?#\[\]@!$&\'()*+,;=%]*)?$', re.I)


@dataclass
class ValidationResult:
    valid: bool
    error: str = ''


def validate_url_input(data: dict | None) -> ValidationResult:
    if not data or 'url' not in data:
        return ValidationResult(False, 'URL nÃ£o fornecido')
    url = str(data['url']).strip()
    if not url:
        return ValidationResult(False, 'URL nÃ£o pode estar vazio')
    if len(url) > 2000:
        return ValidationResult(False, 'URL demasiado longo (mÃ¡ximo 2000 caracteres)')
    if not _URL_RE.match(url):
        return ValidationResult(False, 'Formato de URL invÃ¡lido')
    return ValidationResult(True)


def validate_message_input(data: dict | None) -> ValidationResult:
    if not data or 'message' not in data:
        return ValidationResult(False, 'Mensagem nÃ£o fornecida')
    text = str(data['message']).strip()
    if not text:
        return ValidationResult(False, 'Mensagem nÃ£o pode estar vazia')
    if len(text) > 10_000:
        return ValidationResult(False, 'Mensagem demasiado longa (mÃ¡ximo 10 000 caracteres)')
    return ValidationResult(True)


def validate_file_input(filename: str, size: int, max_size: int = 1_048_576) -> ValidationResult:
    if not filename:
        return ValidationResult(False, 'Nome de ficheiro invÃ¡lido')
    allowed = {'.txt', '.pdf', '.doc', '.docx', '.png', '.jpg', '.jpeg', '.gif', '.zip'}
    blocked = {'.exe', '.bat', '.sh', '.ps1', '.vbs', '.js', '.jar', '.msi', '.dll'}
    ext = '.' + filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    if ext in blocked:
        return ValidationResult(False, f'Tipo de ficheiro nÃ£o permitido: {ext}')
    if size > max_size:
        return ValidationResult(False, f'Ficheiro demasiado grande (mÃ¡ximo {max_size // 1024} KB)')
    return ValidationResult(True)
