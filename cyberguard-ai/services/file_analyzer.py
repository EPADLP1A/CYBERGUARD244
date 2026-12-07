import os
import hashlib
import requests

VIRUSTOTAL_API_URL = 'https://www.virustotal.com/api/v3/files'

# Extensões permitidas para upload — apenas formatos de documento e imagem seguros
ALLOWED_EXTENSIONS = {'.pdf', '.txt', '.docx', '.xlsx', '.png', '.jpg', '.jpeg'}

# Extensões executáveis ou interpretáveis consideradas perigosas
SUSPICIOUS_EXTENSIONS = {'.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar', '.msi', '.scr', '.com', '.hta'}

# Limite de tamanho de upload: 1 MB (configurável via MAX_UPLOAD_SIZE no .env)
MAX_FILE_SIZE = 1 * 1024 * 1024  # 1 MB

# Valores placeholder que não devem ser tratados como chaves reais
_PLACEHOLDER_PREFIXES = ('your_', 'sua_chave', 'coloca_', 'placeholder')


def get_virustotal_api_key(explicit_key: str = None):
    """
    Obtém a chave da API VirusTotal a partir do argumento explícito ou da
    variável de ambiente VIRUSTOTAL_API_KEY (carregada via ficheiro .env).
    Ignora valores vazios ou placeholders do .env.example.
    """
    raw = explicit_key if explicit_key is not None else os.environ.get('VIRUSTOTAL_API_KEY', '')
    key = raw.strip()
    if not key:
        return None
    lower = key.lower()
    if lower.startswith(_PLACEHOLDER_PREFIXES) or set(lower) == {'x'}:
        return None
    return key


def analyze_file(file_path: str, filename: str, api_key: str = None) -> dict:
    """
    Analisa metadados de um ficheiro (extensão, tamanho, hash SHA-256).
    Se api_key for fornecida, submete também à API VirusTotal.
    AVISO: O ficheiro NÃO é executado nem interpretado localmente.
    """
    indicators = []
    _, ext = os.path.splitext(filename.lower())

    _check_extension(ext, indicators)
    _check_double_extension(filename, indicators)
    _check_file_size(file_path, indicators)

    file_hash = _calculate_hash(file_path)
    file_size = os.path.getsize(file_path)

    vt_result = None
    if api_key:
        vt_result = _query_virustotal(file_path, file_hash, api_key, indicators)

    return {
        'risk_level': _calculate_risk(indicators),
        'indicators': indicators,
        'file_hash': file_hash,
        'file_size': file_size,
        'extension': ext,
        'virustotal': vt_result,
        'warning': (
            'Esta análise examina metadados e, quando disponível, usa a API VirusTotal. '
            'O ficheiro NÃO foi executado localmente. Não substitui um antivírus real.'
        ),
        'summary': f'{len(indicators)} indicador(es) encontrado(s).'
    }


def _query_virustotal(file_path: str, file_hash: str, api_key: str, indicators: list) -> dict:
    """Consulta VirusTotal pelo hash SHA-256; faz upload se o hash for desconhecido."""
    headers = {'x-apikey': api_key}

    # Tentar lookup por hash primeiro (evita submeter o ficheiro desnecessariamente)
    try:
        resp = requests.get(
            f'https://www.virustotal.com/api/v3/files/{file_hash}',
            headers=headers,
            timeout=10
        )
        if resp.status_code == 200:
            return _parse_vt_response(resp.json(), indicators)
        if resp.status_code != 404:
            return {'error': f'VirusTotal devolveu estado {resp.status_code}'}
    except requests.RequestException as exc:
        return {'error': f'Erro de rede ao contactar VirusTotal: {exc}'}

    # Hash desconhecido — submeter o ficheiro
    try:
        with open(file_path, 'rb') as fh:
            upload_resp = requests.post(
                VIRUSTOTAL_API_URL,
                headers=headers,
                files={'file': (os.path.basename(file_path), fh)},
                timeout=30
            )
        if upload_resp.status_code not in (200, 201):
            return {'error': f'Falha ao submeter ficheiro ao VirusTotal: {upload_resp.status_code}'}

        analysis_id = upload_resp.json().get('data', {}).get('id', '')
        return {'status': 'submetido', 'analysis_id': analysis_id,
                'message': 'Ficheiro submetido para análise. Consulte a VirusTotal com o ID.'}
    except requests.RequestException as exc:
        return {'error': f'Erro ao submeter ficheiro: {exc}'}


def _parse_vt_response(data: dict, indicators: list) -> dict:
    """Extrai estatísticas do JSON de resposta da VirusTotal."""
    stats = (data.get('data', {})
                 .get('attributes', {})
                 .get('last_analysis_stats', {}))
    malicious = stats.get('malicious', 0)
    suspicious = stats.get('suspicious', 0)
    total = sum(stats.values()) if stats else 0

    if malicious > 0:
        indicators.append(f'VirusTotal: {malicious}/{total} motores detetaram malware')
    elif suspicious > 0:
        indicators.append(f'VirusTotal: {suspicious}/{total} motores classificaram como suspeito')

    return {
        'malicious': malicious,
        'suspicious': suspicious,
        'total_engines': total,
        'stats': stats
    }


def validate_upload(filename: str, file_size: int) -> tuple:
    """
    Valida um ficheiro antes de o guardar no servidor.
    Retorna (válido: bool, mensagem_de_erro: str).
    Chamada antes de qualquer escrita em disco.
    """
    # Rejeitar ficheiros acima do limite para evitar ataques de exaustão de disco
    if file_size > MAX_FILE_SIZE:
        return False, f'Ficheiro demasiado grande. Máximo: {MAX_FILE_SIZE // 1024} KB'

    _, ext = os.path.splitext(filename.lower())
    if not ext:
        return False, 'O ficheiro não tem extensão'

    # Aceitar apenas extensões da lista de permitidos
    if ext not in ALLOWED_EXTENSIONS:
        allowed = ', '.join(sorted(ALLOWED_EXTENSIONS))
        return False, f'Tipo de ficheiro não suportado ({ext}). Permitidos: {allowed}'

    return True, 'OK'


def _check_extension(ext, indicators):
    """Assinala extensões executáveis ou de script como indicador de risco."""
    if ext in SUSPICIOUS_EXTENSIONS:
        indicators.append(f'Extensão potencialmente perigosa: {ext}')


def _check_double_extension(filename, indicators):
    """
    Deteta técnica comum de ofuscação: ficheiro.pdf.exe aparece como ficheiro.pdf
    mas é executável. Verifica a penúltima extensão.
    """
    parts = filename.rsplit('.', 2)
    if len(parts) == 3:
        inner_ext = '.' + parts[1].lower()
        if inner_ext in SUSPICIOUS_EXTENSIONS:
            indicators.append(f'Dupla extensão suspeita: {inner_ext} oculto no nome do ficheiro')


def _check_file_size(file_path, indicators):
    """Assinala ficheiros acima do limite como potencialmente problemáticos."""
    size = os.path.getsize(file_path)
    if size > MAX_FILE_SIZE:
        indicators.append(f'Ficheiro grande ({size // 1024} KB) — acima do limite recomendado')


def _calculate_hash(file_path: str) -> str:
    """
    Calcula o hash SHA-256 do ficheiro em blocos de 8 KB
    para não carregar ficheiros grandes inteiros na memória.
    """
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def _calculate_risk(indicators: list) -> str:
    """Converte o número de indicadores num nível de risco: low / medium / high."""
    count = len(indicators)
    if count == 0:
        return 'low'
    elif count == 1:
        return 'medium'
    else:
        return 'high'
