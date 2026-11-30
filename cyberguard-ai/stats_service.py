"""Calcula estatÃ­sticas agregadas sobre o histÃ³rico de anÃ¡lises."""


def compute_stats(analyses: list) -> dict:
    """
    Recebe lista de anÃ¡lises (dicts) e devolve mÃ©tricas agregadas.

    Exemplo de output:
    {
        "total": 42,
        "by_type": {"url": 20, "message": 15, "file": 7},
        "by_risk": {"low": 30, "medium": 8, "high": 4},
        "high_risk_pct": 9.5
    }
    """
    total = len(analyses)
    by_type: dict = {}
    by_risk: dict = {}

    for a in analyses:
        t = a.get('analysis_type', 'unknown')
        r = a.get('risk_level', 'unknown')
        by_type[t] = by_type.get(t, 0) + 1
        by_risk[r] = by_risk.get(r, 0) + 1

    high_risk_pct = round(by_risk.get('high', 0) / total * 100, 1) if total else 0.0

    return {
        'total': total,
        'by_type': by_type,
        'by_risk': by_risk,
        'high_risk_pct': high_risk_pct
    }
