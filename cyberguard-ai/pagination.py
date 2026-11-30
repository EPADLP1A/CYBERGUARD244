# Patch para app.py: substituir api_history por versÃ£o paginada
# (Ficheiro auxiliar â€” a integraÃ§Ã£o real faz-se em app.py)

"""
Endpoint paginado para histÃ³rico de anÃ¡lises.

GET /api/history?page=1&per_page=20
Devolve:
  {
    "history": [...],
    "page": 1,
    "per_page": 20,
    "total": 150,
    "pages": 8
  }
"""

def paginate_history(get_all_fn, page: int, per_page: int) -> dict:
    """Pagina uma lista de anÃ¡lises."""
    per_page = max(1, min(per_page, 100))
    page = max(1, page)
    all_items = get_all_fn(limit=10000)
    total = len(all_items)
    pages = (total + per_page - 1) // per_page if total else 1
    start = (page - 1) * per_page
    items = all_items[start:start + per_page]
    return {
        'history': items,
        'page': page,
        'per_page': per_page,
        'total': total,
        'pages': pages
    }
