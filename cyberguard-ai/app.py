import os
import csv
import io

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'))

from flask import Flask, render_template, request, jsonify, Response  # noqa: E402
from werkzeug.utils import secure_filename  # noqa: E402

from database.db import init_db, save_analysis, get_all_analyses, clear_all_analyses  # noqa: E402
from services.url_analyzer import analyze_url  # noqa: E402
from services.message_analyzer import analyze_message  # noqa: E402
from services.file_analyzer import analyze_file, get_virustotal_api_key, validate_upload  # noqa: E402
from services.claude_service import get_ai_explanation  # noqa: E402

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_UPLOAD_SIZE', 1048576))

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')

with app.app_context():
    init_db()


# ─── Páginas ───────────────────────────────────────────────────────────────

@app.route('/')
def index():
    analyses = get_all_analyses(limit=5)
    return render_template('index.html', recent_analyses=analyses)


@app.route('/url-analysis')
def url_analysis():
    return render_template('url_analysis.html')


@app.route('/message-analysis')
def message_analysis():
    return render_template('message_analysis.html')


@app.route('/file-analysis')
def file_analysis():
    return render_template('file_analysis.html')


@app.route('/history')
def history():
    analyses = get_all_analyses(limit=100)
    return render_template('history.html', analyses=analyses)


# ─── API ───────────────────────────────────────────────────────────────────

@app.route('/api/analyze/url', methods=['POST'])
def api_analyze_url():
    data = request.get_json(silent=True)
    if not data or 'url' not in data:
        return jsonify({'error': 'URL não fornecido'}), 400

    url = data['url'].strip()
    if not url:
        return jsonify({'error': 'URL não pode estar vazio'}), 400
    if len(url) > 2000:
        return jsonify({'error': 'URL demasiado longo'}), 400

    result = analyze_url(url)
    explanation = get_ai_explanation('URL', result['indicators'], url)
    result['ai_explanation'] = explanation

    save_analysis(
        analysis_type='url',
        content=url,
        risk_level=result['risk_level'],
        indicators=result['indicators'],
        ai_explanation=explanation
    )
    return jsonify(result), 200


@app.route('/api/analyze/message', methods=['POST'])
def api_analyze_message():
    data = request.get_json(silent=True)
    if not data or 'message' not in data:
        return jsonify({'error': 'Mensagem não fornecida'}), 400

    text = data['message'].strip()
    if not text:
        return jsonify({'error': 'Mensagem não pode estar vazia'}), 400
    if len(text) > 10000:
        return jsonify({'error': 'Mensagem demasiado longa (máximo 10 000 caracteres)'}), 400

    result = analyze_message(text)
    explanation = get_ai_explanation('mensagem', result['indicators'], text[:500])
    result['ai_explanation'] = explanation

    save_analysis(
        analysis_type='message',
        content=text[:500],
        risk_level=result['risk_level'],
        indicators=result['indicators'],
        ai_explanation=explanation
    )
    return jsonify(result), 200


@app.route('/api/analyze/file', methods=['POST'])
def api_analyze_file():
    if 'file' not in request.files:
        return jsonify({'error': 'Nenhum ficheiro enviado'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Nenhum ficheiro selecionado'}), 400

    filename = secure_filename(file.filename)
    file_bytes = file.read()
    file_size = len(file_bytes)
    file.seek(0)

    valid, message = validate_upload(filename, file_size)
    if not valid:
        return jsonify({'error': message}), 400

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    temp_path = os.path.join(UPLOAD_FOLDER, filename)

    try:
        file.save(temp_path)
        vt_key = get_virustotal_api_key()
        result = analyze_file(temp_path, filename, api_key=vt_key)
        explanation = get_ai_explanation('ficheiro', result['indicators'], filename)
        result['ai_explanation'] = explanation

        save_analysis(
            analysis_type='file',
            content=filename,
            risk_level=result['risk_level'],
            indicators=result['indicators'],
            ai_explanation=explanation
        )
        return jsonify(result), 200
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@app.route('/api/history', methods=['GET'])
def api_history():
    analyses = get_all_analyses(limit=100)
    return jsonify({'history': analyses}), 200


@app.route('/api/history', methods=['DELETE'])
def api_clear_history():
    clear_all_analyses()
    return jsonify({'message': 'Histórico apagado com sucesso'}), 200


@app.route('/api/history/export/csv', methods=['GET'])
def api_export_history_csv():
    """Exporta o histórico de análises como ficheiro CSV para download."""
    analyses = get_all_analyses(limit=10000)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['id', 'tipo', 'conteudo', 'risco', 'indicadores', 'data'])
    for a in analyses:
        writer.writerow([
            a['id'],
            a['analysis_type'],
            a['content'],
            a['risk_level'],
            a['indicators'],
            a['created_at'],
        ])
    csv_data = output.getvalue()
    return Response(
        csv_data,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=historico_cyberguard.csv'}
    )


# ─── Erros ─────────────────────────────────────────────────────────────────

@app.errorhandler(413)
def too_large(e):
    return jsonify({'error': 'Ficheiro demasiado grande'}), 413


@app.errorhandler(404)
def not_found(e):
    return render_template('index.html', recent_analyses=[]), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({'error': 'Erro interno do servidor'}), 500


if __name__ == '__main__':
    debug = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug, host='0.0.0.0', port=5000)  # nosec B104
