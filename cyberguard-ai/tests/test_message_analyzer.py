import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from services.message_analyzer import (
    _calculate_risk,
    analyze_message,
)


# ── Estrutura e casos base ────────────────────────────────────────────────────

def test_estrutura_resultado():
    res = analyze_message('Olá João, a reunião foi adiada para terça-feira.')
    assert isinstance(res, dict)
    assert set(res.keys()) == {'risk_level', 'indicators', 'summary'}
    assert isinstance(res['indicators'], list)
    assert isinstance(res['summary'], str)


def test_mensagem_normal():
    res = analyze_message('Olá Maria, confirmamos a entrega para amanhã às 10h.')
    assert res['risk_level'] == 'low'
    assert res['indicators'] == []
    assert '0 indicador(es)' in res['summary']


def test_mensagem_vazia_e_espacos():
    for texto in ('', '   \n\t  '):
        res = analyze_message(texto)
        assert res['risk_level'] == 'low'
        assert res['indicators'] == []
        assert '0 indicador(es)' in res['summary']


# ── Deteção de urgência ───────────────────────────────────────────────────────

def test_urgencia_simples():
    res = analyze_message('URGENTE: responda imediatamente a este aviso.')
    assert res['risk_level'] == 'medium'
    assert len(res['indicators']) == 1
    assert any('urgência' in i.lower() for i in res['indicators'])


def test_urgencia_conta_suspensa_e_prazo():
    exemplos = [
        'A sua conta será suspensa nas próximas 24 horas.',
        'Ação necessária antes do fim do prazo.',
        'A sua conta foi bloqueada agora mesmo.',
    ]
    for texto in exemplos:
        res = analyze_message(texto)
        assert any('urgência' in i.lower() for i in res['indicators']), texto


def test_urgencia_nao_duplica_indicador():
    res = analyze_message('URGENTE! Ação necessária imediatamente agora mesmo antes do prazo!')
    urgencia_hits = [i for i in res['indicators'] if 'urgência' in i.lower()]
    assert len(urgencia_hits) == 1


# ── Deteção de pedido de credenciais e dados bancários ────────────────────────

def test_pedido_credenciais_password():
    res = analyze_message('Por favor confirme a sua password para manter o acesso.')
    assert res['risk_level'] == 'medium'
    assert any('credenciais' in i.lower() for i in res['indicators'])


def test_pedido_dados_bancarios_e_nif():
    exemplos = [
        'Envie os seus dados bancários para concluir o reembolso.',
        'Indique o número do cartão para desbloquear a encomenda.',
        'Atualize o número contribuinte no formulário abaixo.',
        'Aceda aqui para confirmar o seu registo.',
    ]
    for texto in exemplos:
        res = analyze_message(texto)
        assert any('credenciais' in i.lower() for i in res['indicators']), texto


# ── Deteção de links suspeitos ────────────────────────────────────────────────

def test_link_encurtado_bitly():
    res = analyze_message('Consulte o comprovativo em https://bit.ly/3xFake123')
    assert res['risk_level'] == 'medium'
    assert any('encurtado' in i.lower() for i in res['indicators'])


def test_varios_encurtadores_suportados():
    for dominio in ('tinyurl.com/abc', 'https://t.co/xyz', 'http://rebrand.ly/promo'):
        res = analyze_message(f'Veja mais detalhes em {dominio}')
        assert any('encurtado' in i.lower() for i in res['indicators']), dominio


def test_link_com_endereco_ip():
    res = analyze_message('Aceda ao portal em http://192.168.1.50/login.php')
    assert res['risk_level'] == 'medium'
    assert any('ip' in i.lower() for i in res['indicators'])


def test_link_legitimo_nao_aciona_alerta():
    res = analyze_message('Consulte a documentação oficial em https://www.gov.pt/inicio')
    assert res['risk_level'] == 'low'
    assert res['indicators'] == []


# ── Deteção de saudações genéricas ────────────────────────────────────────────

def test_saudacao_generica_pt():
    for saudacao in ('Caro cliente, bem-vindo.', 'Prezado utilizador, informamos...', 'Caro utilizador,'):
        res = analyze_message(saudacao)
        assert res['risk_level'] == 'medium'
        assert any('saudação' in i.lower() for i in res['indicators']), saudacao


def test_saudacao_generica_en_case_insensitive():
    for saudacao in ('DEAR CUSTOMER, check your statement.', 'Valued Customer, hello.'):
        res = analyze_message(saudacao)
        assert any('saudação' in i.lower() for i in res['indicators']), saudacao


# ── Combinações e níveis de risco ─────────────────────────────────────────────

def test_phishing_completo_risco_alto():
    msg = (
        'Caro cliente, a sua conta será suspensa nas próximas 24 horas! '
        'Confirme a sua password clicando no link https://bit.ly/3xFake'
    )
    res = analyze_message(msg)
    assert res['risk_level'] == 'high'
    assert len(res['indicators']) == 4
    assert '4 indicador(es)' in res['summary']


def test_risco_medio_com_um_indicador():
    res = analyze_message('Caro cliente, a sua fatura mensal já está disponível.')
    assert res['risk_level'] == 'medium'
    assert len(res['indicators']) == 1
    assert '1 indicador(es)' in res['summary']


def test_calculate_risk_limites():
    assert _calculate_risk([]) == 'low'
    assert _calculate_risk(['ind1']) == 'medium'
    assert _calculate_risk(['ind1', 'ind2']) == 'high'
    assert _calculate_risk(['ind1', 'ind2', 'ind3', 'ind4']) == 'high'


# ── Executar sem pytest ───────────────────────────────────────────────────────

if __name__ == '__main__':
    testes = [
        test_estrutura_resultado,
        test_mensagem_normal,
        test_mensagem_vazia_e_espacos,
        test_urgencia_simples,
        test_urgencia_conta_suspensa_e_prazo,
        test_urgencia_nao_duplica_indicador,
        test_pedido_credenciais_password,
        test_pedido_dados_bancarios_e_nif,
        test_link_encurtado_bitly,
        test_varios_encurtadores_suportados,
        test_link_com_endereco_ip,
        test_link_legitimo_nao_aciona_alerta,
        test_saudacao_generica_pt,
        test_saudacao_generica_en_case_insensitive,
        test_phishing_completo_risco_alto,
        test_risco_medio_com_um_indicador,
        test_calculate_risk_limites,
    ]
    ok = fail = 0
    for teste in testes:
        try:
            teste()
            print(f'  OK  {teste.__name__}')
            ok += 1
        except Exception as exc:
            print(f'  FAIL  {teste.__name__}: {exc}')
            fail += 1
    print(f'\n{ok} passou · {fail} falhou')
    if fail > 0:
        sys.exit(1)
