# Guião da Apresentação e Demonstração ao Vivo — CyberGuard AI

Este guião acompanha os slides em [`slides.html`](./slides.html) e foi desenhado para uma apresentação de **5 a 7 minutos**.

---

## 1. Preparação Antes da Apresentação (2 minutos)

1. Abrir os slides no navegador (`docs/apresentacao/slides.html`) e premir **`F`** para ecrã inteiro.
2. Confirmar que o ficheiro `cyberguard-ai/.env` existe localmente (copiado de `cyberguard-ai/.env.example`) com a chave `VIRUSTOTAL_API_KEY` (opcional — a demo também funciona offline).
3. Iniciar o servidor Flask num terminal:

```bash
cd cyberguard-ai
pip install -r requirements.txt
python app.py
```

4. Abrir `http://127.0.0.1:5000` num segundo separador do navegador.
5. Ter preparados dois ficheiros de exemplo na secretária:
   - `documento_limpo.txt` (um ficheiro de texto normal, ex.: `"Relatório escolar PSI"`)
   - `fatura.exe.pdf` (ficheiro de texto renomeado com dupla extensão para demonstrar o alerta em segurança)

---

## 2. Roteiro da Demo Passo a Passo

### Cenário A — Análise de URL Suspeito (~1 min)
- Abrir a página **Análise de URL**.
- Colar o seguinte exemplo:
  ```text
  http://192.168.1.50/paypal-verificar-conta.xyz
  ```
- **O que destacar:** classificação de risco **Alto**, deteção de HTTP sem encriptação, endereço IP no host e TLD suspeito.
- Comparar rapidamente com um URL legítimo: `https://www.gov.pt`.

### Cenário B — Análise de Mensagem de Phishing (~1 min)
- Abrir a página **Análise de Mensagem**.
- Colar o seguinte texto:
  ```text
  Caro cliente, a sua conta será suspensa nas próximas 24 horas! Confirme a sua password clicando no link https://bit.ly/3xFake123
  ```
- **O que destacar:** o motor deteta os **4 indicadores** em simultâneo (saudação genérica, urgência, pedido de credenciais e link encurtado) e devolve risco **Alto**.

### Cenário C — Análise de Ficheiro & VirusTotal (~1 min)
- Abrir a página **Análise de Ficheiro**.
- Submeter `documento_limpo.txt` → mostrar o cálculo do hash **SHA-256**, risco **Baixo** e (se a chave VirusTotal estiver configurada) o resultado da API VirusTotal v3.
- Submeter `fatura.exe.pdf` → mostrar a deteção imediata de **dupla extensão** sem executar o ficheiro localmente.

### Cenário D — Histórico, Exportação CSV & Testes (~1 min)
- Abrir **Histórico** → mostrar as análises guardadas na base de dados SQLite e clicar em **Exportar CSV**.
- (Opcional) Mostrar no terminal a execução dos testes automatizados:
  ```bash
  cd cyberguard-ai
  pytest tests/ -v
  ```

---

## 3. Plano B (Caso falte Internet na sala)

- Se não houver ligação à Internet durante a apresentação:
  - A análise heurística de **URLs**, **Mensagens** e **Ficheiros** continua a funcionar **100% localmente** em `http://127.0.0.1:5000`.
  - Os slides em `docs/apresentacao/slides.html` não dependem de CDN nem de Internet — abrem diretamente a partir do disco.
