import os
import sqlite3
import bcrypt
from flask import Flask, request, jsonify, session
from dotenv import load_dotenv

# Carregar variáveis de ambiente do arquivo .env
load_dotenv()

app = Flask(__name__)

# ════════════════════════════════════════════════════════════════════════════════
# VUL-01 — Segredo hardcoded (OWASP A07:2021-Identification and Authentication Failures)
# ANTES: app.secret_key = "neobank_secret_key_2024"
# DEPOIS: Carregamento seguro via variável de ambiente.
# ════════════════════════════════════════════════════════════════════════════════
secret_key = os.getenv("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("ERRO CRÍTICO: FLASK_SECRET_KEY não configurada no ambiente.")
app.secret_key = secret_key

# ════════════════════════════════════════════════════════════════════════════════
# VUL-05 — Configurações de Produção e Cookies Seguros (OWASP A05:2021-Security Misconfiguration)
# ANTES: app.run(debug=True) sem flags de cookies.
# DEPOIS: Cookies protegidos contra XSS e sequestro de sessão.
# ════════════════════════════════════════════════════════════════════════════════
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # Impede acesso ao cookie via JavaScript (Mitiga XSS)
    SESSION_COOKIE_SECURE=True,    # Exige HTTPS (Ativar em produção real)
    SESSION_COOKIE_SAMESITE="Lax", # Protege contra CSRF
)

def get_db_connection():
    """Abre uma nova conexão com o banco de dados para cada requisição."""
    conn = sqlite3.connect('banco.db')
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    password = request.form.get('password')

    if not username or not password:
        return jsonify({"erro": "Credenciais ausentes"}), 400

    conn = get_db_connection()
    
    # ════════════════════════════════════════════════════════════════════════════════
    # VUL-03 — SQL Injection (OWASP A03:2021-Injection)
    # ANTES: query = f"SELECT * FROM users WHERE username = '{username}'..."
    # DEPOIS: Uso de placeholders '?' para consultas parametrizadas.
    # ════════════════════════════════════════════════════════════════════════════════
    user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    conn.close()

    # ════════════════════════════════════════════════════════════════════════════════
    # VUL-02 — Hash fraco vs Bcrypt (OWASP A02:2021-Cryptographic Failures)
    # ANTES: hashlib.md5(password.encode()).hexdigest()
    # DEPOIS: bcrypt.checkpw() para verificação robusta contra força bruta.
    # ════════════════════════════════════════════════════════════════════════════════
    if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash']):
        # ════════════════════════════════════════════════════════════════════════════════
        # VUL-04 — Controle de Acesso Baseado em Sessão (OWASP A01:2021-Broken Access Control)
        # ANTES: Usuário enviava seu próprio ID no formulário.
        # DEPOIS: ID de origem fixado na sessão do servidor.
        # ════════════════════════════════════════════════════════════════════════════════
        session["user_id"] = user['id']
        session["username"] = user['username']
        return jsonify({"mensagem": "Login realizado com sucesso!"}), 200
    
    # Resposta genérica para evitar enumeração de usuários
    return jsonify({"erro": "Usuário ou senha inválidos"}), 401

@app.route('/transferir', methods=['POST'])
def transferir():
    # Verifica se há uma sessão ativa (A01:2021-Broken Access Control)
    if "user_id" not in session:
        return jsonify({"erro": "Não autorizado. Faça login primeiro."}), 401

    # VUL-04: ID de origem vem exclusivamente da sessão (IDOR Protection)
    id_origem = session["user_id"]
    id_destino = request.form.get('id_destino')
    valor = request.form.get('valor')

    # Validação básica de entrada
    try:
        valor = float(valor)
        if valor <= 0:
            return jsonify({"erro": "O valor deve ser positivo"}), 400
    except (TypeError, ValueError):
        return jsonify({"erro": "Valor inválido"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        # Verificar saldo (Query parametrizada - VUL-03)
        conta_origem = cursor.execute('SELECT saldo FROM contas WHERE user_id = ?', (id_origem,)).fetchone()
        
        if not conta_origem or conta_origem['saldo'] < valor:
            return jsonify({"erro": "Saldo insuficiente"}), 400

        # Verificar se destino existe
        conta_destino = cursor.execute('SELECT id FROM contas WHERE user_id = ?', (id_destino,)).fetchone()
        if not conta_destino:
            return jsonify({"erro": "Conta de destino não encontrada"}), 404

        # Executar transferência de forma atômica
        cursor.execute('UPDATE contas SET saldo = saldo - ? WHERE user_id = ?', (valor, id_origem))
        cursor.execute('UPDATE contas SET saldo = saldo + ? WHERE user_id = ?', (valor, id_destino))
        
        conn.commit()
        return jsonify({"mensagem": "Transferência concluída com sucesso!"}), 200

    except Exception as e:
        conn.rollback()
        return jsonify({"erro": "Erro interno ao processar transferência"}), 500
    finally:
        conn.close()

@app.route('/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({"mensagem": "Logout realizado com sucesso!"}), 200

if __name__ == '__main__':
    # ════════════════════════════════════════════════════════════════════════════════
    # VUL-05 — Desativar modo Debug (OWASP A05:2021-Security Misconfiguration)
    # ANTES: app.run(debug=True)
    # DEPOIS: debug=False para evitar exposição de stack traces e execução de código.
    # ════════════════════════════════════════════════════════════════════════════════
    app.run(debug=False)
