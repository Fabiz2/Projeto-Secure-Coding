import sqlite3
import bcrypt

def setup_database():
    conn = sqlite3.connect('banco.db')
    cursor = conn.cursor()

    # Criar tabela users
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash BLOB NOT NULL
        )
    ''')

    # Criar tabela contas
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS contas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            saldo REAL NOT NULL DEFAULT 0.0
        )
    ''')

    # Usuários de teste
    test_users = [
        ('alice', 'senha123'),
        ('bob', 'senha456')
    ]

    for username, password in test_users:
        # VUL-02: Hash forte com bcrypt (A02:2021-Cryptographic Failures)
        salt = bcrypt.gensalt(rounds=12)
        pwd_hash = bcrypt.hashpw(password.encode('utf-8'), salt)
        
        try:
            # VUL-03: Query parametrizada para inserção (A03:2021-Injection)
            cursor.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (username, pwd_hash))
            user_id = cursor.lastrowid
            
            # Criar conta inicial com saldo
            cursor.execute('INSERT INTO contas (user_id, saldo) VALUES (?, ?)', (user_id, 1000.0))
        except sqlite3.IntegrityError:
            print(f"Usuário {username} já existe.")

    conn.commit()
    conn.close()
    print("Banco de dados inicializado com sucesso!")

if __name__ == "__main__":
    setup_database()
