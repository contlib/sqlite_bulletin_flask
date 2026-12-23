# pip install flask python-dotenv
from flask import Flask, render_template, request, jsonify, session
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash
# env
from dotenv import load_dotenv
import os

app = Flask(__name__)

load_dotenv()  # .env 파일 로드

app.secret_key = os.getenv('SECRET_KEY')
DB_PATH = Path(__file__).resolve().parent / 'bulletin.db'


def init_db():
    """앱 구동 시 SQLite 데이터베이스 및 테이블 생성"""
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        print("💡 DB 초기화 완료")
    finally:
        conn.close()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

@app.route('/')
@app.route('/index')
def home():
    return render_template('index.html')

# --- AUTH API ---
@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    if 'user_id' in session:
        return jsonify({'logged_in': True, 'name': session['name'], 'id': session['user_id']})
    return jsonify({'logged_in': False})

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (data.get('username'),))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if user and check_password_hash(user['password'], data.get('password')):
        session['user_id'] = user['id']
        session['name'] = user['name']
        return jsonify({'success': True})
    return jsonify({'success': False, 'message': '계정 정보가 일치하지 않습니다.'}), 401

@app.route('/api/auth/join', methods=['POST'])
def join():
    data = request.get_json()
    conn = get_db()
    cursor = conn.cursor()
    try:
        hashed_pw = generate_password_hash(data.get('password'))
        cursor.execute("INSERT INTO users (username, password, name) VALUES (?, ?, ?)",
                       (data.get('username'), hashed_pw, data.get('name')))
        conn.commit()
        return jsonify({'success': True})
    except sqlite3.IntegrityError:
        return jsonify({'success': False, 'message': '이미 존재하는 아이디입니다.'}), 400
    finally:
        cursor.close()
        conn.close()

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'success': True})

# --- CRUD API ---
@app.route('/api/posts', methods=['GET'])
def get_posts():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT p.id, p.title, u.name as author, strftime('%Y-%m-%d', p.created_at) as date
        FROM posts p JOIN users u ON p.user_id = u.id ORDER BY p.id DESC
    """)
    posts = [dict(post) for post in cursor.fetchall()]
    cursor.close()
    conn.close()
    return jsonify(posts)

@app.route('/api/posts/<int:post_id>', methods=['GET'])
def get_post(post_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT p.id, p.title, p.content, u.name as author, p.user_id 
        FROM posts p JOIN users u ON p.user_id = u.id WHERE p.id = ?
    """, (post_id,))
    row = cursor.fetchone()
    post = dict(row) if row else None
    cursor.close()
    conn.close()
    
    if post:
        is_owner = (session.get('user_id') == post['user_id'])
        return jsonify({'post': post, 'is_owner': is_owner})
    return jsonify({'message': '글이 없습니다.'}), 404

@app.route('/api/posts', methods=['POST'])
def write_post():
    if 'user_id' not in session: return jsonify({'message': '로그인 필요'}), 401
    data = request.get_json()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO posts (title, content, user_id) VALUES (?, ?, ?)",
                   (data.get('title'), data.get('content'), session['user_id']))
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({'success': True})

@app.route('/api/posts/<int:post_id>', methods=['PUT'])
def edit_post(post_id):
    if 'user_id' not in session: return jsonify({'message': '로그인 필요'}), 401
    data = request.get_json()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE posts SET title = ?, content = ? WHERE id = ? AND user_id = ?",
                   (data.get('title'), data.get('content'), post_id, session['user_id']))
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({'success': True})

@app.route('/api/posts/<int:post_id>', methods=['DELETE'])
def delete_post(post_id):
    if 'user_id' not in session: return jsonify({'message': '로그인 필요'}), 401
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM posts WHERE id = ? AND user_id = ?", (post_id, session['user_id']))
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({'success': True})

# 공통으로 init_db()를 호출하여 앱 구동 시 DB 초기화
init_db()

if __name__ == '__main__':
    app.run(debug=True,host="0.0.0.0", port=5000)
