"""SQLite 数据库层。全程参数化查询防 SQL 注入。"""

import sqlite3, os, time
from sqlite3 import IntegrityError

DB_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(DB_DIR, "voting.db")

# 私钥存入 filesystem（0600权限），不存数据库
KEY_DIR = os.path.join(DB_DIR, "keys")
os.makedirs(KEY_DIR, exist_ok=True)

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'voter',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS elections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    created_by INTEGER NOT NULL,
    max_voters INTEGER NOT NULL DEFAULT 2,
    status TEXT NOT NULL DEFAULT 'open',
    p_hex TEXT NOT NULL, g_hex TEXT NOT NULL,
    h_hex TEXT NOT NULL,
    key_path TEXT NOT NULL DEFAULT '',
    sm2_pubkey TEXT NOT NULL DEFAULT '',
    sm2_privkey_path TEXT NOT NULL DEFAULT '',
    tally_yes INTEGER DEFAULT NULL,
    tally_no INTEGER DEFAULT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (created_by) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id INTEGER NOT NULL, voter_id INTEGER NOT NULL,
    c1 TEXT NOT NULL, c2 TEXT NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(election_id, voter_id),
    FOREIGN KEY (election_id) REFERENCES elections(id),
    FOREIGN KEY (voter_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS election_participants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    election_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    UNIQUE(election_id, user_id),
    FOREIGN KEY (election_id) REFERENCES elections(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
"""


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA_SQL)
    from werkzeug.security import generate_password_hash
    if not conn.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone():
        import secrets
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(24)
        conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
                     ("admin", generate_password_hash(pw)))
        conn.commit()
        print(f"[!] 管理员密码: {pw}  (可通过环境变量 ADMIN_PASSWORD 自定义)")
    conn.close()

def create_user(username, password_hash, role="voter"):
    conn = get_db()
    cur = conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                       (username, password_hash, role))
    conn.commit()
    uid = cur.lastrowid; conn.close(); return uid

def get_user_by_username(username):
    conn = get_db()
    r = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close(); return dict(r) if r else None

def get_user_by_id(uid):
    conn = get_db()
    r = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close(); return dict(r) if r else None

# key_path 为相对路径，指向 keys/ 目录下的私钥文件
def create_election(title, description, created_by, max_voters,
                    p_hex, g_hex, h_hex, key_path, sm2_pubkey, sm2_privkey_path):
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO elections (title,description,created_by,max_voters,"
        "p_hex,g_hex,h_hex,key_path,sm2_pubkey,sm2_privkey_path) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (title,description,created_by,max_voters,p_hex,g_hex,h_hex,
         key_path,sm2_pubkey,sm2_privkey_path))
    conn.commit()
    eid = cur.lastrowid; conn.close(); return eid

def get_election(election_id):
    conn = get_db()
    r = conn.execute("SELECT * FROM elections WHERE id=?", (election_id,)).fetchone()
    conn.close(); return dict(r) if r else None

def list_open_elections():
    conn = get_db()
    rows = conn.execute("SELECT e.*,u.username creator_name FROM elections e "
        "JOIN users u ON e.created_by=u.id WHERE e.status='open' "
        "ORDER BY e.created_at DESC").fetchall()
    conn.close(); return [dict(r) for r in rows]

def list_all_elections():
    conn = get_db()
    rows = conn.execute("SELECT e.*,u.username creator_name,"
        "(SELECT COUNT(*) FROM votes WHERE election_id=e.id) vote_count "
        "FROM elections e JOIN users u ON e.created_by=u.id "
        "ORDER BY e.created_at DESC").fetchall()
    conn.close(); return [dict(r) for r in rows]

def save_tally(election_id, tally_yes, tally_no):
    """保存计票结果到 election 记录（用于关闭后删除密钥后仍可查看）。"""
    conn = get_db()
    conn.execute("UPDATE elections SET tally_yes=?, tally_no=? WHERE id=?",
                 (tally_yes, tally_no, election_id))
    conn.commit(); conn.close()


def delete_election_keys(election_id):
    """删除选举的 ElGamal 和 SM2 私钥文件。"""
    e = get_election(election_id)
    if not e:
        return
    import os, logging
    for key_attr in ("key_path", "sm2_privkey_path"):
        rel_path = e.get(key_attr, "")
        if rel_path:
            full_path = os.path.join(KEY_DIR, os.path.basename(rel_path))
            try:
                if os.path.exists(full_path):
                    os.remove(full_path)
                    logging.info(f"Deleted key file: {full_path}")
            except OSError as ex:
                logging.error(f"Failed to delete {full_path}: {ex}")


def close_election(election_id):
    conn = get_db()
    conn.execute("UPDATE elections SET status='closed' WHERE id=?", (election_id,))
    conn.commit(); conn.close()

_MAX_RETRIES = 3
def cast_vote(election_id, voter_id, c1, c2, signature=""):
    for attempt in range(_MAX_RETRIES):
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO votes (election_id,voter_id,c1,c2,signature) VALUES (?,?,?,?,?)",
                         (election_id, voter_id, c1, c2, signature))
            conn.execute("COMMIT")
            return True
        except IntegrityError:
            conn.execute("ROLLBACK")
            return False
        except sqlite3.OperationalError as e:
            conn.execute("ROLLBACK")
            if "database is locked" in str(e) and attempt < _MAX_RETRIES - 1:
                import logging
                logging.warning(f"DB locked, retry {attempt+1}/{_MAX_RETRIES}")
                time.sleep(0.05 * (attempt + 1))
                continue
            return False
        finally:
            conn.close()
    return False

def has_voted(election_id, voter_id):
    conn = get_db()
    r = conn.execute("SELECT id FROM votes WHERE election_id=? AND voter_id=?",
                     (election_id, voter_id)).fetchone()
    conn.close(); return r is not None

def get_votes_for_election(election_id):
    conn = get_db()
    rows = conn.execute("SELECT v.*, u.username FROM votes v "
        "JOIN users u ON v.voter_id=u.id WHERE v.election_id=?", (election_id,)).fetchall()
    conn.close(); return [dict(r) for r in rows]

def get_voter_count(election_id):
    conn = get_db()
    r = conn.execute("SELECT COUNT(*) cnt FROM votes WHERE election_id=?",
                     (election_id,)).fetchone()
    conn.close(); return r["cnt"] if r else 0

def add_participant(election_id, user_id):
    conn = get_db()
    try:
        conn.execute("INSERT OR IGNORE INTO election_participants(election_id,user_id) VALUES (?,?)",
                     (election_id, user_id))
        conn.commit(); return True
    except IntegrityError:
        return False
    finally:
        conn.close()

def remove_participant(election_id, user_id):
    conn = get_db()
    conn.execute("DELETE FROM election_participants WHERE election_id=? AND user_id=?",
                 (election_id, user_id))
    conn.commit(); conn.close()

def is_participant(election_id, user_id):
    conn = get_db()
    r = conn.execute("SELECT id FROM election_participants WHERE election_id=? AND user_id=?",
                     (election_id, user_id)).fetchone()
    conn.close(); return r is not None

def list_participants(election_id):
    conn = get_db()
    rows = conn.execute("SELECT u.id,u.username FROM election_participants ep "
        "JOIN users u ON ep.user_id=u.id WHERE ep.election_id=? ORDER BY u.username",
        (election_id,)).fetchall()
    conn.close(); return [dict(r) for r in rows]

def list_non_participant_voters(election_id):
    conn = get_db()
    rows = conn.execute("SELECT id,username FROM users WHERE role='voter' "
        "AND id NOT IN (SELECT user_id FROM election_participants WHERE election_id=?) "
        "ORDER BY username", (election_id,)).fetchall()
    conn.close(); return [dict(r) for r in rows]

def get_election_result_summary(election_id):
    e = get_election(election_id)
    if not e: return None
    total = get_voter_count(election_id)
    if total == 0: return {"total":0,"yes":0,"no":0}
    # 优先使用预存计票结果（密钥已删除时回退）
    if e.get("tally_yes") is not None and e.get("tally_no") is not None:
        return {"total": total, "yes": e["tally_yes"], "no": e["tally_no"]}
    try:
        from crypto.elgamal import decrypt
        from crypto.homomorphic import ElGamalVote
        p = int(e["p_hex"],16); g = int(e["g_hex"],16)
        key_path = os.path.join(KEY_DIR, os.path.basename(e["key_path"]))
        with open(key_path) as f:
            x_hex = f.read().strip()
        x = int(x_hex, 16); x_hex = ""
        # 验签后聚合（sm2_verify 内部做 SM3 哈希）
        from crypto.sm2_crypto import sm2_verify
        sm2_pub = e.get("sm2_pubkey", "")
        valid_cts = []
        for v in get_votes_for_election(election_id):
            sig = v.get("signature", "")
            if sm2_pub:
                if sig and sm2_verify(sm2_pub, sig, (v["c1"]+v["c2"]).encode()):
                    valid_cts.append((int(v["c1"],16), int(v["c2"],16)))
            else:
                valid_cts.append((int(v["c1"],16), int(v["c2"],16)))
        c1a,c2a = ElGamalVote.aggregate(valid_cts, p)
        yes = ElGamalVote.decode_tally(decrypt({"p":p,"x":x},c1a,c2a),g,p,e["max_voters"])
        if yes == -1:
            import logging
            logging.error(f"decode_tally failed for election {election_id}")
            return None
        return {"total":total,"yes":yes,"no":total-yes}
    except Exception:
        return None