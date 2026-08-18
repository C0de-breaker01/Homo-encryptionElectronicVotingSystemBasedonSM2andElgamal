"""Flask 主应用：用户认证、SM2签名验证、ElGamal同态加密投票。"""

import os, secrets, re
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash

from crypto.homomorphic import ElGamalVote
from crypto.elgamal import encrypt, decrypt
from db import (
    init_db, create_user, get_user_by_username, get_user_by_id,
    create_election, get_election, list_open_elections,
    list_all_elections, close_election,
    cast_vote, has_voted, get_votes_for_election, get_voter_count,
    add_participant, remove_participant, is_participant,
    list_participants, list_non_participant_voters, get_election_result_summary,
    save_tally, delete_election_keys,
    KEY_DIR,
)

from crypto.sm2_crypto import sm2_sign, sm2_verify, generate_sm2_keypair

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.environ.get("ENABLE_SECURE_COOKIE") == "1":
    app.config["SESSION_COOKIE_SECURE"] = True
init_db()


def _sanitize_text(text, maxlen=200):
    text = (text or "").strip()[:maxlen]
    return "".join(c for c in text if c.isprintable() or c in " \n\r")

def _get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]

def _verify_csrf():
    t = request.form.get("_csrf_token", "")
    return bool(t and t == session.get("_csrf_token"))

def _require_csrf(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if request.method == "POST" and not _verify_csrf():
            flash("安全验证失败，请重试", "danger")
            return redirect(request.referrer or url_for("index"))
        return f(*a, **kw)
    return wrapper

def _current_user():
    uid = session.get("user_id")
    return get_user_by_id(uid) if uid else None

def _login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "user_id" not in session:
            flash("请先登录", "warning")
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper

def _admin_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        u = _current_user()
        if not u:
            flash("请先登录", "warning"); return redirect(url_for("login"))
        if u["role"] != "admin":
            flash("仅管理员可执行此操作", "danger"); return redirect(url_for("index"))
        return f(*a, **kw)
    return wrapper


# ---- 认证 ----

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", csrf_token=_get_csrf_token())
    username = _sanitize_text(request.form.get("username", ""), 50)
    password = request.form.get("password", "")
    if not username or not password:
        flash("请填写用户名和密码", "danger")
        return render_template("login.html", csrf_token=_get_csrf_token())
    user = get_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        flash("用户名或密码错误", "danger")
        return render_template("login.html", csrf_token=_get_csrf_token())
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["_csrf_token"] = secrets.token_hex(16)
    flash(f"欢迎回来，{user['username']}！", "success")
    return redirect(url_for("index"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", csrf_token=_get_csrf_token())
    username = _sanitize_text(request.form.get("username", ""), 50)
    password = request.form.get("password", "")
    password2 = request.form.get("password2", "")
    errs = []
    if len(username) < 2 or len(username) > 50:
        errs.append("用户名长度 2-50 字符")
    if not re.match(r"^[a-zA-Z0-9_\u4e00-\u9fff]+$", username):
        errs.append("用户名只能包含字母、数字、下划线和中文")
    if len(password) < 6: errs.append("密码至少 6 个字符")
    if password != password2: errs.append("两次密码输入不一致")
    if errs:
        for e in errs: flash(e, "danger")
        return render_template("register.html", csrf_token=_get_csrf_token())
    if get_user_by_username(username):
        flash("用户名已被注册", "danger")
        return render_template("register.html", csrf_token=_get_csrf_token())
    create_user(username, generate_password_hash(password), "voter")
    flash("注册成功！请登录", "success")
    return redirect(url_for("login"))

@app.route("/logout")
def logout():
    session.clear()
    flash("已退出登录", "info")
    return redirect(url_for("index"))


# ---- 页面 ----

@app.route("/")
def index():
    user = _current_user()
    elections = list_all_elections() if user else list_open_elections()
    return render_template("index.html", user=user, elections=elections)

@app.route("/election/<int:eid>")
@_login_required
def election_page(eid):
    user = _current_user()
    election = get_election(eid)
    if not election:
        flash("投票不存在", "danger"); return redirect(url_for("index"))
    invited = (user["role"] == "admin") or is_participant(eid, user["id"])
    already = has_voted(eid, user["id"])
    vote_count = get_voter_count(eid)
    return render_template("vote.html", user=user, election=election,
        already_voted=already, vote_count=vote_count,
        invited=invited, csrf_token=_get_csrf_token())

@app.route("/election/<int:eid>/result")
def result_page(eid):
    user = _current_user()
    election = get_election(eid)
    if not election:
        flash("投票不存在", "danger"); return redirect(url_for("index"))
    total_cast = get_voter_count(eid)
    votes_data = get_votes_for_election(eid)
    tally_yes = tally_no = None
    can_tally = (election["status"] == "closed" or total_cast > 0)

    # 验证元数据
    result_valid = False
    sig_ok = 0; sig_total = 0; c1_agg = c2_agg = None

    # 若私钥已删除（关闭时自动销毁），使用预存的计票结果
    if election.get("tally_yes") is not None and election.get("tally_no") is not None:
        tally_yes = election["tally_yes"]
        tally_no = election["tally_no"]
    elif can_tally and total_cast > 0:
        try:
            p = int(election["p_hex"], 16); g = int(election["g_hex"], 16)
            key_path = os.path.join(KEY_DIR, os.path.basename(election["key_path"]))
            with open(key_path) as f:
                x_hex = f.read().strip()
            x = int(x_hex, 16); x_hex = ""

            sm2_pub = election.get("sm2_pubkey", "")
            valid_cts = []
            for v in votes_data:
                sig = v.get("signature", "")
                if sm2_pub:
                    sig_total += 1 if sig else 0
                    if sig:
                        if sm2_verify(sm2_pub, sig, (v["c1"]+v["c2"]).encode()):
                            valid_cts.append((int(v["c1"],16), int(v["c2"],16)))
                            sig_ok += 1
                        else:
                            import logging
                            logging.warning(f"vote {v['id']} sig invalid, skipped")
                else:
                    valid_cts.append((int(v["c1"],16), int(v["c2"],16)))

            if valid_cts:
                c1_agg, c2_agg = ElGamalVote.aggregate(valid_cts, p)
                gs = decrypt({"p": p, "x": x}, c1_agg, c2_agg)
                tally_yes = ElGamalVote.decode_tally(gs, g, p, election["max_voters"])
                if tally_yes == -1:
                    flash("计票异常：选票数据可能被篡改", "danger")
                    tally_yes = tally_no = None
                else:
                    tally_no = total_cast - tally_yes
            else:
                flash("没有合法选票可计票", "danger")

        except Exception as exc:
            flash(f"计票错误: {exc}", "danger")

    # 结果有效性判定
    result_valid = (
        tally_yes is not None
        and (sig_total == 0 or sig_ok == sig_total)
        and tally_yes + tally_no == total_cast
    )

    return render_template("result.html", user=user, election=election,
        total_cast=total_cast, tally_yes=tally_yes, tally_no=tally_no,
        votes=votes_data, c1_agg=c1_agg, c2_agg=c2_agg,
        sig_ok=sig_ok, sig_total=sig_total, result_valid=result_valid,
        csrf_token=_get_csrf_token())


# ---- 投票操作 ----

@app.route("/election/<int:eid>/vote", methods=["POST"])
@_login_required
@_require_csrf
def submit_vote(eid):
    user = _current_user()
    election = get_election(eid)
    if not election:
        flash("投票不存在", "danger"); return redirect(url_for("index"))
    # 校验先于加密
    if user["role"] != "admin" and not is_participant(eid, user["id"]):
        flash("你未被邀请参与此投票", "danger"); return redirect(url_for("index"))
    if election["status"] != "open":
        flash("该投票已关闭", "danger"); return redirect(url_for("index"))
    if has_voted(eid, user["id"]):
        flash("你已经投过票了", "danger"); return redirect(url_for("election_page",eid=eid))
    vote_val = request.form.get("vote")
    if vote_val not in ("0","1"):
        flash("无效的投票选项", "danger"); return redirect(url_for("election_page",eid=eid))

    try:
        p = int(election["p_hex"], 16); g = int(election["g_hex"], 16)
        h = int(election["h_hex"], 16)
        m = g if int(vote_val) == 1 else 1
        c1, c2 = encrypt({"p":p,"g":g,"h":h}, m)
        c1h, c2h = hex(c1), hex(c2)

        # SM2 签名（内部使用 SM3 摘要）
        sig = ""
        if election.get("sm2_privkey_path"):
            priv_path = os.path.join(KEY_DIR, os.path.basename(election["sm2_privkey_path"]))
            with open(priv_path) as f:
                sm2_priv = f.read().strip()
            sig = sm2_sign(sm2_priv, (c1h + c2h).encode())
            sm2_priv = ""

        if cast_vote(eid, user["id"], c1h, c2h, sig):
            flash("投票成功！选票已加密并签名", "success")
        else:
            flash("投票失败（可能已投过）", "danger")
    except Exception as exc:
        flash(f"加密错误: {exc}", "danger")
    return redirect(url_for("election_page", eid=eid))


# ---- 管理员 ----

@app.route("/admin")
@_admin_required
def admin_dashboard():
    user = _current_user()
    elections = list_all_elections()
    results = {}
    for e in elections:
        s = get_election_result_summary(e["id"])
        if s: results[e["id"]] = s
    return render_template("admin.html", user=user, elections=elections,
                           results=results, csrf_token=_get_csrf_token())

@app.route("/admin/create", methods=["GET", "POST"])
@_admin_required
@_require_csrf
def create_election_page():
    user = _current_user()
    if request.method == "GET":
        return render_template("create.html", user=user, csrf_token=_get_csrf_token())
    title = _sanitize_text(request.form.get("title", ""), 100)
    desc = _sanitize_text(request.form.get("description", ""), 500)
    try:
        mv = int(request.form.get("max_voters", "2"))
    except ValueError:
        mv = 2
    mv = max(1, min(mv, 50))
    if not title:
        flash("请填写投票标题", "danger")
        return render_template("create.html", user=user, csrf_token=_get_csrf_token())
    try:
        ev = ElGamalVote()

        # 私钥写入文件（0600权限）而非DB
        eid_str = f"election_{int(secrets.token_hex(4),16)}"
        key_path = f"{eid_str}_elg.key"
        full_key_path = os.path.join(KEY_DIR, key_path)
        with open(full_key_path, "w") as f:
            f.write(hex(ev._sk["x"]))
        os.chmod(full_key_path, 0o600)

        # 为该选举生成 SM2 密钥对用于签名验证
        sm2_kp = generate_sm2_keypair()
        sm2_priv_path = f"{eid_str}_sm2.key"
        full_sm2_path = os.path.join(KEY_DIR, sm2_priv_path)
        with open(full_sm2_path, "w") as f:
            f.write(sm2_kp.private_key)
        os.chmod(full_sm2_path, 0o600)

        eid = create_election(title, desc, user["id"], mv,
                              hex(ev._pk["p"]), hex(ev._pk["g"]), hex(ev._pk["h"]),
                              key_path, sm2_kp.public_key, sm2_priv_path)
        flash(f"投票「{title}」创建成功！", "success")
        return redirect(url_for("election_page", eid=eid))
    except Exception as exc:
        flash(f"创建失败: {exc}", "danger")
        return render_template("create.html", user=user, csrf_token=_get_csrf_token())

@app.route("/admin/close/<int:eid>", methods=["POST"])
@_admin_required
@_require_csrf
def close_election_route(eid):
    election = get_election(eid)
    if not election:
        flash("投票不存在", "danger"); return redirect(url_for("admin_dashboard"))

    # 先计票（需要私钥），再保存结果、删除密钥、关闭投票
    tally_yes = tally_no = None
    try:
        p = int(election["p_hex"], 16); g = int(election["g_hex"], 16)
        key_path = os.path.join(KEY_DIR, os.path.basename(election["key_path"]))
        with open(key_path) as f:
            x_hex = f.read().strip()
        x = int(x_hex, 16); x_hex = ""

        votes_data = get_votes_for_election(eid)
        valid_cts = [(int(v["c1"],16), int(v["c2"],16)) for v in votes_data]
        if valid_cts:
            c1a, c2a = ElGamalVote.aggregate(valid_cts, p)
            gs = decrypt({"p": p, "x": x}, c1a, c2a)
            yes = ElGamalVote.decode_tally(gs, g, p, election["max_voters"])
            if yes != -1:
                tally_yes = yes
                tally_no = len(valid_cts) - yes
    except Exception as exc:
        flash(f"计票异常: {exc}", "warning")

    if tally_yes is not None:
        save_tally(eid, tally_yes, tally_no)
        delete_election_keys(eid)  # 密文可查，私钥不再保留
    else:
        flash("无合法选票，跳过密钥删除", "info")

    close_election(eid)
    close_election(eid)
    flash(f"投票「{election['title']}」已关闭，私钥已销毁", "success")
    return redirect(url_for("result_page", eid=eid))


# ---- 参与者管理 ----

@app.route("/admin/participants/<int:eid>")
@_admin_required
def manage_participants(eid):
    election = get_election(eid)
    if not election:
        flash("投票不存在", "danger"); return redirect(url_for("admin_dashboard"))
    return render_template("participants.html", user=_current_user(), election=election,
        participants=list_participants(eid),
        available=list_non_participant_voters(eid),
        csrf_token=_get_csrf_token())

@app.route("/admin/participants/<int:eid>/add", methods=["POST"])
@_admin_required
@_require_csrf
def add_participant_route(eid):
    uid = request.form.get("user_id")
    if uid and uid.isdigit():
        add_participant(eid, int(uid))
        flash("已添加投票人", "success")
    return redirect(url_for("manage_participants", eid=eid))

@app.route("/admin/participants/<int:eid>/remove", methods=["POST"])
@_admin_required
@_require_csrf
def remove_participant_route(eid):
    uid = request.form.get("user_id")
    if uid and uid.isdigit():
        remove_participant(eid, int(uid))
        flash("已移除投票人", "info")
    return redirect(url_for("manage_participants", eid=eid))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"  ElGamal 同态加密电子投票系统  http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)