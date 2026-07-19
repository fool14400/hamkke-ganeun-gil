import json
import os
import base64
import hashlib
import secrets
from flask import Flask, request, jsonify, send_from_directory
from database import get_db, init_db

app = Flask(__name__, static_folder="static", template_folder="templates")

ALL_LANGS = [
    "ko",
    "en",
    "ja",
    "zh-cn",
    "vi",
    "th",
    "ru",
    "uz",
    "mn",
    "km",
    "tl",
    "id",
    "tr",
    "de",
    "fr",
]
GOOGLE_TRANSLATOR = None


def get_translator():
    global GOOGLE_TRANSLATOR
    if GOOGLE_TRANSLATOR is None:
        from googletrans import Translator

        GOOGLE_TRANSLATOR = Translator()
    return GOOGLE_TRANSLATOR


CAT_NAME_COL = {
    "en": "name_en",
    "ja": "name_ja",
    "zh-cn": "name_zh",
    "vi": "name_vi",
    "th": "name_th",
    "ru": "name_ru",
    "uz": "name_uz",
    "mn": "name_mn",
    "km": "name_km",
    "tl": "name_tl",
    "id": "name_id",
    "tr": "name_tr",
    "de": "name_de",
    "fr": "name_fr",
}
CAT_DESC_COL = {
    "en": "desc_en",
    "ja": "desc_ja",
    "zh-cn": "desc_zh",
    "vi": "desc_vi",
    "th": "desc_th",
    "ru": "desc_ru",
    "uz": "desc_uz",
    "mn": "desc_mn",
    "km": "desc_km",
    "tl": "desc_tl",
    "id": "desc_id",
    "tr": "desc_tr",
    "de": "desc_de",
    "fr": "desc_fr",
}

CATEGORY_TRANSLATION_CACHE = {}


def localize_category(post_dict, language):
    name_col = CAT_NAME_COL.get(language)
    desc_col = CAT_DESC_COL.get(language)
    if name_col and post_dict.get(name_col):
        post_dict["category_name"] = post_dict[name_col]
    if desc_col and post_dict.get(desc_col):
        post_dict["category_description"] = post_dict[desc_col]
    return post_dict


def translate_text(text, source_lang, target_langs):
    try:
        translator = get_translator()
        translations = {}
        for lang in target_langs:
            if lang == source_lang:
                continue
            result = translator.translate(text, dest=lang, src=source_lang)
            translations[lang] = result.text
        return translations
    except Exception as e:
        print(f"Translation error: {e}")
        return {}


@app.route("/")
def index():
    return send_from_directory("templates", "index.html")


# --- 헬스 체크 ---
@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


# --- 인증 ---
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def generate_token():
    return secrets.token_hex(32)


@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = request.get_json()
    nickname = data.get("nickname", "").strip()
    password = data.get("password", "").strip()
    languages = json.dumps(data.get("languages", ["ko"]))

    if not nickname or not password:
        return jsonify({"error": "닉네임과 비밀번호를 입력해주세요"}), 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE nickname = ? AND is_guest = 0", (nickname,)
    ).fetchone()
    if existing:
        db.close()
        return jsonify({"error": "이미 사용 중인 닉네임이에요"}), 400

    pwd_hash = hash_password(password)
    auth_token = generate_token()
    cursor = db.execute(
        "INSERT INTO users (nickname, password_hash, auth_token, preferred_languages, is_guest) VALUES (?, ?, ?, ?, 0)",
        (nickname, pwd_hash, auth_token, languages),
    )
    db.commit()
    user_id = cursor.lastrowid
    db.close()
    return jsonify({"user_id": user_id, "auth_token": auth_token, "nickname": nickname})


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json()
    nickname = data.get("nickname", "").strip()
    password = data.get("password", "").strip()

    if not nickname or not password:
        return jsonify({"error": "닉네임과 비밀번호를 입력해주세요"}), 400

    is_admin_login = nickname == "BAMGOGUMA" and password == "BAMGOGUMA"
    pwd_hash = hash_password(password)
    db = get_db()

    if is_admin_login:
        user = db.execute(
            "SELECT * FROM users WHERE nickname = 'BAMGOGUMA' AND is_admin = 1"
        ).fetchone()
        if not user:
            auth_token = generate_token()
            cursor = db.execute(
                "INSERT INTO users (nickname, password_hash, auth_token, preferred_languages, is_admin) VALUES (?, ?, ?, ?, 1)",
                ("BAMGOGUMA", pwd_hash, auth_token, json.dumps(["ko"])),
            )
            db.commit()
            user = db.execute(
                "SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
    else:
        user = db.execute(
            "SELECT * FROM users WHERE nickname = ? AND password_hash = ? AND is_guest = 0 AND is_admin = 0",
            (nickname, pwd_hash),
        ).fetchone()

    if not user:
        db.close()
        return jsonify({"error": "닉네임 또는 비밀번호가 일치하지 않아요"}), 401

    auth_token = generate_token()
    db.execute("UPDATE users SET auth_token = ? WHERE id = ?", (auth_token, user["id"]))
    db.commit()
    db.close()
    return jsonify(
        {
            "user_id": user["id"],
            "auth_token": auth_token,
            "nickname": user["nickname"],
            "languages": json.loads(user["preferred_languages"]),
            "is_admin": bool(user["is_admin"]),
        }
    )


@app.route("/api/auth/guest", methods=["POST"])
def auth_guest():
    data = request.get_json() or {}
    languages = data.get("languages", ["ko"])
    if not isinstance(languages, list) or len(languages) == 0:
        languages = ["ko"]
    db = get_db()
    auth_token = generate_token()
    prefix = "guest_" + secrets.token_hex(4)
    cursor = db.execute(
        "INSERT INTO users (nickname, auth_token, preferred_languages, is_guest) VALUES (?, ?, ?, 1)",
        (prefix, auth_token, json.dumps(languages)),
    )
    db.commit()
    user_id = cursor.lastrowid
    db.close()
    return jsonify(
        {
            "user_id": user_id,
            "auth_token": auth_token,
            "nickname": prefix,
            "languages": languages,
        }
    )


@app.route("/api/auth/verify", methods=["POST"])
def auth_verify():
    data = request.get_json()
    user_id = data.get("user_id")
    auth_token = data.get("auth_token")

    if not user_id or not auth_token:
        return jsonify({"valid": False}), 400

    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ? AND auth_token = ?", (user_id, auth_token)
    ).fetchone()
    db.close()

    if not user:
        return jsonify({"valid": False, "error": "인증 정보가 만료되었어요"}), 401

    return jsonify(
        {
            "valid": True,
            "user_id": user["id"],
            "nickname": user["nickname"],
            "languages": json.loads(user["preferred_languages"]),
            "is_guest": bool(user["is_guest"]),
            "is_admin": bool(user["is_admin"]),
        }
    )


@app.route("/api/auth/delete-account", methods=["POST"])
def auth_delete_account():
    data = request.get_json()
    user_id = data.get("user_id")
    auth_token = data.get("auth_token")
    mode = data.get("mode", "keep_posts")

    if not user_id or not auth_token:
        return jsonify({"error": "인증 정보가 필요해요"}), 400

    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ? AND auth_token = ?", (user_id, auth_token)
    ).fetchone()

    if not user:
        db.close()
        return jsonify({"error": "인증 정보가 유효하지 않아요"}), 401

    if mode == "delete_all":
        post_ids = db.execute(
            "SELECT id FROM posts WHERE user_id = ?", (user_id,)
        ).fetchall()
        for post in post_ids:
            db.execute("DELETE FROM translations WHERE post_id = ?", (post["id"],))
            db.execute("DELETE FROM likes WHERE post_id = ?", (post["id"],))
            db.execute("DELETE FROM comments WHERE post_id = ?", (post["id"],))
            db.execute("DELETE FROM bookmarks WHERE post_id = ?", (post["id"],))
            db.execute("DELETE FROM reports WHERE post_id = ?", (post["id"],))
            db.execute("DELETE FROM posts WHERE id = ?", (post["id"],))
        db.execute("DELETE FROM likes WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM bookmarks WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM reports WHERE reporter_id = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    else:
        db.execute(
            "UPDATE users SET nickname = ?, password_hash = NULL, auth_token = NULL WHERE id = ?",
            ("탈퇴한 사용자", user_id),
        )

    db.commit()
    db.close()
    return jsonify({"status": "deleted"})


@app.route("/api/translate-i18n", methods=["POST"])
def translate_i18n():
    data = request.get_json()
    target_lang = data.get("target_lang", "en")
    keys = data.get("keys", [])

    if not keys or not target_lang:
        return jsonify({}), 400

    en_texts = {
        "appTitle": "Hamkke (Together)",
        "appDesc": "Experience sharing community for multicultural families",
        "nav_home": "Home",
        "nav_write": "Write",
        "nav_my": "My",
        "search_placeholder": "Search stories...",
        "search_btn": "Search",
        "category_title": "Categories",
        "popular_title": "Popular Stories",
        "popular_empty": "No stories yet. Write the first one!",
        "empty_posts": "No stories yet. Will you share your first tip?",
        "back_btn": "Back",
        "sort_latest": "Latest",
        "sort_likes": "Most Liked",
        "post_detail": "Story",
        "lang_select": "Language",
        "show_original": "Show original",
        "show_translated": "Show translation",
        "save": "Save",
        "saved": "Saved",
        "delete": "Delete",
        "delete_confirm": "Delete Story",
        "delete_msg": "Are you sure? Deleted stories cannot be recovered.",
        "cancel": "Cancel",
        "confirm_delete": "Delete",
        "deleted_toast": "Story deleted",
        "comment_title": "Comments",
        "comment_placeholder": "Write a comment...",
        "comment_submit": "Post",
        "comment_registered": "Comment posted",
        "empty_comments": "No comments yet. Be the first!",
        "report": "Report",
        "report_reason": "Reason for report",
        "select_reason": "Please select",
        "report_spam": "Spam/Promotion",
        "report_abuse": "Abuse/Harassment",
        "report_fake": "False information",
        "report_privacy": "Personal info exposure",
        "report_other": "Other",
        "report_complete": "Report submitted",
        "write_title": "Write Story",
        "write_category": "Category",
        "write_select_category": "Select a category",
        "write_post_title": "Title",
        "write_post_title_ph": "Enter a title",
        "write_language": "Original language",
        "write_content": "Content",
        "write_content_ph": 'Share your experience. "Here is how I did it!"',
        "write_add_photo": "Add photos",
        "write_submit": "Publish",
        "write_success": "Story published!",
        "write_no_category": "Please select a category",
        "write_no_content": "Please write something",
        "write_fail": "Failed to publish. Please try again",
        "mypage_title": "My Page",
        "myposts": "My Posts",
        "bookmarks": "Bookmarks",
        "settings": "Settings",
        "logout": "Logout",
        "guest_badge": "Guest",
        "no_myposts": "No posts yet.",
        "no_bookmarks": "No bookmarks yet.",
        "setting_nickname": "Nickname",
        "setting_save": "Save",
        "setting_languages": "Preferred languages",
        "setting_lang_save": "Save language settings",
        "setting_nickname_saved": "Nickname updated",
        "setting_lang_saved": "Language settings saved",
        "setting_nickname_required": "Please enter a nickname",
        "setting_lang_required": "Select at least one language",
        "auth_login": "Login",
        "auth_register": "Sign Up",
        "auth_nickname": "Nickname",
        "auth_nickname_ph": "Enter nickname",
        "auth_password": "Password",
        "auth_password_ph": "Enter password",
        "auth_password2": "Confirm password",
        "auth_password2_ph": "Enter password again",
        "auth_register_lang_label": "Select languages to use in the app",
        "auth_register_lang_desc": "Stories will be auto-translated into your selected languages",
        "auth_register_btn": "Sign Up",
        "auth_login_btn": "Login",
        "auth_guest_btn": "Browse as guest",
        "auth_guest_desc": "As a guest, you can write and like posts, but your account will be lost if you switch devices.",
        "auth_no_nickname": "Please enter a nickname",
        "auth_no_password": "Please enter a password",
        "auth_password_mismatch": "Passwords do not match",
        "auth_password_short": "Password must be at least 4 characters",
        "auth_no_language": "Please select at least one language",
        "auth_nickname_taken": "This nickname is already taken",
        "auth_wrong_credentials": "Incorrect nickname or password",
        "auth_guest_fail": "Failed to start as guest",
        "account_delete_title": "Delete Account",
        "account_delete_desc": "Your account will be permanently deleted.",
        "account_delete_btn": "Delete my account",
        "account_delete_mode_title": "Delete Account",
        "account_delete_mode_desc": "Choose how to proceed",
        "account_keep_posts": "Delete account only (keep posts)",
        "account_keep_posts_desc": 'Your posts will remain with nickname changed to "Deleted user"',
        "account_delete_all": "Delete everything",
        "account_delete_all_desc": "All posts, comments, and likes will be removed",
        "account_delete_final_title": "Are you sure?",
        "account_delete_final_msg_keep": "You chose to keep your posts.",
        "account_delete_final_msg_delete": "You chose to delete everything.",
        "account_delete_warning": "This action cannot be undone.",
        "account_delete_confirm": "Yes, delete",
        "account_delete_success": "Account deleted",
        "account_delete_fail": "Failed to delete account",
        "network_error": "Network error occurred",
        "need_login": "Please login first",
        "search_empty": "No results found for ",
        "category_other": "Other",
        "category_other_desc": "Miscellaneous life info and questions",
        "loading": "Loading...",
        "searching": "Searching...",
        "not_found": "Story not found.",
        "report_check": "Report",
    }

    result = {}
    translator = None
    for key in keys:
        text = en_texts.get(key, key)
        if not text or text == key:
            result[key] = key
            continue
        try:
            if translator is None:
                translator = get_translator()
            translated = translator.translate(text, dest=target_lang, src="en")
            result[key] = translated.text
        except Exception:
            result[key] = text

    return jsonify(result)


# --- 사용자 ---
@app.route("/api/user/register", methods=["POST"])
def register_user():
    data = request.get_json()
    nickname = data.get("nickname", "익명")
    languages = json.dumps(data.get("languages", ["ko"]))
    db = get_db()
    cursor = db.execute(
        "INSERT INTO users (nickname, preferred_languages) VALUES (?, ?)",
        (nickname, languages),
    )
    db.commit()
    user_id = cursor.lastrowid
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    return jsonify(dict(user) if user else {})


@app.route("/api/user/<int:user_id>", methods=["GET"])
def get_user(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    if not user:
        return jsonify({"error": "User not found"}), 404
    user_dict = dict(user)
    user_dict["preferred_languages"] = json.loads(user_dict["preferred_languages"])
    return jsonify(user_dict)


@app.route("/api/user/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    data = request.get_json()
    db = get_db()
    updates = []
    params = []
    if "nickname" in data:
        updates.append("nickname = ?")
        params.append(data["nickname"])
    if "languages" in data:
        updates.append("preferred_languages = ?")
        params.append(json.dumps(data["languages"]))
    if updates:
        params.append(user_id)
        db.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        db.commit()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    user_dict = dict(user)
    user_dict["preferred_languages"] = json.loads(user_dict["preferred_languages"])
    return jsonify(user_dict)


# --- 카테고리 ---
@app.route("/api/categories", methods=["GET"])
def get_categories():
    language = request.args.get("language", "ko")
    db = get_db()
    categories = db.execute("SELECT * FROM categories ORDER BY id").fetchall()
    db.close()

    name_col = CAT_NAME_COL.get(language)
    desc_col = CAT_DESC_COL.get(language)

    result = []
    for c in categories:
        c_dict = dict(c)
        if name_col and c_dict.get(name_col):
            c_dict["name"] = c_dict[name_col]
        if desc_col and c_dict.get(desc_col):
            c_dict["description"] = c_dict[desc_col]
        result.append(c_dict)
    return jsonify(result)


# --- 게시글 ---
@app.route("/api/posts", methods=["GET"])
def get_posts():
    category_id = request.args.get("category_id")
    sort = request.args.get("sort", "latest")
    search = request.args.get("search", "")
    user_id = request.args.get("user_id")
    language = request.args.get("language", "ko")
    page = int(request.args.get("page", 1))
    per_page = 20
    offset = (page - 1) * per_page

    db = get_db()
    sort_col = "likes_count" if sort == "likes" else "created_at"

    if search:
        posts = db.execute(
            f"""
            SELECT DISTINCT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
            FROM posts p
            JOIN users u ON p.user_id = u.id
            JOIN categories c ON p.category_id = c.id
            LEFT JOIN translations t ON t.post_id = p.id
            WHERE p.original_text LIKE ? OR t.translated_text LIKE ?
            ORDER BY p.{sort_col} DESC
            LIMIT ? OFFSET ?
        """,
            (f"%{search}%", f"%{search}%", per_page, offset),
        ).fetchall()
    elif category_id:
        posts = db.execute(
            f"""
            SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
            FROM posts p
            JOIN users u ON p.user_id = u.id
            JOIN categories c ON p.category_id = c.id
            WHERE p.category_id = ?
            ORDER BY p.{sort_col} DESC
            LIMIT ? OFFSET ?
        """,
            (int(category_id), per_page, offset),
        ).fetchall()
    elif user_id:
        posts = db.execute(
            f"""
            SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
            FROM posts p
            JOIN users u ON p.user_id = u.id
            JOIN categories c ON p.category_id = c.id
            WHERE p.user_id = ?
            ORDER BY p.{sort_col} DESC
            LIMIT ? OFFSET ?
        """,
            (int(user_id), per_page, offset),
        ).fetchall()
    else:
        posts = db.execute(
            f"""
            SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
            FROM posts p
            JOIN users u ON p.user_id = u.id
            JOIN categories c ON p.category_id = c.id
            ORDER BY p.{sort_col} DESC
            LIMIT ? OFFSET ?
        """,
            (per_page, offset),
        ).fetchall()

    result = []
    for post in posts:
        post_dict = dict(post)
        post_dict["images"] = json.loads(post_dict["images"])
        translations = json.loads(post_dict["translations"] or "{}")
        if language == post_dict["original_language"]:
            post_dict["translated"] = post_dict["original_text"]
        else:
            post_dict["translated"] = translations.get(language)
        localize_category(post_dict, language)
        result.append(post_dict)

    db.close()
    return jsonify(result)


@app.route("/api/posts/<int:post_id>", methods=["GET"])
def get_post(post_id):
    language = request.args.get("language", "ko")
    db = get_db()

    post = db.execute(
        """
        SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
        FROM posts p
        JOIN users u ON p.user_id = u.id
        JOIN categories c ON p.category_id = c.id
        WHERE p.id = ?
    """,
        (post_id,),
    ).fetchone()

    if not post:
        db.close()
        return jsonify({"error": "Post not found"}), 404

    db.execute("UPDATE posts SET views = views + 1 WHERE id = ?", (post_id,))
    db.commit()

    post_dict = dict(post)
    post_dict["images"] = json.loads(post_dict["images"])
    translations = json.loads(post_dict["translations"] or "{}")

    if language == post_dict["original_language"]:
        post_dict["translated"] = post_dict["original_text"]
    elif language in translations and translations[language]:
        post_dict["translated"] = translations[language]
    else:
        result = translate_text(
            post_dict["original_text"], post_dict["original_language"], [language]
        )
        if language in result:
            translations[language] = result[language]
            db.execute(
                "UPDATE posts SET translations = ? WHERE id = ?",
                (json.dumps(translations), post_id),
            )
            db.commit()
            post_dict["translated"] = translations[language]
        else:
            post_dict["translated"] = post_dict["original_text"]

    post_dict["translations"] = translations
    localize_category(post_dict, language)

    db.close()
    return jsonify(post_dict)


@app.route("/api/posts", methods=["POST"])
def create_post():
    data = request.get_json()
    category_id = data.get("category_id", 2)

    db = get_db()
    if category_id == 1:
        user = db.execute(
            "SELECT is_admin FROM users WHERE id = ?", (data["user_id"],)
        ).fetchone()
        if not user or not user["is_admin"]:
            db.close()
            return jsonify({"error": "공지사항은 운영자만 작성할 수 있어요"}), 403

    source_lang = data.get("original_language", "ko")
    original_text = data["original_text"]
    target_langs = [l for l in ALL_LANGS if l != source_lang]
    translations = translate_text(original_text, source_lang, target_langs)

    cursor = db.execute(
        """
        INSERT INTO posts (user_id, category_id, title, original_text, original_language, translations, images)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """,
        (
            data["user_id"],
            data["category_id"],
            data.get("title", "").strip(),
            original_text,
            source_lang,
            json.dumps(translations),
            json.dumps(data.get("images", [])),
        ),
    )
    db.commit()
    post_id = cursor.lastrowid
    db.close()
    return jsonify({"id": post_id, "status": "created"})


@app.route("/api/posts/<int:post_id>", methods=["PUT"])
def update_post(post_id):
    data = request.get_json()
    title = data.get("title", "").strip()
    original_text = data["original_text"]
    source_lang = data.get("original_language", "ko")
    target_langs = [l for l in ALL_LANGS if l != source_lang]
    translations = translate_text(original_text, source_lang, target_langs)

    db = get_db()
    db.execute(
        "UPDATE posts SET title = ?, original_text = ?, original_language = ?, translations = ? WHERE id = ? AND user_id = ?",
        (
            title,
            original_text,
            source_lang,
            json.dumps(translations),
            post_id,
            data["user_id"],
        ),
    )
    db.commit()
    db.close()
    return jsonify({"status": "updated"})


@app.route("/api/posts/<int:post_id>", methods=["DELETE"])
def delete_post(post_id):
    data = request.get_json()
    db = get_db()
    is_admin = db.execute(
        "SELECT is_admin FROM users WHERE id = ?", (data["user_id"],)
    ).fetchone()
    if is_admin and is_admin["is_admin"]:
        db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    else:
        db.execute(
            "DELETE FROM posts WHERE id = ? AND user_id = ?", (post_id, data["user_id"])
        )
    db.commit()
    db.close()
    return jsonify({"status": "deleted"})


# --- 이미지 업로드 ---
@app.route("/api/upload", methods=["POST"])
def upload_image():
    if "file" not in request.files:
        return jsonify({"error": "No file"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No filename"}), 400
    file_data = base64.b64encode(file.read()).decode("utf-8")
    mime_type = file.content_type or "image/png"
    data_url = f"data:{mime_type};base64,{file_data}"
    return jsonify({"url": data_url})


# --- 공감 ---
@app.route("/api/posts/<int:post_id>/like", methods=["POST"])
def toggle_like(post_id):
    data = request.get_json()
    user_id = data["user_id"]
    db = get_db()
    existing = db.execute(
        "SELECT * FROM likes WHERE user_id = ? AND post_id = ?", (user_id, post_id)
    ).fetchone()
    if existing:
        db.execute(
            "DELETE FROM likes WHERE user_id = ? AND post_id = ?", (user_id, post_id)
        )
        db.execute(
            "UPDATE posts SET likes_count = likes_count - 1 WHERE id = ?", (post_id,)
        )
        liked = False
    else:
        db.execute(
            "INSERT INTO likes (user_id, post_id) VALUES (?, ?)", (user_id, post_id)
        )
        db.execute(
            "UPDATE posts SET likes_count = likes_count + 1 WHERE id = ?", (post_id,)
        )
        liked = True
    db.commit()
    post = db.execute(
        "SELECT likes_count FROM posts WHERE id = ?", (post_id,)
    ).fetchone()
    db.close()
    return jsonify({"liked": liked, "likes_count": post["likes_count"]})


@app.route("/api/posts/<int:post_id>/like/check", methods=["GET"])
def check_like(post_id):
    user_id = request.args.get("user_id")
    if not user_id:
        return jsonify({"liked": False})
    db = get_db()
    existing = db.execute(
        "SELECT * FROM likes WHERE user_id = ? AND post_id = ?", (int(user_id), post_id)
    ).fetchone()
    db.close()
    return jsonify({"liked": existing is not None})


# --- 댓글 ---
@app.route("/api/posts/<int:post_id>/comments", methods=["GET"])
def get_comments(post_id):
    language = request.args.get("language", "ko")
    db = get_db()
    comments = db.execute(
        """
        SELECT c.*, u.nickname
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.post_id = ?
        ORDER BY c.created_at ASC
    """,
        (post_id,),
    ).fetchall()
    result = []
    for c in comments:
        c_dict = dict(c)
        translations = json.loads(c_dict["translations"] or "{}")
        if language == c_dict["original_language"]:
            c_dict["translated"] = c_dict["original_text"]
        elif language in translations and translations[language]:
            c_dict["translated"] = translations[language]
        else:
            tr = translate_text(
                c_dict["original_text"], c_dict["original_language"], [language]
            )
            if language in tr:
                translations[language] = tr[language]
                db.execute(
                    "UPDATE comments SET translations = ? WHERE id = ?",
                    (json.dumps(translations), c_dict["id"]),
                )
                db.commit()
                c_dict["translated"] = translations[language]
            else:
                c_dict["translated"] = c_dict["original_text"]
        result.append(c_dict)
    db.close()
    return jsonify(result)


@app.route("/api/posts/<int:post_id>/comments", methods=["POST"])
def create_comment(post_id):
    data = request.get_json()
    content = data["content"]
    source_lang = data.get("original_language", "ko")
    target_langs = [l for l in ALL_LANGS if l != source_lang]
    translations = translate_text(content, source_lang, target_langs)

    db = get_db()
    cursor = db.execute(
        "INSERT INTO comments (post_id, user_id, original_text, original_language, translations) VALUES (?, ?, ?, ?, ?)",
        (post_id, data["user_id"], content, source_lang, json.dumps(translations)),
    )
    db.commit()
    comment_id = cursor.lastrowid
    comment = db.execute(
        """
        SELECT c.*, u.nickname
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.id = ?
    """,
        (comment_id,),
    ).fetchone()
    db.close()

    c_dict = dict(comment)
    c_dict["translated"] = c_dict["original_text"]
    return jsonify(c_dict)


@app.route("/api/comments/<int:comment_id>", methods=["DELETE"])
def delete_comment(comment_id):
    data = request.get_json()
    db = get_db()
    user = db.execute(
        "SELECT is_admin FROM users WHERE id = ?", (data["user_id"],)
    ).fetchone()
    if user and user["is_admin"]:
        db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    else:
        db.execute(
            "DELETE FROM comments WHERE id = ? AND user_id = ?",
            (comment_id, data["user_id"]),
        )
    db.commit()
    db.close()
    return jsonify({"status": "deleted"})


@app.route("/api/comments/<int:comment_id>", methods=["PUT"])
def update_comment(comment_id):
    data = request.get_json()
    content = data["content"]
    source_lang = data.get("original_language", "ko")
    target_langs = [l for l in ALL_LANGS if l != source_lang]
    translations = translate_text(content, source_lang, target_langs)

    db = get_db()
    db.execute(
        "UPDATE comments SET original_text = ?, original_language = ?, translations = ? WHERE id = ? AND user_id = ?",
        (content, source_lang, json.dumps(translations), comment_id, data["user_id"]),
    )
    db.commit()
    db.close()
    return jsonify({"status": "updated", "translations": translations})


@app.route("/api/comments/<int:comment_id>/like", methods=["POST"])
def toggle_comment_like(comment_id):
    data = request.get_json()
    user_id = data["user_id"]
    db = get_db()
    existing = db.execute(
        "SELECT * FROM likes WHERE user_id = ? AND comment_id = ?",
        (user_id, comment_id),
    ).fetchone()
    if existing:
        db.execute(
            "DELETE FROM likes WHERE user_id = ? AND comment_id = ?",
            (user_id, comment_id),
        )
        db.execute(
            "UPDATE comments SET likes_count = likes_count - 1 WHERE id = ?",
            (comment_id,),
        )
        liked = False
    else:
        db.execute(
            "INSERT INTO likes (user_id, comment_id) VALUES (?, ?)",
            (user_id, comment_id),
        )
        db.execute(
            "UPDATE comments SET likes_count = likes_count + 1 WHERE id = ?",
            (comment_id,),
        )
        liked = True
    db.commit()
    comment = db.execute(
        "SELECT likes_count FROM comments WHERE id = ?", (comment_id,)
    ).fetchone()
    db.close()
    return jsonify({"liked": liked, "likes_count": comment["likes_count"]})


# --- 북마크 ---
@app.route("/api/bookmarks", methods=["GET"])
def get_bookmarks():
    user_id = request.args.get("user_id")
    language = request.args.get("language", "ko")
    db = get_db()
    bookmarks = db.execute(
        """
        SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
        FROM bookmarks b
        JOIN posts p ON b.post_id = p.id
        JOIN users u ON p.user_id = u.id
        JOIN categories c ON p.category_id = c.id
        WHERE b.user_id = ?
        ORDER BY b.id DESC
    """,
        (user_id,),
    ).fetchall()

    result = []
    for b in bookmarks:
        b_dict = dict(b)
        b_dict["images"] = json.loads(b_dict["images"])
        localize_category(b_dict, language)
        result.append(b_dict)

    db.close()
    return jsonify(result)


@app.route("/api/posts/<int:post_id>/bookmark", methods=["POST"])
def toggle_bookmark(post_id):
    data = request.get_json()
    user_id = data["user_id"]
    db = get_db()
    existing = db.execute(
        "SELECT * FROM bookmarks WHERE user_id = ? AND post_id = ?", (user_id, post_id)
    ).fetchone()
    if existing:
        db.execute(
            "DELETE FROM bookmarks WHERE user_id = ? AND post_id = ?",
            (user_id, post_id),
        )
        bookmarked = False
    else:
        db.execute(
            "INSERT INTO bookmarks (user_id, post_id) VALUES (?, ?)", (user_id, post_id)
        )
        bookmarked = True
    db.commit()
    db.close()
    return jsonify({"bookmarked": bookmarked})


@app.route("/api/posts/<int:post_id>/bookmark/check", methods=["GET"])
def check_bookmark(post_id):
    user_id = request.args.get("user_id")
    if not user_id:
        return jsonify({"bookmarked": False})
    db = get_db()
    existing = db.execute(
        "SELECT * FROM bookmarks WHERE user_id = ? AND post_id = ?",
        (int(user_id), post_id),
    ).fetchone()
    db.close()
    return jsonify({"bookmarked": existing is not None})


# --- 신고 ---
@app.route("/api/reports", methods=["POST"])
def create_report():
    data = request.get_json()
    db = get_db()
    db.execute(
        "INSERT INTO reports (post_id, comment_id, reporter_id, reason) VALUES (?, ?, ?, ?)",
        (
            data.get("post_id"),
            data.get("comment_id"),
            data["reporter_id"],
            data["reason"],
        ),
    )
    db.commit()
    db.close()
    return jsonify({"status": "reported"})


@app.route("/api/reports", methods=["GET"])
def get_reports():
    db = get_db()
    reports = db.execute("""
        SELECT r.*, u.nickname as reporter_name, p.title as post_title, p.original_text as post_text
        FROM reports r
        JOIN users u ON r.reporter_id = u.id
        JOIN posts p ON r.post_id = p.id
        WHERE r.post_id IS NOT NULL
        ORDER BY r.created_at DESC
    """).fetchall()
    db.close()
    return jsonify([dict(r) for r in reports])


# --- 인기글 ---
@app.route("/api/popular", methods=["GET"])
def get_popular():
    language = request.args.get("language", "ko")
    db = get_db()
    posts = db.execute("""
        SELECT p.*, u.nickname, c.name as category_name, c.icon as category_icon, c.name_en, c.name_ja, c.name_zh, c.name_vi
        FROM posts p
        JOIN users u ON p.user_id = u.id
        JOIN categories c ON p.category_id = c.id
        ORDER BY p.likes_count DESC
        LIMIT 5
    """).fetchall()

    result = []
    for p in posts:
        p_dict = dict(p)
        p_dict["images"] = json.loads(p_dict["images"])
        localize_category(p_dict, language)
        result.append(p_dict)

    db.close()
    return jsonify(result)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=3000, debug=True)
