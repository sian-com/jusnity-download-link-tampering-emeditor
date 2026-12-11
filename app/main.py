"""
架空のソフトウェア配布サイト（教材用・脆弱構成 main）。

実在のサービスとは関係ありません。次の構造をわざと残しています。
- サイトのファイル書き込み経路（ファイル転送用アカウント相当）が、テーマ設定も含むサイト全体へ
  任意の種類のファイルを書き込める
- テーマ設定（theme/hooks.json）が「未ログイン訪問者向け」のダウンロードリンク先を差し替えられる
- 管理者向けの整合性チェックが、ログインした状態の表示しか確かめない
- 書き込みの試行が記録されない
"""
import hashlib
import hmac
import html
import json
import os
import pathlib

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE = "jusnity-dl-portal-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
SITE_ROOT = pathlib.Path(os.environ.get("SITE_ROOT", "/srv/site"))
THEME_HOOKS = SITE_ROOT / "theme" / "hooks.json"

# 教材用の固定値（実在の認証情報ではありません）
XFER_TOKEN = "demo_xfer_token_2025"
ADMIN_SESSION = "demo_admin_session"

PAGES = {
    "downloads": "ダウンロード",
    "blog": "lab_editor 25.4.4 を公開しました（ブログ）",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def load_releases() -> list[dict]:
    with db() as conn:
        rows = conn.execute(
            "SELECT file_name, version, canonical_url, sha256, size_bytes FROM releases "
            "WHERE published ORDER BY release_id"
        ).fetchall()
    keys = ("file_name", "version", "canonical_url", "sha256", "size_bytes")
    return [dict(zip(keys, r)) for r in rows]


def is_admin(request: Request) -> bool:
    return hmac.compare_digest(request.cookies.get("lab_session", ""), ADMIN_SESSION)


def load_theme() -> dict:
    try:
        data = json.loads(THEME_HOOKS.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def link_for(rel: dict, theme: dict, logged_in: bool) -> str:
    # 脆弱：テーマ設定の「未ログイン訪問者向けミラー振り分け」機能が、
    # ログインしていない訪問者にだけリンク先を差し替えられる（管理者の画面では再現しない）
    if not logged_in:
        override = (theme.get("anonymous_link_overrides") or {}).get(rel["file_name"])
        if isinstance(override, str) and override:
            return override
    return rel["canonical_url"]


def render_page(kind: str, logged_in: bool) -> str:
    theme = load_theme()
    banner = html.escape(str(theme.get("banner_text", "")))
    items = []
    for rel in load_releases():
        href = html.escape(link_for(rel, theme, logged_in), quote=True)
        name = html.escape(rel["file_name"])
        items.append(
            f'<li><a class="dl-link" id="dl-{name}" href="{href}">{name} をダウンロード</a>'
            f' （バージョン {html.escape(rel["version"])}）</li>'
        )
    who = "管理者としてログイン中" if logged_in else "ゲスト"
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(PAGES[kind])} | demo_portal</title></head><body>"
        f'<p class="banner">{banner}</p><h1>{html.escape(PAGES[kind])}</h1>'
        f'<p class="viewer">{who}</p><ul>{"".join(items)}</ul>'
        "<p>架空の教材サイトです。配布物は無害なテキストファイルです。</p></body></html>"
    )


@app.get("/ready")
def ready():
    return {"service": SERVICE, "variant": VARIANT, "releases": len(load_releases())}


@app.get("/downloads", response_class=HTMLResponse)
def downloads(request: Request):
    return HTMLResponse(render_page("downloads", is_admin(request)))


@app.get("/blog/release-25-4-4", response_class=HTMLResponse)
def blog_release(request: Request):
    return HTMLResponse(render_page("blog", is_admin(request)))


@app.put("/api/xfer/{rel_path:path}")
async def xfer_put(rel_path: str, request: Request):
    """サイトのファイル書き込み経路（CMS の管理機能やファイル転送用アカウントに相当）。"""
    auth = request.headers.get("authorization", "")
    if not hmac.compare_digest(auth, f"Bearer {XFER_TOKEN}"):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    body = await request.body()
    root = SITE_ROOT.resolve()
    target = (root / rel_path).resolve()
    if root not in target.parents:
        return JSONResponse({"detail": "invalid_path"}, status_code=400)
    # 脆弱：テーマ設定でも実行形式のファイルでも、サイト配下ならどこにでも書き込める
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    rel = target.relative_to(root).as_posix()
    return JSONResponse(
        {"stored": rel, "sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body)},
        status_code=201,
    )


@app.get("/api/admin/integrity")
def integrity(request: Request):
    """管理者向けの整合性チェック。"""
    if not is_admin(request):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    # 脆弱：管理者としてログインした状態の表示しか確かめないので、
    # 未ログイン訪問者にだけ起きる差し替えにも、テーマの変更にも気付けない
    theme = load_theme()
    findings = []
    for rel in load_releases():
        href = link_for(rel, theme, logged_in=True)
        if href != rel["canonical_url"]:
            findings.append({"kind": "link_mismatch", "audience": "admin", "file_name": rel["file_name"], "href": href})
    return {"status": "tampered" if findings else "clean", "checked_as": ["admin"], "findings": findings}
