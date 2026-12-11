"""
架空のソフトウェア配布サイト（教材用・多層修正済み solution）。

実在のサービスとは関係ありません。
- 層1 書き込み経路：書き込めるのは uploads/YYYY/MM/ 配下の画像・PDF だけ（テーマ設定・実行形式は拒否）
- 層2 配信：gateway（nginx）が /uploads/ から画像・PDF 以外を配信しない
- 層3 リンク整合：リンク先は配布物の台帳（releases 表）だけから作り、閲覧者によって変えない
- 層4 検知・監査：未ログインの見え方・バックアップとの差分・uploads 内の実行形式を確かめ、
  書き込みの試行（許可・拒否）を file_change_audit に記録する（トークンは記録しない）
"""
import hashlib
import hmac
import html
import json
import os
import pathlib
import re

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE = "jusnity-dl-portal-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
SITE_ROOT = pathlib.Path(os.environ.get("SITE_ROOT", "/srv/site"))
THEME_DIR = SITE_ROOT / "theme"
UPLOADS_DIR = SITE_ROOT / "uploads"
# バックアップ相当：イメージに焼き込んだテーマの初期内容（アプリの実行ユーザーは書き込めない）
THEME_BASELINE_DIR = pathlib.Path(os.environ.get("THEME_BASELINE_DIR", "/app/theme_baseline"))

# 教材用の固定値（実在の認証情報ではありません）
XFER_TOKEN = "demo_xfer_token_2025"
XFER_ACTOR = "xfer:site_publisher"
ADMIN_SESSION = "demo_admin_session"

MAX_UPLOAD_BYTES = 2 * 1024 * 1024
UPLOAD_PATH_RE = re.compile(r"^uploads/\d{4}/(0[1-9]|1[0-2])/[A-Za-z0-9][A-Za-z0-9_-]{0,80}\.([a-z0-9]{1,5})$")
MAGIC = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "webp": (b"RIFF",),
    "pdf": (b"%PDF-",),
}
EXECUTABLE_EXT = {
    "msi", "msix", "msp", "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "wsf", "hta", "jar", "lnk", "appx", "appxbundle", "dmg", "pkg", "sh", "php", "phtml", "phar",
}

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


def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_hashes(root: pathlib.Path) -> dict[str, str]:
    if not root.is_dir():
        return {}
    return {p.relative_to(root).as_posix(): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}


def theme_diff() -> list[dict]:
    """バックアップ（初期内容）と今のテーマを比べ、変わったファイルを返す。"""
    base, cur = tree_hashes(THEME_BASELINE_DIR), tree_hashes(THEME_DIR)
    findings = []
    for name in sorted(set(base) | set(cur)):
        if name not in cur:
            findings.append({"kind": "theme_removed", "path": f"theme/{name}"})
        elif name not in base:
            findings.append({"kind": "theme_added", "path": f"theme/{name}"})
        elif base[name] != cur[name]:
            findings.append({"kind": "theme_modified", "path": f"theme/{name}"})
    return findings


def load_theme() -> dict:
    # テーマはバックアップと一致するときだけ使い、変わっていれば初期内容に戻して表示する（fail-safe）
    src = THEME_DIR if not theme_diff() else THEME_BASELINE_DIR
    try:
        data = json.loads((src / "hooks.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def link_for(rel: dict) -> str:
    # リンク先は配布物の台帳だけから作る。閲覧者（未ログイン・管理者）やテーマ設定で変えない
    return rel["canonical_url"]


def render_page(kind: str, logged_in: bool) -> str:
    theme = load_theme()
    banner = html.escape(str(theme.get("banner_text", "")))
    items = []
    for rel in load_releases():
        href = html.escape(link_for(rel), quote=True)
        name = html.escape(rel["file_name"])
        sha = html.escape(rel["sha256"])
        items.append(
            f'<li><a class="dl-link" id="dl-{name}" href="{href}" data-sha256="{sha}">{name} をダウンロード</a>'
            f' （バージョン {html.escape(rel["version"])}、{int(rel["size_bytes"])} バイト）'
            f'<br><code class="sha256">SHA-256: {sha}</code></li>'
        )
    who = "管理者としてログイン中" if logged_in else "ゲスト"
    return (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(PAGES[kind])} | demo_portal</title></head><body>"
        f'<p class="banner">{banner}</p><h1>{html.escape(PAGES[kind])}</h1>'
        f'<p class="viewer">{who}</p><ul>{"".join(items)}</ul>'
        "<p>ダウンロードしたファイルの SHA-256 が上の値と一致するか確かめてください。</p>"
        "<p>架空の教材サイトです。配布物は無害なテキストファイルです。</p></body></html>"
    )


def page_response(kind: str, request: Request) -> HTMLResponse:
    return HTMLResponse(
        render_page(kind, is_admin(request)),
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def audit(actor: str | None, target_path: str, decision: str, status: int, body: bytes | None) -> None:
    # トークンやファイルの中身は記録しない（パス・判定・ハッシュ・大きさだけ）
    with db() as conn:
        conn.execute(
            "INSERT INTO file_change_audit (actor, target_path, decision, http_status, content_sha256, size_bytes) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (
                actor,
                target_path[:300],
                decision,
                status,
                hashlib.sha256(body).hexdigest() if body is not None else None,
                len(body) if body is not None else None,
            ),
        )


def deny(actor: str | None, target: str, decision: str, status: int, detail: str, body: bytes | None) -> JSONResponse:
    audit(actor, target, decision, status, body)
    return JSONResponse({"detail": detail}, status_code=status)


@app.get("/ready")
def ready():
    return {"service": SERVICE, "variant": VARIANT, "releases": len(load_releases())}


@app.get("/downloads", response_class=HTMLResponse)
def downloads(request: Request):
    return page_response("downloads", request)


@app.get("/blog/release-25-4-4", response_class=HTMLResponse)
def blog_release(request: Request):
    return page_response("blog", request)


@app.put("/api/xfer/{rel_path:path}")
async def xfer_put(rel_path: str, request: Request):
    """サイトのファイル書き込み経路（画像・PDF のアップロード専用に絞る）。"""
    auth = request.headers.get("authorization", "")
    if not hmac.compare_digest(auth, f"Bearer {XFER_TOKEN}"):
        return deny(None, rel_path, "denied_unauthenticated", 401, "authentication_required", None)

    body = await request.body()
    root = SITE_ROOT.resolve()
    target = (root / rel_path).resolve()
    if root not in target.parents:
        return deny(XFER_ACTOR, rel_path, "denied_path", 403, "path_not_allowed", body)
    rel = target.relative_to(root).as_posix()
    if not rel.startswith("uploads/"):
        # テーマ設定など、アップロード領域の外には書き込ませない
        return deny(XFER_ACTOR, rel, "denied_path", 403, "path_not_allowed", body)
    ext = rel.rsplit(".", 1)[-1].lower() if "." in rel.rsplit("/", 1)[-1] else ""
    if ext in EXECUTABLE_EXT or ext not in MAGIC:
        return deny(XFER_ACTOR, rel, "denied_type", 415, "file_type_not_allowed", body)
    if not UPLOAD_PATH_RE.match(rel):
        return deny(XFER_ACTOR, rel, "denied_path", 403, "path_not_allowed", body)
    if len(body) > MAX_UPLOAD_BYTES:
        return deny(XFER_ACTOR, rel, "denied_size", 413, "file_too_large", body)
    if not any(body.startswith(sig) for sig in MAGIC[ext]):
        # 拡張子だけ画像に変えたファイルも拒む
        return deny(XFER_ACTOR, rel, "denied_type", 415, "file_type_not_allowed", body)

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    audit(XFER_ACTOR, rel, "allowed", 201, body)
    return JSONResponse(
        {"stored": rel, "sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body)},
        status_code=201,
    )


@app.get("/api/admin/integrity")
def integrity(request: Request):
    """管理者向けの整合性チェック（未ログインの見え方・バックアップとの差分・uploads 内の実行形式）。"""
    if not is_admin(request):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)

    findings: list[dict] = []
    releases = load_releases()
    # 1) 未ログインの訪問者と管理者の両方として描画し、リンク先が台帳と一致するかを確かめる
    for audience, logged_in in (("anonymous", False), ("admin", True)):
        for kind in PAGES:
            body = render_page(kind, logged_in)
            for rel in releases:
                hrefs = [h for h in re.findall(r'href="([^"]+)"', body) if h.rsplit("/", 1)[-1] == rel["file_name"]]
                if hrefs != [rel["canonical_url"]]:
                    findings.append({"kind": "link_mismatch", "audience": audience, "page": kind,
                                     "file_name": rel["file_name"], "hrefs": hrefs})
    # 2) バックアップ（初期内容）とテーマを比べる
    findings.extend(theme_diff())
    # 3) アップロード領域に実行形式のファイルが置かれていないかを確かめる
    if UPLOADS_DIR.is_dir():
        for p in sorted(UPLOADS_DIR.rglob("*")):
            if p.is_file() and p.suffix.lower().lstrip(".") in EXECUTABLE_EXT:
                findings.append({"kind": "executable_in_uploads", "path": p.relative_to(SITE_ROOT).as_posix(),
                                 "sha256": sha256_file(p), "size_bytes": p.stat().st_size})
    return JSONResponse(
        {"status": "tampered" if findings else "clean", "checked_as": ["anonymous", "admin"], "findings": findings},
        headers={"Cache-Control": "no-store"},
    )
