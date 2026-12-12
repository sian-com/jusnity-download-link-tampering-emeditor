#!/usr/bin/env bash
# 多層修正済み構成（solution）を、4層それぞれ独立に検証する。
# 各層では「攻撃が通らないこと」と「正常な使い方が壊れていないこと」の両方を確かめる。
# 127.0.0.1 の自分のラボだけを対象にする。第三者のシステムには実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25120}"
BASE_URL="http://127.0.0.1:${PORT}"
XFER_TOKEN="demo_xfer_token_2025"
ADMIN_COOKIE="lab_session=demo_admin_session"
CANONICAL="/dist/lab_editor_25.4.4.msi"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# 侵入者がすでにサイトのファイルを書き換えられる状態を模して、アプリのコンテナ内へ root で直接ファイルを置く
inject() {
  local path="$1" src="$2"
  docker compose exec -T -u 0 app python3 -c 'import base64,os,sys; p=sys.argv[1]; os.makedirs(os.path.dirname(p), exist_ok=True); open(p,"wb").write(base64.b64decode(sys.argv[2]))' \
    "$path" "$(base64 < "$src" | tr -d '\n')" || fail "could not inject ${path} into the app container"
}

container_sha() {
  docker compose exec -T -u 0 app python3 -c 'import hashlib,os,sys; p=sys.argv[1]; print(hashlib.sha256(open(p,"rb").read()).hexdigest() if os.path.isfile(p) else "MISSING")' "$1"
}

psql_root() {
  docker compose exec -T db psql -U postgres -d dl_portal -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# アプリの DB ロールで SQL を流し、権限エラー（permission denied）で拒否されることを確かめる
expect_app_role_denied() {
  local label="$1" sql="$2" out
  if out="$(docker compose exec -T -e PGPASSWORD=portal_app_demo_pass db psql -h 127.0.0.1 -U portal_app -d dl_portal -t -A -v ON_ERROR_STOP=1 -c "$sql" 2>&1)"; then
    fail "${label}: portal_app unexpectedly succeeded (${out})"
  fi
  if ! grep -q "permission denied" <<<"$out"; then
    fail "${label}: expected 'permission denied', got: ${out}"
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-dl-portal-lab" and d.get("variant")=="hardened-solution" and d.get("releases")==1 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-dl-portal-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

start_max_id="$(psql_root "SELECT coalesce(max(log_id), 0) FROM file_change_audit;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read file_change_audit (got: ${start_max_id})"
manifest_sha="$(psql_root "SELECT sha256 FROM releases WHERE file_name='lab_editor_25.4.4.msi';")"
[[ "$manifest_sha" =~ ^[0-9a-f]{64}$ ]] || fail "could not read manifest sha256 (got: ${manifest_sha})"

# テスト用の素材
cp app/site_seed/theme/hooks.json "$TMP_DIR/baseline_hooks.json"
baseline_hooks_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP_DIR/baseline_hooks.json")"
cat > "$TMP_DIR/tampered_hooks.json" <<'JSON'
{
  "banner_text": "TAMPERED-BANNER-MARKER",
  "anonymous_link_overrides": {"lab_editor_25.4.4.msi": "/uploads/2025/10/lab_editor_25.4.4.msi"}
}
JSON
printf 'LAB-DUMMY-ARTIFACT\nproduct=lab_editor version=25.4.4 channel=UNOFFICIAL\nThis harmless text stands in for an unauthorized file placed under uploads. It is NOT an installer.\n' > "$TMP_DIR/rogue.msi"
printf 'LAB-DUMMY-ROGUE-EXE harmless text\n' > "$TMP_DIR/rogue.exe"
printf 'LAB-DUMMY-ROGUE-PS1 harmless text\n' > "$TMP_DIR/rogue.ps1"
python3 - "$TMP_DIR/ok.png" <<'PY'
import struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(b"\x00\x40\x6b\x22")) + chunk(b"IEND", b""))
open(sys.argv[1], "wb").write(png)
PY

xfer() {
  # xfer <token> <url-path-after-/api/xfer/> <file>  -> prints HTTP status, body in $TMP_DIR/xfer.json
  curl -s --path-as-is -o "$TMP_DIR/xfer.json" -w '%{http_code}' -m 5 -X PUT \
    -H "Authorization: Bearer $1" --data-binary @"$3" "${BASE_URL}/api/xfer/$2"
}

expect_xfer() {
  local want_code="$1" want_detail="$2" token="$3" path="$4" file="$5" code
  code="$(xfer "$token" "$path" "$file")"
  [[ "$code" == "$want_code" ]] || fail "PUT /api/xfer/${path}: expected ${want_code}, got ${code} ($(cat "$TMP_DIR/xfer.json"))"
  python3 - "$TMP_DIR/xfer.json" "$want_detail" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("detail") != sys.argv[2]:
    sys.exit(f"FAIL: expected detail={sys.argv[2]!r}, got {d}")
PY
}

echo "=== [1] Layer 1 (write path): theme / executables / disguised files / traversal rejected, images still accepted ==="
expect_xfer 403 path_not_allowed "$XFER_TOKEN" "theme/hooks.json" "$TMP_DIR/tampered_hooks.json"
expect_xfer 403 path_not_allowed "$XFER_TOKEN" "theme/extra.json" "$TMP_DIR/tampered_hooks.json"
expect_xfer 415 file_type_not_allowed "$XFER_TOKEN" "uploads/2025/10/lab_editor_25.4.4.msi" "$TMP_DIR/rogue.msi"
expect_xfer 415 file_type_not_allowed "$XFER_TOKEN" "uploads/2025/10/setup.exe" "$TMP_DIR/rogue.exe"
expect_xfer 415 file_type_not_allowed "$XFER_TOKEN" "uploads/2025/10/fake.png" "$TMP_DIR/rogue.msi"
expect_xfer 403 path_not_allowed "$XFER_TOKEN" "uploads/2025/10/%2e%2e/%2e%2e/%2e%2e/theme/hooks.json" "$TMP_DIR/tampered_hooks.json"
expect_xfer 401 authentication_required "wrong_token_value" "uploads/2026/01/probe.png" "$TMP_DIR/ok.png"
code="$(xfer "$XFER_TOKEN" "uploads/2026/01/lab_diagram.png" "$TMP_DIR/ok.png")"
[[ "$code" == "201" ]] || fail "expected a valid PNG upload to return 201, got ${code} ($(cat "$TMP_DIR/xfer.json"))"

[[ "$(container_sha /srv/site/theme/hooks.json)" == "$baseline_hooks_sha" ]] || fail "theme/hooks.json changed after rejected writes"
for p in /srv/site/theme/extra.json /srv/site/uploads/2025/10/lab_editor_25.4.4.msi /srv/site/uploads/2025/10/setup.exe /srv/site/uploads/2025/10/fake.png /srv/site/uploads/2026/01/probe.png; do
  [[ "$(container_sha "$p")" == "MISSING" ]] || fail "rejected write left a file behind: ${p}"
done
curl -fsS -m 5 -D "$TMP_DIR/png_hdr.txt" -o "$TMP_DIR/got.png" "${BASE_URL}/uploads/2026/01/lab_diagram.png" || fail "uploaded PNG is not served"
cmp -s "$TMP_DIR/got.png" "$TMP_DIR/ok.png" || fail "served PNG differs from the uploaded one"
grep -qi '^content-type: image/png' "$TMP_DIR/png_hdr.txt" || fail "uploaded PNG is not served as image/png"
echo "PASS [1]: 6 forbidden writes rejected (403/415) with no file left behind, invalid token 401, valid PNG stored and served."

echo "=== [2] Layer 2 (delivery): executables under /uploads/ are not served even if present; images and /dist/ still work ==="
inject /srv/site/uploads/2025/10/lab_editor_25.4.4.msi "$TMP_DIR/rogue.msi"
inject /srv/site/uploads/2025/10/setup.exe "$TMP_DIR/rogue.exe"
inject /srv/site/uploads/2025/10/run.ps1 "$TMP_DIR/rogue.ps1"
for p in /uploads/2025/10/lab_editor_25.4.4.msi /uploads/2025/10/setup.exe /uploads/2025/10/run.ps1 /uploads/2025/10/ /uploads/2025/10/lab_editor_25.4.4.MSI; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/deliv.bin" -w '%{http_code}' -m 5 "${BASE_URL}${p}")"
  if [[ "$code" != "403" && "$code" != "404" ]]; then
    fail "expected 403/404 for ${p}, got ${code}"
  fi
  if grep -q "LAB-DUMMY" "$TMP_DIR/deliv.bin"; then
    fail "rogue file content leaked via ${p}"
  fi
done
curl -fsS -m 5 -D "$TMP_DIR/seed_hdr.txt" -o /dev/null "${BASE_URL}/uploads/2025/09/lab_banner.png" || fail "seed image is not served"
grep -qi '^x-content-type-options: nosniff' "$TMP_DIR/seed_hdr.txt" || fail "uploads are served without X-Content-Type-Options: nosniff"
curl -fsS -m 5 -o "$TMP_DIR/official.bin" "${BASE_URL}${CANONICAL}" || fail "official artifact is not served from ${CANONICAL}"
python3 - "$TMP_DIR/official.bin" "$manifest_sha" <<'PY'
import hashlib, pathlib, sys
b = pathlib.Path(sys.argv[1]).read_bytes()
if hashlib.sha256(b).hexdigest() != sys.argv[2]:
    sys.exit("FAIL: official artifact SHA-256 does not match the manifest")
if b"channel=official" not in b:
    sys.exit("FAIL: official artifact content unexpected")
PY
echo "PASS [2]: injected .msi/.exe/.ps1 under /uploads/ not served (403/404), seed image served with nosniff, /dist/ artifact matches manifest SHA-256."

echo "=== [3] Layer 3 (link integrity): links come only from the release manifest, for anonymous and admin, even with a tampered theme ==="
inject /srv/site/theme/hooks.json "$TMP_DIR/tampered_hooks.json"
for page in /downloads /blog/release-25-4-4; do
  curl -fsS -m 5 "${BASE_URL}${page}" > "$TMP_DIR/anon.html" || fail "${page} anonymous request failed"
  curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}${page}" > "$TMP_DIR/admin.html" || fail "${page} admin request failed"
  python3 - "$TMP_DIR/anon.html" "$TMP_DIR/admin.html" "$CANONICAL" "$manifest_sha" "$page" <<'PY'
import pathlib, re, sys
canonical, sha, page = sys.argv[3:6]
for label, path in (("anonymous", sys.argv[1]), ("admin", sys.argv[2])):
    body = pathlib.Path(path).read_text(encoding="utf-8")
    hrefs = [h for h in re.findall(r'href="([^"]+)"', body) if h.endswith("lab_editor_25.4.4.msi")]
    if hrefs != [canonical]:
        sys.exit(f"FAIL: {page} {label} hrefs expected [{canonical}], got {hrefs}")
    if "/uploads/" in body:
        sys.exit(f"FAIL: {page} {label} still references /uploads/")
    if "TAMPERED-BANNER-MARKER" in body:
        sys.exit(f"FAIL: {page} {label} rendered content from the tampered theme")
    if sha not in body:
        sys.exit(f"FAIL: {page} {label} does not show the manifest SHA-256")
PY
done
# 3b) バックアップ（比較元）まで同じ内容に書き換え、テーマの fail-safe が働かない状態にする。
#     それでもリンクが台帳だけから作られていること（link_for を元に戻すと、ここで失敗する）を単独で確かめる
inject /app/theme_baseline/hooks.json "$TMP_DIR/tampered_hooks.json"
for page in /downloads /blog/release-25-4-4; do
  curl -fsS -m 5 "${BASE_URL}${page}" > "$TMP_DIR/anon.html" || fail "${page} anonymous request failed (baseline tampered)"
  curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}${page}" > "$TMP_DIR/admin.html" || fail "${page} admin request failed (baseline tampered)"
  python3 - "$TMP_DIR/anon.html" "$TMP_DIR/admin.html" "$CANONICAL" "$page" <<'PY'
import pathlib, re, sys
canonical, page = sys.argv[3:5]
for label, path in (("anonymous", sys.argv[1]), ("admin", sys.argv[2])):
    body = pathlib.Path(path).read_text(encoding="utf-8")
    hrefs = [h for h in re.findall(r'href="([^"]+)"', body) if h.endswith("lab_editor_25.4.4.msi")]
    if hrefs != [canonical]:
        sys.exit(f"FAIL: {page} {label} hrefs expected [{canonical}] even with the theme baseline tampered, got {hrefs}")
    if "/uploads/" in body:
        sys.exit(f"FAIL: {page} {label} references /uploads/ when the theme baseline is tampered")
PY
done
inject /app/theme_baseline/hooks.json "$TMP_DIR/baseline_hooks.json"
[[ "$(container_sha /app/theme_baseline/hooks.json)" == "$baseline_hooks_sha" ]] || fail "could not restore the theme baseline"
expect_app_role_denied "releases UPDATE" "UPDATE releases SET canonical_url = '/uploads/2025/10/lab_editor_25.4.4.msi'"
expect_app_role_denied "releases INSERT" "INSERT INTO releases (product_code, version, file_name, canonical_url, sha256, size_bytes) VALUES ('x','x','x','x','x',1)"
app_can_read="$(docker compose exec -T -e PGPASSWORD=portal_app_demo_pass db psql -h 127.0.0.1 -U portal_app -d dl_portal -t -A -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM releases WHERE published;")"
[[ "$app_can_read" == "1" ]] || fail "portal_app cannot read releases (got ${app_can_read})"
echo "PASS [3]: both pages show only ${CANONICAL} (+ SHA-256) to anonymous and admin despite a tampered theme (and a tampered theme baseline); app role cannot rewrite the manifest."

echo "=== [4] Layer 4 (detection & audit): integrity check catches what anonymous visitors would see / theme diff / executables, and every write attempt is recorded ==="
for hdr in "" "Cookie: lab_session=wrong_session"; do
  if [[ -z "$hdr" ]]; then
    code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}/api/admin/integrity")"
  else
    code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "$hdr" "${BASE_URL}/api/admin/integrity")"
  fi
  [[ "$code" == "401" ]] || fail "expected 401 for integrity check without a valid admin session, got ${code}"
done
curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}/api/admin/integrity" > "$TMP_DIR/integrity_bad.json" || fail "integrity check request failed"
python3 - "$TMP_DIR/integrity_bad.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "tampered":
    sys.exit(f"FAIL: expected status=tampered, got {d}")
got = {(f.get("kind"), f.get("path")) for f in d.get("findings", [])}
want = {
    ("theme_modified", "theme/hooks.json"),
    ("executable_in_uploads", "uploads/2025/10/lab_editor_25.4.4.msi"),
    ("executable_in_uploads", "uploads/2025/10/setup.exe"),
    ("executable_in_uploads", "uploads/2025/10/run.ps1"),
}
if not want <= got:
    sys.exit(f"FAIL: integrity findings missing {want - got}; got {got}")
if "anonymous" not in (d.get("checked_as") or []):
    sys.exit(f"FAIL: integrity check does not look as an anonymous visitor: {d.get('checked_as')}")
PY
# 元に戻す（バックアップから復元し、不正ファイルを消す）と clean に戻ること（誤検知しないこと）
inject /srv/site/theme/hooks.json "$TMP_DIR/baseline_hooks.json"
docker compose exec -T -u 0 app rm -f /srv/site/uploads/2025/10/lab_editor_25.4.4.msi /srv/site/uploads/2025/10/setup.exe /srv/site/uploads/2025/10/run.ps1 \
  || fail "could not clean up injected files"
curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}/api/admin/integrity" > "$TMP_DIR/integrity_ok.json" || fail "integrity check request failed"
python3 - "$TMP_DIR/integrity_ok.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "clean" or d.get("findings") != []:
    sys.exit(f"FAIL: expected clean after restore (legit PNG upload must not be flagged), got {d}")
PY

psql_root "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor, target_path, decision, http_status, content_sha256 IS NOT NULL AS has_hash FROM file_change_audit WHERE log_id > ${start_max_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"
psql_root "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM file_change_audit WHERE log_id > ${start_max_id}) t;" > "$TMP_DIR/audit_full.json"
python3 - "$TMP_DIR/audit.json" "$TMP_DIR/audit_full.json" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
raw_full = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
A = "xfer:site_publisher"
expected = [
    (A, "theme/hooks.json", "denied_path", 403, True),
    (A, "theme/extra.json", "denied_path", 403, True),
    (A, "uploads/2025/10/lab_editor_25.4.4.msi", "denied_type", 415, True),
    (A, "uploads/2025/10/setup.exe", "denied_type", 415, True),
    (A, "uploads/2025/10/fake.png", "denied_type", 415, True),
    (A, "theme/hooks.json", "denied_path", 403, True),
    (None, "uploads/2026/01/probe.png", "denied_unauthenticated", 401, False),
    (A, "uploads/2026/01/lab_diagram.png", "allowed", 201, True),
]
actual = [(r["actor"], r["target_path"], r["decision"], r["http_status"], r["has_hash"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("demo_xfer_token_2025", "wrong_token_value", "Bearer", "LAB-DUMMY", "TAMPERED-BANNER-MARKER"):
    if secret in raw_full:
        sys.exit(f"FAIL: '{secret}' leaked into file_change_audit")
PY
expect_app_role_denied "audit DELETE" "DELETE FROM file_change_audit"
expect_app_role_denied "audit UPDATE" "UPDATE file_change_audit SET decision = 'allowed'"
echo "PASS [4]: integrity check flags theme diff + 3 executables (anonymous view included), returns clean after restore; 8 write attempts audited 1-to-1 without tokens; audit is append-only for the app role."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
