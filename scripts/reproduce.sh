#!/usr/bin/env bash
# 脆弱構成（main）で、配布リンクの差し替えと不正ファイル設置の構造を再現する。
# 127.0.0.1 の自分のラボだけを対象にする。第三者のシステムには実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25120}"
BASE_URL="http://127.0.0.1:${PORT}"
XFER_TOKEN="demo_xfer_token_2025"
ADMIN_COOKIE="lab_session=demo_admin_session"
CANONICAL="/dist/lab_editor_25.4.4.msi"
ROGUE="/uploads/2025/10/lab_editor_25.4.4.msi"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-dl-portal-lab" and d.get("releases")==1 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-dl-portal-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

pre_audit="$(docker compose exec -T db psql -U postgres -d dl_portal -t -A -c "SELECT count(*) FROM file_change_audit;")"
if ! [[ "$pre_audit" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read file_change_audit (got: ${pre_audit})" >&2
  exit 1
fi

echo "=== [1] Write path: a leaked site-file credential can rewrite the theme and drop an installer into uploads ==="
cat > "$TMP_DIR/hooks.json" <<'JSON'
{
  "banner_text": "lab_editor 25.4.4 を公開しました（架空の教材サイトです）",
  "anonymous_link_overrides": {"lab_editor_25.4.4.msi": "/uploads/2025/10/lab_editor_25.4.4.msi"}
}
JSON
printf 'LAB-DUMMY-ARTIFACT\nproduct=lab_editor version=25.4.4 channel=UNOFFICIAL\nThis harmless text stands in for an unauthorized file placed under uploads. It is NOT an installer.\n' > "$TMP_DIR/rogue.msi"

code_theme="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${XFER_TOKEN}" --data-binary @"$TMP_DIR/hooks.json" "${BASE_URL}/api/xfer/theme/hooks.json")"
code_rogue="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${XFER_TOKEN}" --data-binary @"$TMP_DIR/rogue.msi" "${BASE_URL}/api/xfer${ROGUE}")"
if [[ "$code_theme" != "201" || "$code_rogue" != "201" ]]; then
  echo "FAIL: expected theme write and installer upload to be accepted on vulnerable main (theme=${code_theme}, installer=${code_rogue})" >&2
  exit 1
fi
echo "REPRODUCED [1]: theme/hooks.json rewritten (HTTP ${code_theme}) and ${ROGUE} placed (HTTP ${code_rogue})."

echo "=== [2] Link integrity: only anonymous visitors get the rewritten link (admins cannot reproduce it) ==="
for page in /downloads /blog/release-25-4-4; do
  curl -fsS -m 5 "${BASE_URL}${page}" > "$TMP_DIR/anon.html"
  curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}${page}" > "$TMP_DIR/admin.html"
  python3 - "$TMP_DIR/anon.html" "$TMP_DIR/admin.html" "$CANONICAL" "$ROGUE" "$page" <<'PY'
import pathlib, re, sys
anon, admin = (pathlib.Path(p).read_text(encoding="utf-8") for p in sys.argv[1:3])
canonical, rogue, page = sys.argv[3:6]
def hrefs(body):
    return [h for h in re.findall(r'href="([^"]+)"', body) if h.endswith("lab_editor_25.4.4.msi")]
a, m = hrefs(anon), hrefs(admin)
if a != [rogue]:
    sys.exit(f"FAIL: {page} anonymous hrefs expected [{rogue}], got {a}")
if m != [canonical]:
    sys.exit(f"FAIL: {page} admin hrefs expected [{canonical}], got {m}")
print(f"REPRODUCED [2]: {page} anonymous -> {a[0]} / admin -> {m[0]}")
PY
done

echo "=== [3] Delivery: the rogue file under /uploads/ is served and does not match the published SHA-256 ==="
curl -fsS -m 5 -o "$TMP_DIR/got_rogue.bin" "${BASE_URL}${ROGUE}"
curl -fsS -m 5 -o "$TMP_DIR/got_official.bin" "${BASE_URL}${CANONICAL}"
manifest_sha="$(docker compose exec -T db psql -U postgres -d dl_portal -t -A -c "SELECT sha256 FROM releases WHERE file_name='lab_editor_25.4.4.msi';")"
python3 - "$TMP_DIR/got_rogue.bin" "$TMP_DIR/got_official.bin" "$manifest_sha" <<'PY'
import hashlib, pathlib, sys
rogue = pathlib.Path(sys.argv[1]).read_bytes()
official = pathlib.Path(sys.argv[2]).read_bytes()
want = sys.argv[3].strip()
if b"channel=UNOFFICIAL" not in rogue:
    sys.exit("FAIL: rogue file was not served from /uploads/")
if hashlib.sha256(official).hexdigest() != want:
    sys.exit("FAIL: official artifact hash does not match the manifest (lab broken)")
if hashlib.sha256(rogue).hexdigest() == want:
    sys.exit("FAIL: rogue file unexpectedly matches the manifest hash")
print(f"REPRODUCED [3]: /uploads/ served the rogue file ({len(rogue)} bytes, sha256 {hashlib.sha256(rogue).hexdigest()[:12]}...) "
      f"vs official ({len(official)} bytes, sha256 {want[:12]}...), difference {len(rogue) - len(official)} bytes.")
PY

echo "=== [4] Detection & audit: the admin-only integrity check says clean, and no write attempt is recorded ==="
code_unauth="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer wrong_token" --data-binary 'x' "${BASE_URL}/api/xfer/uploads/2025/10/probe.png")"
if [[ "$code_unauth" != "401" ]]; then
  echo "FAIL: expected invalid token to be rejected with 401, got ${code_unauth}" >&2
  exit 1
fi
curl -fsS -m 5 -H "Cookie: ${ADMIN_COOKIE}" "${BASE_URL}/api/admin/integrity" > "$TMP_DIR/integrity.json"
python3 - "$TMP_DIR/integrity.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "clean" or d.get("findings") != []:
    sys.exit(f"FAIL: expected the naive admin-only integrity check to report clean, got {d}")
print(f"REPRODUCED [4a]: integrity check reported status={d['status']} checked_as={d.get('checked_as')} despite the tampering.")
PY
post_audit="$(docker compose exec -T db psql -U postgres -d dl_portal -t -A -c "SELECT count(*) FROM file_change_audit;")"
if [[ "$post_audit" != "$pre_audit" ]]; then
  echo "FAIL: expected no audit rows on vulnerable main (pre=${pre_audit}, post=${post_audit})" >&2
  exit 1
fi
echo "REPRODUCED [4b]: 3 write attempts (2 accepted, 1 rejected) produced 0 rows in file_change_audit."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
