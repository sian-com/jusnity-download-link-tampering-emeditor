-- 架空の配布サイト用データベース（教材用。実在のサービスとは関係ありません）
CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE releases (
    release_id    SERIAL PRIMARY KEY,
    product_code  TEXT NOT NULL,
    version       TEXT NOT NULL,
    file_name     TEXT NOT NULL UNIQUE,
    canonical_url TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size_bytes    BIGINT NOT NULL,
    published     BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO releases (product_code, version, file_name, canonical_url, sha256, size_bytes) VALUES
  ('lab_editor', '25.4.4', 'lab_editor_25.4.4.msi', '/dist/lab_editor_25.4.4.msi',
   '4489a2cdf2577e0abb4f55d93ccf0e4825b38a38c21358b834c5f3585144059c', 161);

-- サイトのファイル書き込み経路の記録先（main では何も記録されない）
CREATE TABLE file_change_audit (
    log_id         BIGSERIAL PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor          TEXT,
    target_path    TEXT NOT NULL,
    decision       TEXT NOT NULL,
    http_status    INTEGER NOT NULL,
    content_sha256 TEXT,
    size_bytes     BIGINT
);

-- 過大な権限：配布リンクの正本（releases）も記録（file_change_audit）も書き換え・削除できる
GRANT ALL PRIVILEGES ON releases, file_change_audit TO portal_app;
GRANT ALL PRIVILEGES ON SEQUENCE releases_release_id_seq, file_change_audit_log_id_seq TO portal_app;
