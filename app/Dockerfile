FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin appuser

# 公開サイトの初期内容。テーマ（theme/）は root 所有で、アプリの実行ユーザーは書き込めない。
# アプリが書き込めるのはアップロード領域（uploads/）だけ。
COPY site_seed/ /srv/site/
RUN chown -R root:root /srv/site \
    && chmod -R a+rX,go-w /srv/site \
    && chown -R appuser:appuser /srv/site/uploads

# バックアップ相当：テーマの初期内容（整合性チェックの比較元）。root 所有・読み取り専用
COPY site_seed/theme/ /app/theme_baseline/
COPY main.py .
RUN chown -R root:root /app && chmod -R a+rX,go-w /app

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
