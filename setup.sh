#!/bin/sh
# 컨테이너 기동 시 자동 실행되는 초기 설정 스크립트 (멱등)
set -e
cd /var/www/html

echo "[setup] wp-config.php 대기..."
until [ -f wp-config.php ] && [ -f wp-load.php ]; do sleep 2; done

echo "[setup] DB 연결 대기..."
until wp db check >/dev/null 2>&1; do sleep 2; done

if ! wp core is-installed 2>/dev/null; then
  echo "[setup] WordPress 설치"
  wp core install \
    --url="http://127.0.0.1:8080" \
    --title="WP Security Lab" \
    --admin_user=admin \
    --admin_password=admin_lab_password \
    --admin_email=admin@example.com \
    --skip-email
fi

wp plugin is-active sec-lab 2>/dev/null || wp plugin activate sec-lab
wp plugin is-active sec-lab/sqli-lab.php 2>/dev/null || wp plugin activate sec-lab/sqli-lab.php
wp plugin is-active sec-lab/xss-lab.php 2>/dev/null || wp plugin activate sec-lab/xss-lab.php

if [ -z "$(wp post list --post_type=page --name=pt-lab --format=ids)" ]; then
  echo "[setup] 실습 페이지 생성 (/pt-lab/)"
  wp rewrite structure '/%postname%/' --hard >/dev/null 2>&1 || true
  wp post create --post_type=page --post_status=publish \
    --post_title="Path Traversal Lab" --post_name=pt-lab \
    --post_content="[seclab_files]"
fi

if [ -z "$(wp post list --post_type=page --name=sqli-lab --format=ids)" ]; then
  echo "[setup] SQLi 실습 페이지 생성 (/sqli-lab/)"
  wp rewrite structure '/%postname%/' --hard >/dev/null 2>&1 || true
  wp post create --post_type=page --post_status=publish \
    --post_title="SQLi Lab" --post_name=sqli-lab \
    --post_content="[sqli_lab_list]"
fi

if [ -z "$(wp post list --post_type=page --name=xss-lab --format=ids)" ]; then
  echo "[setup] XSS 실습 페이지 생성 (/xss-lab/)"
  wp post create --post_type=page --post_status=publish \
    --post_title="XSS Lab" --post_name=xss-lab \
    --post_content="[xss_lab_info]"
fi

echo "[setup] 완료: http://127.0.0.1:8080/pt-lab/ , /sqli-lab/ , /xss-lab/  (admin / admin_lab_password)"
