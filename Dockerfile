# 网络告警根因分析 Agent —— 单镜像（零第三方运行时依赖，仅标准库）
FROM python:3.12-slim

# 容器里必须监听 0.0.0.0 才能被端口映射访问；宿主机侧仅发布到 127.0.0.1
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    NAT_ALLOW_PUBLIC_BIND=1 \
    NAT_PORT=8765

WORKDIR /app

# 只复制运行所需内容（见 .dockerignore）
COPY run.py launcher.py ./
COPY nat ./nat
COPY config ./config
COPY samples ./samples

# 非 root 运行；config 需要可写（页面保存 Key / 角色绑定）
RUN useradd --create-home --uid 10001 nat \
    && chown -R nat:nat /app \
    && mkdir -p /app/logs \
    && chown -R nat:nat /app/logs

USER nat

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys;r=urllib.request.urlopen('http://127.0.0.1:8765/api/models',timeout=3);sys.exit(0 if r.status==200 else 1)"

# 注意：--host 0.0.0.0 仅在 NAT_ALLOW_PUBLIC_BIND=1 时被允许
CMD ["python", "run.py", "web", "--host", "0.0.0.0", "--port", "8765"]