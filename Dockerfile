# 网络告警根因分析 Agent v26.1 —— 分析链路纯标准库；仅设备采集需要 paramiko
FROM python:3.12-slim

# 容器里必须监听 0.0.0.0 才能被端口映射访问；宿主机侧仅发布到 127.0.0.1
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    NAT_ALLOW_PUBLIC_BIND=1 \
    NAT_PORT=8765

WORKDIR /app

# v26.1 只读采集需要 paramiko（分析链路不需要）；不装也能启动，只是「设备采集」页报缺少依赖
RUN pip install --no-cache-dir "paramiko>=3.4"

# 只复制运行所需内容（见 .dockerignore）
COPY run.py launcher.py ./
COPY nat ./nat
COPY config ./config
COPY CHANGELOG.md ./
COPY samples ./samples

# 非 root 运行；config 需要可写（页面保存 Key / 角色绑定）
RUN useradd --create-home --uid 10001 nat \
    && chown -R nat:nat /app \
    && mkdir -p /app/logs \
    && chown -R nat:nat /app/logs

USER nat

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request,sys;r=urllib.request.urlopen('http://127.0.0.1:8765/api/version',timeout=3);sys.exit(0 if r.status==200 else 1)"

# 注意：--host 0.0.0.0 仅在 NAT_ALLOW_PUBLIC_BIND=1 时被允许
CMD ["python", "run.py", "web", "--host", "0.0.0.0", "--port", "8765"]