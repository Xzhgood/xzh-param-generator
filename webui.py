#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xzh 参数生成器 WebUI — 本地可视化 Web 界面(零第三方依赖, 仅监听本机, 不出网)

启动:
  python3 webui.py                  # 默认 http://127.0.0.1:8899 并自动打开浏览器
  python3 webui.py --port 9000
  python3 webui.py --host 0.0.0.0   # 允许局域网访问(默认仅本机)
  python3 webui.py --no-browser     # 不自动打开浏览器
"""

import argparse
import json
import os
import re
import sys
import types
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import apifuzz as core  # noqa: E402  (复用语义匹配核心, 不重复实现)

MAX_BODY = 2 * 1024 * 1024  # 请求体上限 2MB
MAX_DROPPED = 300           # 返回给前端的被过滤行上限


def split_params_text(text):
    """参数池文本 → 去重列表(逗号/空格/换行分隔)"""
    out, seen = [], set()
    for tok in re.split(r"[,\s]+", text or ""):
        if tok and tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def match_paths(paths, params, *, threshold, top, fallback, value, json_str,
                base_url, upload_file, upload_content, denoise=True):
    """对已清洗路径逐条语义匹配 + 生成 payload 卡片"""
    host = urlsplit(base_url).netloc if base_url else ""
    denoised_total = 0
    if denoise:
        params, noise = core.filter_noise_params(params)
        denoised_total = len(noise)
    results = []
    no_match = []
    for line in paths:
        p_only, qparams = core.split_query_params(line)
        items, seen_names = [], set()

        def add(name, score, src=None, reason=None):
            if name and name not in seen_names:
                seen_names.add(name)
                it = {"name": name, "score": score}
                if src:
                    it["src"] = src
                if reason:
                    it["reason"] = reason
                items.append(it)

        # 路径自带 ?a=1&b=2 → 白捡的真实参数, 放最前(过滤掉纯路由键如 act=xxx)
        for q in qparams:
            if q.lower() not in core.ROUTE_QUERY_KEYS:
                add(q, 1.0, "query", "query")

        if "," in p_only:  # 「/api/pay,order_id,amount」→ 强制指定参数, 不做匹配
            parts = [x for x in p_only.split(",") if x.strip()]
            path, forced_flag = parts[0].strip(), True
            for p in (split_params_text(",".join(parts[1:])) if len(parts) > 1 else []):
                add(p, 1.0, reason="forced")
        else:
            path, forced_flag = p_only, False
            pairs = (core.match_params_ex(line, params, threshold, top_n=top,
                                          fallback=fallback, denoise=False)[1] if params else [])
            for s, p, r in pairs:
                add(p, s, reason=r)

        names = [it["name"] for it in items]
        if not names:  # 无匹配且兜底关闭 → 跳过该路径
            no_match.append(path)
            continue
        q_full, q_empty, j_full, j_empty = core.make_payloads(names, value, json_str)
        if base_url:
            base = base_url.rstrip("/")
            q_full = f"{base}/{path.lstrip('/')}?{q_full}"
            q_empty = f"{base}/{path.lstrip('/')}?{q_empty}"

        item = {
            "path": path,
            "forced": forced_flag,
            "params": items,
            "payloads": [q_full, q_empty, j_full, j_empty],
        }

        # 上传类路径 → 额外生成 Burp multipart 上传包(作为第 5 个可复制变体)
        if core.is_upload_path(line, names):
            fp = core.pick_file_param(names)
            item["upload"] = core.make_upload_packet(
                path, host=host, file_param=fp,
                extra=[n for n in names if n != fp],
                value=value, filename=upload_file, content=upload_content)

        results.append(item)
    return results, no_match, denoised_total


def generate(data):
    paths = list((data.get("paths") or "").splitlines())
    params = split_params_text(data.get("params") or "")
    opts = data.get("options") or {}

    threshold = min(max(float(opts.get("threshold", 0.6)), 0.0), 1.0)
    top = max(int(opts.get("top", 0) or 0), 0)
    value = str(opts.get("value", "1"))
    json_str = bool(opts.get("json_str", False))
    generic = bool(opts.get("generic", False))
    fallback = max(int(opts.get("fallback", 0) or 0), 0)
    engine = opts.get("engine", "builtin")
    clean_mode = opts.get("clean", "loose")
    base_url = str(opts.get("base_url", "") or "").strip()
    upload_file = str(opts.get("filename", "test.txt") or "test.txt")
    upload_content = str(opts.get("filecontent", "test") or "test")
    denoise = bool(opts.get("denoise", True))

    # core 内部翻译引擎守卫读取 core.ARGS.engine
    core.ARGS = types.SimpleNamespace(engine=engine)

    if generic:
        seen = set(params)
        params += [g for g in core.GENERIC if not (g in seen or seen.add(g))]

    # 输入清洗: 提取真路径 + 滤掉静态资源/无效行
    paths, dropped = core.clean_paths(paths, clean_mode)

    results, no_match, denoised_cnt = match_paths(
        paths, params, threshold=threshold, top=top, fallback=fallback,
        value=value, json_str=json_str, base_url=base_url,
        upload_file=upload_file, upload_content=upload_content, denoise=denoise)

    return {
        "results": results,
        "dropped_lines": dropped[:MAX_DROPPED],
        "no_match": no_match[:MAX_DROPPED],
        "stats": {"paths": len(paths), "params": len(params),
                  "payloads": len(results) * 4, "dropped": len(dropped),
                  "no_match": len(no_match), "denoised": denoised_cnt},
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "apifuzz-webui/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[webui] %s\n" % (fmt % args))

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path  # 忽略查询串, /?v=1 也能命中首页
        if path in ("/", "/index.html"):
            fp = os.path.join(BASE_DIR, "webui.html")
            try:
                with open(fp, "rb") as f:
                    self._send(200, "text/html; charset=utf-8", f.read())
            except FileNotFoundError:
                self._send(500, "text/plain; charset=utf-8", "webui.html 缺失".encode())
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def do_POST(self):
        if self.path != "/api/generate":
            self._send(404, "text/plain; charset=utf-8", b"not found")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                raise ValueError("请求体为空或超过 2MB 上限")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            resp = generate(data)
            self._send(200, "application/json; charset=utf-8",
                       json.dumps(resp, ensure_ascii=False).encode("utf-8"))
        except Exception as e:
            self._send(400, "application/json; charset=utf-8",
                       json.dumps({"error": str(e)}, ensure_ascii=False).encode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description="xzh 参数生成器 WebUI(本地可视化)")
    ap.add_argument("--host", default="127.0.0.1", help="监听地址(默认仅本机)")
    ap.add_argument("--port", type=int, default=8899, help="监听端口(默认 8899)")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = ap.parse_args()

    core.ARGS = types.SimpleNamespace(engine="builtin")
    url = f"http://{args.host}:{args.port}/"
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[+] xzh 参数生成器 WebUI 已启动: {url}  (Ctrl+C 退出)")
    if not args.no_browser and args.host in ("127.0.0.1", "localhost"):
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] 已退出")


if __name__ == "__main__":
    main()
