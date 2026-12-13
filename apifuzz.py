#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xzh 参数生成器 (apifuzz.py) — API 路径 × 参数 语义匹配 & fuzz payload 生成器(纯本地运行, 默认不出网)

输出格式: 每条路径 4 个变体
    a=1&b=1            # query 有值
    a=&b=              # query 空参
    {"a":1,"b":1}      # JSON 有值
    {"a":"","b":""}    # JSON 空参

用法:
  # 1) 词表文件方式(推荐)
  python3 apifuzz.py --paths paths.txt --params params.txt

  # 2) 命令行直传
  python3 apifuzz.py /api/login /api/user/register -p "username,password,pwd,phone,code"

  # 3) 混合文件: 每行 "路径,参数1,参数2..."(逗号后的参数为强制指定, 不做语义匹配)
  python3 apifuzz.py --input all.txt

  # 4) 脏数据自动清洗(默认 loose): 从 URL/相对路径中提取真路径,
  #    滤掉 .js/.css/.vue/.png 等静态资源和无效行; 路径自带 ?a=1&b=2 的参数自动并入
  python3 apifuzz.py --paths raw_dump.txt

常用选项:
  --threshold 0.6   语义匹配阈值(0~1, 越低参数越多越杂)
  --top 10          每条路径最多保留的参数个数
  --value 1         有值 payload 的值(JSON 变体中纯数字会输出为数字)
  --oneline         单行输出: 路径<TAB>变体1/变体2/变体3/变体4
  --sep '/'         oneline 模式的变体分隔符
  --base-url URL    把 query 变体补全为完整 URL
  --generic         给所有路径追加通用参数(page/size/status/token...)
  --fallback N      某路径无语义匹配时兜底附加 N 个通用参数(默认 0=关闭, 关闭时无匹配路径直接跳过)
  --json-str        JSON 变体中的值强制输出为字符串
  --engine builtin|argos          中文翻译引擎(词表含中文时才有意义):
                    builtin=内置中文/拼音词典(默认, 零依赖零联网)
                    argos=本地 argos-translate 库(需提前装好语言包, 之后不出网)
  --verbose         打印每个参数的匹配得分
  --out FILE        结果写入文件(默认打印到终端)
"""

import argparse
import difflib
import html
import json
import mimetypes
import random
import re
import string
import sys
from functools import lru_cache
from urllib.parse import urlsplit, unquote

# ==================== 内置词典(离线, 零依赖) ====================

# 中文 → 英文
GLOSSARY = {
    "用户名": "username", "账号": "username", "帐号": "username", "账户": "username", "登录名": "username",
    "旧密码": "old_password", "新密码": "new_password", "确认密码": "repassword", "密码": "password",
    "短信验证码": "sms_code", "图形验证码": "captcha", "验证码": "code", "动态码": "otp",
    "手机号": "phone", "手机": "phone", "电话": "phone", "邮箱": "email", "邮件": "email",
    "令牌": "token", "凭证": "token", "昵称": "nickname", "头像": "avatar", "性别": "sex",
    "年龄": "age", "生日": "birthday", "地址": "address", "备注": "remark", "描述": "description",
    "名称": "name", "标题": "title", "内容": "content", "类型": "type", "状态": "status",
    "编号": "id", "主键": "id", "订单号": "order_id", "订单": "order", "金额": "amount",
    "价格": "price", "数量": "num", "商品": "goods", "分类": "category", "标签": "tag",
    "评论": "comment", "搜索": "search", "关键词": "keyword", "关键字": "keyword",
    "开始时间": "start_time", "结束时间": "end_time", "页码": "page", "每页条数": "page_size",
    "登录": "login", "注册": "register", "退出登录": "logout", "支付": "pay", "退款": "refund",
    "购物车": "cart", "收藏": "favorite", "文件": "file", "图片": "image", "上传": "upload",
    "下载": "download", "角色": "role", "部门": "department", "权限": "perms", "用户": "user",
}

# 拼音 → 英文
PINYIN = {
    "yonghuming": "username", "dengluming": "username", "yonghu": "user", "mima": "password",
    "denglu": "login", "zhuce": "register", "shoujihaoma": "phone", "shouji": "phone",
    "dianhua": "phone", "youxiang": "email", "yanzhengma": "code", "dingdanhaoma": "order_id",
    "dingdan": "order", "jine": "amount", "jiage": "price", "shuliang": "num", "shangpin": "goods",
    "sousuo": "search", "guanjianzi": "keyword", "touxiang": "avatar", "nicheng": "nickname",
    "dizhi": "address", "shouhuodizhi": "address", "biaoti": "title", "neirong": "content",
    "leixing": "type", "zhuangtai": "status", "tupian": "image", "wenjian": "file",
    "shangchuan": "upload", "xiazai": "download", "zhifu": "pay", "zhifufangshi": "pay_type",
    "tuikuan": "refund", "gouwuche": "cart", "shoucang": "favorite",
}

# 参数同义/近义组(双向扩展: 出现组内任一名称, 等价于整组)
SYNONYM_GROUPS = {
    "username": {"username", "user_name", "uname", "account", "login_name", "loginname", "member_name"},
    "password": {"password", "passwd", "pwd", "pass", "userpwd", "login_password"},
    "phone": {"phone", "mobile", "tel", "telephone", "mobilephone"},
    "email": {"email", "mail", "e_mail", "mailbox"},
    "code": {"code", "captcha", "vcode", "verifycode", "otp", "authcode", "smscode", "validatecode"},
    "token": {"token", "access_token", "refresh_token", "jwt", "ticket", "session_id", "sessionid"},
    "id": {"id", "uuid", "guid"},
    "file": {"file", "files", "filename", "path", "filepath", "attachment"},
    "openid": {"openid", "open_id", "unionid", "union_id"},
    "goods": {"goods", "product", "item", "sku"},
}

SYNONYM_REV = {}
for _k, _v in SYNONYM_GROUPS.items():
    SYNONYM_REV[_k] = _k
    for _m in _v:
        SYNONYM_REV[_m] = _k

# 路径关键词 → 该路径大概率需要的参数(可用别名表扩展)
PATH_PARAMS = {
    "login": ["username", "password", "captcha", "code", "remember", "type", "phone", "email",
              "token", "uuid", "device_id", "openid", "account"],
    "register": ["username", "password", "repassword", "phone", "email", "code", "captcha",
                 "invite_code", "nickname", "type", "uuid"],
    "sms": ["phone", "mobile", "code", "type", "captcha"],
    "captcha": ["code", "key", "phone", "type", "captcha", "token"],
    "logout": ["token", "refresh_token"],
    "token": ["token", "refresh_token", "username", "password", "code", "grant_type",
              "client_id", "client_secret"],
    "oauth": ["code", "client_id", "client_secret", "redirect_uri", "grant_type", "state", "type"],
    "verify": ["code", "phone", "email", "username", "token", "type"],
    "reset": ["password", "old_password", "new_password", "code", "phone", "email", "token", "username"],
    "bind": ["phone", "email", "openid", "unionid", "type", "code", "token"],
    "user": ["id", "user_id", "username", "nickname", "phone", "email", "avatar", "sex", "age",
             "type", "status", "token"],
    "profile": ["nickname", "avatar", "sex", "age", "birthday", "phone", "email", "address",
                "bio", "id", "token"],
    "detail": ["id", "user_id", "type", "token"],
    "update": ["id", "user_id", "nickname", "avatar", "name", "title", "content", "type", "status", "token"],
    "delete": ["id", "ids", "type", "token"],
    "add": ["name", "title", "type", "status", "content", "id", "token"],
    "list": ["keyword", "page", "page_size", "limit", "size", "type", "status", "sort",
             "start_time", "end_time", "token"],
    "export": ["type", "format", "start_time", "end_time", "status", "token"],
    "upload": ["file", "filename", "type", "chunk", "md5", "token"],
    "download": ["file", "id", "path", "filename", "token"],
    "file": ["path", "filename", "file", "id", "type", "token"],
    "order": ["order_id", "id", "status", "type", "amount", "price", "num", "goods_id", "sku_id",
              "address_id", "token", "start_time", "end_time"],
    "pay": ["order_id", "amount", "price", "type", "pay_type", "channel", "code", "openid", "token"],
    "refund": ["order_id", "amount", "reason", "type", "token"],
    "cart": ["goods_id", "sku_id", "num", "id", "cart_id", "type", "token"],
    "goods": ["goods_id", "sku_id", "id", "type", "status", "keyword", "price", "num", "category_id",
              "page", "page_size", "token"],
    "address": ["name", "phone", "province", "city", "district", "address", "id", "is_default", "token"],
    "coupon": ["coupon_id", "id", "type", "status", "num", "token"],
    "comment": ["content", "id", "goods_id", "article_id", "type", "score", "num", "page", "token"],
    "article": ["id", "title", "content", "type", "status", "keyword", "category_id", "page", "page_size", "token"],
    "message": ["content", "id", "type", "status", "user_id", "page", "token"],
    "dept": ["name", "parent_id", "id", "type", "status", "token"],
    "role": ["name", "role_id", "id", "type", "status", "perms", "token"],
    "menu": ["name", "id", "parent_id", "type", "status", "path", "token"],
    "config": ["key", "value", "type", "id", "token"],
    "log": ["type", "start_time", "end_time", "keyword", "page", "page_size", "token"],
    "dict": ["type", "code", "key", "value", "id", "token"],
    "app": ["app_id", "appkey", "secret", "type", "status", "token"],
    "device": ["device_id", "uuid", "type", "token", "status"],
    "wechat": ["code", "openid", "unionid", "appid", "type", "token"],
    "email": ["email", "code", "type", "title", "content", "token"],
    "stat": ["start_time", "end_time", "type", "status", "page", "page_size", "token"],
    "invite": ["invite_code", "code", "phone", "type", "token"],
    "sign": ["sign", "timestamp", "nonce", "token", "type"],
    "favorite": ["goods_id", "id", "type", "status", "page", "token"],
    "feedback": ["content", "type", "images", "phone", "id", "token"],
    "follow": ["user_id", "id", "type", "status", "page", "token"],
    "recharge": ["amount", "type", "pay_type", "token"],
    "withdraw": ["amount", "type", "account", "token"],
    "area": ["province", "city", "district", "parent_id", "id", "type"],
    "category": ["name", "id", "parent_id", "type", "status", "token"],
}

# 路径关键词别名 → 上表的规范 key
PATH_ALIASES = {
    "signin": "login", "auth": "login", "authen": "login", "authenticate": "login", "sso": "login",
    "reg": "register", "signup": "register", "signinup": "register",
    "send": "sms", "sendsms": "sms", "sendcode": "sms", "smscode": "sms", "message_sms": "sms",
    "signout": "logout", "loginout": "logout",
    "authorization": "token", "accesstoken": "token", "refreshtoken": "token",
    "monitor": "stat", "monitoring": "stat",
    "apilist": "list", "booklist": "list", "linklist": "list", "doclist": "list",
    "weixin": "wechat", "wx": "wechat", "wxa": "wechat",
    "third": "oauth", "thirdparty": "oauth",
    "check": "verify", "valid": "verify", "validate": "verify", "verification": "verify",
    "findpwd": "reset", "forget": "reset", "forgot": "reset", "retrieve": "reset",
    "password": "reset",
    "modify": "update", "edit": "update", "change": "update", "patch": "update",
    "del": "delete", "remove": "delete", "destroy": "delete", "drop": "delete",
    "create": "add", "save": "add", "insert": "add", "new": "add",
    "query": "list", "search": "list", "select": "list", "find": "list", "page": "list",
    "all": "list", "history": "list", "record": "list", "records": "list",
    "info": "detail", "get": "detail", "read": "detail", "view": "detail", "show": "detail",
    "goods": "goods", "product": "goods", "item": "goods", "sku": "goods", "spu": "goods",
    "productsku": "sku",
    "img": "image", "image": "image", "avatar": "image",
    "dept": "dept", "department": "dept", "org": "dept", "organization": "dept", "company": "dept",
    "setting": "config", "settings": "config", "conf": "config",
    "logs": "log", "logging": "log",
    "statistics": "stat", "report": "stat", "reportdata": "stat", "count": "stat",
    "collect": "favorite", "collection": "favorite",
    "friend": "follow", "fans": "follow", "attention": "follow",
    "money": "recharge", "balance": "recharge", "account": "recharge",
    "region": "area", "city": "area", "province": "area",
    "cate": "category", "cates": "category", "classify": "category", "sort": "category",
    "banner": "article", "notice": "article", "news": "article", "content": "article",
    "msg": "message", "chat": "message",
    "mail": "email", "smtp": "email",
    "payorder": "pay", "payment": "pay", "wxpay": "pay", "alipay": "pay",
}

# 通用参数: 列表类路径下给较高分, 其余路径仅兜底使用
GENERIC = ["id", "ids", "page", "page_size", "limit", "size", "current", "keyword", "status",
           "type", "sort", "order", "start_time", "end_time", "token", "sign", "timestamp",
           "nonce", "version", "app_id", "format", "lang", "name", "title", "remark"]

LISTY_TOKENS = {"list", "page", "query", "search", "find", "select", "record", "log", "logs",
                "export", "stat", "report", "statistics", "history", "all", "pagelist"}

# ==================== 归一化 & 翻译 ====================

TRANSLATE_CACHE = {}


def has_chinese(s: str) -> bool:
    return any("\u4e00" <= c <= "\u9fff" for c in s)


def _offline_translate(text: str) -> str:
    """内置词典离线翻译: 整词命中 → 拼音 → 最长匹配切词; 仍含中文时走可选引擎"""
    text = text.strip()
    if not has_chinese(text):
        return text
    if text in GLOSSARY:
        return GLOSSARY[text]
    # 拼音兜底
    plain = re.sub(r"[^a-z]", "", text.lower())
    if plain and plain in PINYIN:
        return PINYIN[plain]
    # 最长匹配切词
    max_len = max(len(k) for k in GLOSSARY)
    out, i = [], 0
    while i < len(text):
        for L in range(max_len, 0, -1):
            seg = text[i:i + L]
            if seg in GLOSSARY:
                out.append(GLOSSARY[seg])
                i += L
                break
        else:
            i += 1  # 无法识别的单字丢弃
    joined = "_".join(out)
    if has_chinese(joined):
        joined = _engine_translate(joined)  # 仅当显式选择 argos 引擎时才调用
    return joined or text


def _engine_translate(text: str) -> str:
    """可选的本地翻译引擎(不出网): 仅 --engine argos 时启用, 本地推理"""
    if text in TRANSLATE_CACHE:
        return TRANSLATE_CACHE[text]
    result = ""
    if ARGS and getattr(ARGS, "engine", "builtin") == "argos":
        try:
            import argostranslate.translate as t
            result = t.translate(text, "zh", "en")
        except Exception as e:
            sys.stderr.write(f"[warn] argos 翻译失败({e}), 使用原词\n")
            result = ""
    TRANSLATE_CACHE[text] = result or text
    return TRANSLATE_CACHE[text]


@lru_cache(maxsize=4096)
def _normalize_tokens(name: str) -> tuple:
    """参数/路径名 → 小写 token 元组; 处理 camelCase/中文/拼音/分隔符"""
    s = name.strip()
    if has_chinese(s):
        s = _offline_translate(s)
    else:
        plain = re.sub(r"[^a-zA-Z]", "", s).lower()
        if plain and plain in PINYIN:
            s = PINYIN[plain]
    s = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", s)  # camelCase → snake_case
    s = s.lower()
    s = re.sub(r"[^a-z0-9_]+", "_", s)
    toks = tuple(t for t in s.split("_") if t and not t.isdigit())
    return toks or ()


@lru_cache(maxsize=4096)
def forms(name: str):
    """名称 → (全名形态集, token 集): 带下划线全名/无分隔全名/单数形式 + 各 token"""
    toks = _normalize_tokens(name)
    if not toks:
        return frozenset(), frozenset()
    full_u = "_".join(toks)
    full = "".join(toks)
    fs = {full_u, full}
    ts = set(toks)
    for x in (full_u, full):
        if x.endswith("s") and len(x) > 3:
            fs.add(x[:-1])
    for t in list(ts):
        if t.endswith("s") and len(t) > 3:
            ts.add(t[:-1])
    return frozenset(fs), frozenset(ts)


@lru_cache(maxsize=4096)
def expand_forms(name: str):
    """forms + 同义组双向扩展(仅全名形态触发, token 层不扩展避免 *_id 误碰撞)"""
    f0, t0 = forms(name)
    fs, ts = set(f0), set(t0)
    for x in list(fs):
        canon = SYNONYM_REV.get(x)
        if canon:
            for m in SYNONYM_GROUPS[canon]:
                f2, t2 = forms(m)
                fs |= f2
                ts |= t2
    return frozenset(fs), frozenset(ts)


# token 层面禁止参与匹配的高频泛化 token(仅允许全名/模糊匹配命中)
STOP_TOKENS = frozenset({"id", "ids", "type", "status", "key", "num", "data", "info",
                         "time", "value", "sign", "new", "old"})

# 预展开各路径的亲和参数集合 → (全名集, token集)
PATH_AFFINITY = {}
for _key, _items in PATH_PARAMS.items():
    _fs, _ts = set(), set()
    for _it in _items:
        _f2, _t2 = expand_forms(_it)
        _fs |= _f2
        _ts |= _t2
    PATH_AFFINITY[_key] = (frozenset(_fs), frozenset(_ts))

GENERIC_SET = frozenset(GENERIC)


# ==================== 输入清洗 ====================

# 静态资源后缀(无需匹配参数, 命中即过滤)
DROP_EXTS = (".js", ".mjs", ".css", ".less", ".scss", ".vue", ".jsx", ".ts", ".tsx", ".map",
             ".ico", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".bmp",
             ".woff", ".woff2", ".ttf", ".otf", ".eot",
             ".mp4", ".mp3", ".webm", ".ogg", ".wav", ".avi", ".mov",
             ".pdf", ".doc", ".docx", ".xls", ".xlsx",
             ".zip", ".rar", ".gz", ".7z", ".tar",
             ".json", ".xml", ".html", ".htm", ".txt")
# 路径末段恰好是这些词时也过滤(/xxx/svg 之类; 不含 map/json 等可能是接口的词)
DROP_SEGS = frozenset({"js", "mjs", "css", "less", "scss", "vue", "jsx", "tsx",
                       "ico", "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp",
                       "woff", "woff2", "ttf", "otf", "eot",
                       "mp4", "mp3", "webm", "ogg", "wav", "avi", "mov",
                       "zip", "rar", "gz", "7z", "tar", "pdf"})

# MIME 顶层类型: 这些开头的裸字符串是 Content-Type 而非路径
MIME_TOPS = frozenset({"application", "text", "image", "audio", "video", "multipart",
                       "message", "font", "model", "example", "chemical", "inode"})


def clean_paths(lines, mode="loose"):
    """脏数据清洗。
    strict: 仅保留以 / 开头的行(仍做静态资源等过滤)
    loose:  额外从 http(s)://、//、./、裸相对路径中提取路径, 并解码 &amp;
    off:    不过滤, 仅去空行/注释/重复
    同一路径的多条 query 会合并参数名。返回 (路径列表[含query], 被过滤的原行列表)
    """
    merged, order, dropped = {}, [], []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if mode == "off":
            path_part, qnames = split_query_params(html.unescape(s))
            if path_part and path_part not in merged:
                merged[path_part] = []
                order.append(path_part)
            continue
        t = html.unescape(s)
        low = t.lower()
        if mode == "loose":
            if low.startswith(("http://", "https://")):
                p = urlsplit(t)
                t = p.path + (("?" + p.query) if p.query else "")
            elif t.startswith("//"):
                p = urlsplit("http:" + t)
                t = p.path + (("?" + p.query) if p.query else "")
            elif t.startswith("./"):
                t = t[1:]
            elif not t.startswith("/") and "/" in t:
                head, tail = t.split("/", 1)
                # Content-Type(text/html、application/json)不是路径; image/upload.php 这类带点的是路径
                if head.lower() in MIME_TOPS and "." not in tail.split("?")[0]:
                    dropped.append(s)
                    continue
                t = "/" + t          # 裸相对路径 extend/xxx → /extend/xxx
        if not t.startswith("/"):
            dropped.append(s)
            continue
        path_part, _, q = t.partition("?")
        seg = path_part.rstrip("/").rsplit("/", 1)[-1].lower()
        if (path_part in ("", "/")
                or not re.search(r"[A-Za-z]", path_part)      # /400/225 纯数字
                or seg.endswith(DROP_EXTS) or seg in DROP_SEGS):
            dropped.append(s)
            continue
        if path_part not in merged:
            merged[path_part] = []
            order.append(path_part)
        if q:
            for kv in q.split("&"):
                k = unquote(kv.split("=", 1)[0]).strip()
                if (k and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", k)
                        and k not in merged[path_part]):
                    merged[path_part].append(k)
    out = [p + ("?" + "&".join(merged[p]) if merged[p] else "") for p in order]
    return out, dropped


def split_query_params(line):
    """'路径?a=1&b=2' → (纯路径, [a, b]); 过滤 {模板} 占位与非法名"""
    path, _, q = line.partition("?")
    names, seen = [], set()
    if q:
        for kv in q.split("&"):
            if not kv:
                continue
            k = unquote(kv.split("=", 1)[0]).strip()
            if k and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", k) and k not in seen:
                seen.add(k)
                names.append(k)
    return path, names


# ==================== 匹配 ====================

def parse_path(path: str):
    """返回 (原始路径, path 形态集合, 是否含数字段)"""
    raw = path.strip()
    p = raw.split("?")[0]
    if "://" in p:
        p = urlsplit(p).path or p
    toks, numeric = set(), False
    for seg in p.split("/"):
        if not seg:
            continue
        if seg.isdigit():
            numeric = True
            continue
        seg = re.sub(r"[\{\}:*\[\]]+", " ", seg)  # 路径模板 {id} / :id / *
        f2, t2 = forms(seg)
        toks |= f2 | t2
        if "id" in t2:  # 模板段 {id} 视同数字段
            numeric = True
    return raw, frozenset(toks), numeric


def build_affinity(ptoks, numeric):
    """路径 token → 亲和参数 (全名集, token集)(含别名表)"""
    fs, ts = set(), set()
    for t in ptoks:
        key = PATH_ALIASES.get(t, t)
        if key in PATH_AFFINITY:
            f2, t2 = PATH_AFFINITY[key]
            fs |= f2
            ts |= t2
    if numeric:
        f2, t2 = expand_forms("id")
        fs |= f2
        ts |= t2
    return frozenset(fs), frozenset(ts)


@lru_cache(maxsize=8192)
def score_param(param: str, aff_full: frozenset, aff_toks: frozenset,
                ptoks: frozenset, numeric: bool, listy: bool) -> float:
    pf, pt = expand_forms(param)
    own_f, _ = forms(param)
    best = 0.0
    if pf & aff_full:
        best = 1.0
    else:
        # 全名模糊匹配(仅参数自身形态, 避免同义组成员引入噪音; 短词不参与)
        for v in own_f:
            for a in aff_full:
                if min(len(v), len(a)) < 5:
                    continue
                r = difflib.SequenceMatcher(None, v, a).ratio()
                if r >= 0.85:
                    best = max(best, 0.85)
                elif r >= 0.78:
                    best = max(best, 0.6)
        # token 层级命中亲和表(排除泛化 token)
        if best < 0.7:
            for t in pt:
                if t not in STOP_TOKENS and t in aff_toks:
                    best = max(best, 0.7)
                    break
    # 与路径本身的 token 重合
    if pt & ptoks:
        best = max(best, 0.8)
    # 通用参数: 列表类路径高分, 其他低分(仅兜底)
    toks = _normalize_tokens(param)
    if "_".join(toks) in GENERIC_SET or "".join(toks) in GENERIC_SET:
        best = max(best, 0.65 if (listy or pt & ptoks) else 0.45)
    # 路径含数字段 → *_id 类参数加分
    if numeric and any(v.endswith("id") for v in pf) and best < 0.6:
        best = 0.6
    return round(best, 2)


def match_params(path, params, threshold=0.6, top_n=0, verbose=False, fallback=0):
    """返回 (路径, [(得分, 参数名), ...]); 无匹配且 fallback=0 时返回空列表(调用方跳过该路径)"""
    raw, ptoks, numeric = parse_path(path)
    listy = bool(ptoks & LISTY_TOKENS)
    aff_full, aff_toks = build_affinity(ptoks, numeric)
    scored = []
    seen = set()
    for p in params:
        norm = "".join(_normalize_tokens(p))
        if not norm or norm in seen:
            continue
        seen.add(norm)
        s = score_param(p, aff_full, aff_toks, ptoks, numeric, listy)
        scored.append((s, p))
    chosen = [(s, p) for s, p in scored if s >= threshold]
    # 同分时: 名字更短的(更规范)优先, 其次字典序
    chosen.sort(key=lambda x: (-x[0], len(x[1]), x[1]))
    if not chosen:
        chosen = [(0.0, p) for p in GENERIC[:max(fallback, 0)]]
    elif top_n:
        chosen = chosen[:max(top_n, 0)]
    if verbose:
        detail = ", ".join(f"{p}={s}" for s, p in sorted(scored, key=lambda x: (-x[0], len(x[1]), x[1]))[:20] if s > 0)
        detail = detail or "(无命中)"
        sys.stderr.write(f"[debug] {raw}: {detail}\n")
    return raw, chosen


# ==================== payload 生成 ====================

def make_payloads(chosen, value, json_str=False):
    q_full = "&".join(f"{k}={value}" for k in chosen)
    q_empty = "&".join(f"{k}=" for k in chosen)
    if json_str or not value.isdigit():
        jv = value
    else:
        jv = int(value)
    j_full = json.dumps({k: jv for k in chosen}, separators=(",", ":"), ensure_ascii=False)
    j_empty = json.dumps({k: "" for k in chosen}, separators=(",", ":"), ensure_ascii=False)
    return [q_full, q_empty, j_full, j_empty]


# ==================== 文件上传包(Burp multipart 格式) ====================

UPLOAD_PATH_TOKENS = frozenset({"upload", "import", "attach", "attachment", "media",
                                "photo", "avatar", "image", "img", "file"})
FILE_PARAMS = frozenset({"file", "files", "filedata", "filename", "filepath",
                         "attachment", "media", "image", "upfile", "upload_file"})


def is_upload_path(path, matched_params=()):
    """路径语义(上传/导入/图片/文件…)或命中文件类参数 → 视为上传接口"""
    _, ptoks, _ = parse_path(path)
    if ptoks & UPLOAD_PATH_TOKENS:
        return True
    return any("".join(_normalize_tokens(p)) in FILE_PARAMS for p in matched_params)


def pick_file_param(matched_params):
    """从已匹配参数里挑文件字段名, 找不到就用 file"""
    for p in matched_params:
        if "".join(_normalize_tokens(p)) in FILE_PARAMS:
            return p
    return "file"


def make_upload_packet(path, host="", file_param="file", extra=(), value="1",
                       filename="test.txt", content="test"):
    """生成 Burp Repeater 可直接粘贴的 multipart/form-data 上传包
    extra: 除文件字段外的其他表单参数; Content-Length 自动精确计算"""
    boundary = "----WebKitFormBoundary" + "".join(
        random.choices(string.ascii_letters + string.digits, k=16))
    chunks = []
    for k in extra:
        chunks.append(f'--{boundary}\r\n'
                      f'Content-Disposition: form-data; name="{k}"\r\n'
                      f'\r\n{value}\r\n')
    ftype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    chunks.append(f'--{boundary}\r\n'
                  f'Content-Disposition: form-data; name="{file_param}"; filename="{filename}"\r\n'
                  f'Content-Type: {ftype}\r\n'
                  f'\r\n{content}\r\n')
    chunks.append(f'--{boundary}--\r\n')
    body = "".join(chunks)
    head = (f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Length: {len(body.encode('utf-8'))}\r\n"
            f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36\r\n"
            "Connection: close\r\n\r\n")
    return head + body


def render(results, oneline=False, sep="/", base_url="", with_path=True):
    lines = []
    for raw, chosen in results:
        payloads = make_payloads(chosen, ARGS.value, ARGS.json_str)
        if base_url:
            base = base_url.rstrip("/")
            payloads[0] = f"{base}/{raw.lstrip('/')}?{payloads[0]}"
            payloads[1] = f"{base}/{raw.lstrip('/')}?{payloads[1]}"
        if oneline:
            lines.append(f"{raw}\t{sep.join(payloads)}")
        else:
            lines.append(f"# {raw}  ({len(chosen)}个参数: {','.join(chosen)})")
            lines.extend(payloads)
            lines.append("")
    return "\n".join(lines)


# ==================== 输入解析 ====================

def load_lines(fp):
    with open(fp, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]


def split_params(line):
    return [x for x in re.split(r"[,\s]+", line.strip()) if x]


def main():
    global ARGS
    ap = argparse.ArgumentParser(
        description="API 路径×参数语义匹配 payload 生成器(默认不出网)",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("paths", nargs="*", help="路径(可多个, 支持完整 URL)")
    ap.add_argument("-p", "--params", dest="param_str", action="append", default=[],
                    help="参数池, 逗号/空格分隔, 可多次指定")
    ap.add_argument("--paths", dest="paths_file", help="路径文件(每行一条)")
    ap.add_argument("--params-file", dest="params_file", help="参数文件(每行一个, 或逗号/空格分隔)")
    ap.add_argument("--input", dest="combined", help="混合文件: 每行 '路径,参数1,参数2...'")
    ap.add_argument("--threshold", type=float, default=0.6, help="语义匹配阈值(默认0.6)")
    ap.add_argument("--top", type=int, default=0, help="每路径最多保留参数数(默认0=不截断)")
    ap.add_argument("--value", default="1", help="有值 payload 的值(默认 1)")
    ap.add_argument("--json-str", action="store_true", help="JSON 变体强制字符串值")
    ap.add_argument("--oneline", action="store_true", help="单行输出(路径<TAB>变体1/变体2/...)")
    ap.add_argument("--sep", default="/", help="oneline 变体分隔符(默认 /)")
    ap.add_argument("--base-url", dest="base_url", default="", help="query 变体补全的 URL 前缀")
    ap.add_argument("--generic", action="store_true", help="所有路径追加通用参数")
    ap.add_argument("--fallback", type=int, default=0,
                    help="无匹配时兜底附加的通用参数数(默认 0=关闭, 关闭时无匹配路径直接跳过)")
    ap.add_argument("--engine", choices=["builtin", "argos"], default="builtin",
                    help="中文翻译引擎(默认 builtin 内置词典)")
    ap.add_argument("--clean", choices=["loose", "strict", "off"], default="loose",
                    help="路径清洗: loose=提取URL/相对路径并滤掉静态资源(默认), "
                         "strict=仅留/开头, off=不过滤; "
                         "路径自带 ?a=1&b=2 的参数会自动并入该路径的参数集")
    ap.add_argument("--burp", action="store_true",
                    help="上传类路径追加生成 Burp multipart 上传包(可直接粘贴 Repeater)")
    ap.add_argument("--upload-file", dest="upload_file", default="test.txt",
                    help="上传包使用的文件名(默认 test.txt)")
    ap.add_argument("--verbose", action="store_true", help="打印匹配得分明细")
    ap.add_argument("--out", help="输出文件")
    ARGS = ap.parse_args()

    if ARGS.base_url and not ARGS.base_url.endswith("/"):
        ARGS.base_url += "/"

    params, results = [], []

    if ARGS.combined:
        for line in load_lines(ARGS.combined):
            parts = [x for x in line.split(",") if x.strip()]
            p_only, qparams = split_query_params(html.unescape(parts[0].strip()))
            forced = split_params(",".join(parts[1:])) if len(parts) > 1 else []
            forced = qparams + [f for f in forced if f not in set(qparams)]
            if forced:
                results.append((p_only, forced))
            else:
                _raw, pairs = match_params(p_only, params or [], ARGS.threshold,
                                           ARGS.top, ARGS.verbose, ARGS.fallback)
                if pairs:
                    results.append((p_only, [p for _, p in pairs]))
                else:
                    sys.stderr.write(f"[skip] {p_only}: 无匹配参数, 已跳过\n")
    else:
        if ARGS.paths_file:
            paths = load_lines(ARGS.paths_file)
        else:
            paths = ARGS.paths
        if ARGS.params_file:
            for ln in load_lines(ARGS.params_file):
                params.extend(split_params(ln))
        for ps in ARGS.param_str:
            params.extend(split_params(ps))
        # 去重保序
        seen = set()
        params = [p for p in params if not (p in seen or seen.add(p))]
        if not params:
            ap.error("未提供参数池: 用 -p 'a,b,c' 或 --params-file params.txt")
        if ARGS.generic:
            seen = set()
            params = params + [g for g in GENERIC if not (g in seen or seen.add(g))]
        if not paths:
            ap.error("未提供路径: 位置参数 / --paths paths.txt")
        if ARGS.clean != "off":
            paths, dropped = clean_paths(paths, ARGS.clean)
            if dropped:
                preview = "; ".join(dropped[:6]) + (" ..." if len(dropped) > 6 else "")
                sys.stderr.write(f"[clean] 已过滤 {len(dropped)} 条静态/无效路径: {preview}\n")
        if not paths:
            ap.error("清洗后没有可用路径(可加 --clean off 关闭过滤)")
        skipped = []
        for path in paths:
            p_only, qparams = split_query_params(path)
            _raw, pairs = match_params(p_only, params, ARGS.threshold,
                                       ARGS.top, ARGS.verbose, ARGS.fallback)
            qset = set(qparams)
            names = qparams + [p for _, p in pairs if p not in qset]
            if not names:
                skipped.append(p_only)
                continue
            results.append((p_only, names))
        if skipped:
            sys.stderr.write(f"[skip] {len(skipped)} 条路径无匹配参数已跳过(可加 --fallback N 开启兜底): "
                             f"{'; '.join(skipped[:6])}{' ...' if len(skipped) > 6 else ''}\n")

    out = render(results, ARGS.oneline, ARGS.sep, ARGS.base_url)
    if ARGS.burp:
        host = urlsplit(ARGS.base_url).netloc if ARGS.base_url else ""
        packets = []
        for raw, names in results:
            if is_upload_path(raw, names):
                fp = pick_file_param(names)
                extra = [n for n in names if n != fp]
                packets.append(f"### {raw}\n{make_upload_packet(raw, host=host, file_param=fp, extra=extra, value=ARGS.value, filename=ARGS.upload_file)}")
        if packets:
            out += "\n===== Burp 上传包 =====\n\n" + "\n".join(packets)
    if ARGS.out:
        with open(ARGS.out, "w", encoding="utf-8") as f:
            f.write(out + "\n")
        sys.stderr.write(f"[+] 已写入 {ARGS.out} ({len(results)} 条路径)\n")
    else:
        print(out)


if __name__ == "__main__":
    main()
