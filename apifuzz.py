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
    "手机号": "phone", "手机号码": "phone", "手机": "phone", "电话": "phone", "邮箱": "email", "邮件": "email",
    "令牌": "token", "凭证": "token", "昵称": "nickname", "头像": "avatar", "性别": "sex",
    "年龄": "age", "生日": "birthday", "地址": "address", "备注": "remark", "描述": "description",
    "名称": "name", "标题": "title", "内容": "content", "类型": "type", "状态": "status",
    "编号": "id", "主键": "id", "订单号": "order_id", "订单": "order", "金额": "amount",
    "价格": "price", "数量": "num", "商品": "goods", "分类": "category", "标签": "tag",
    "评论": "comment", "搜索": "search", "关键词": "keyword", "关键字": "keyword",
    "开始时间": "start_time", "结束时间": "end_time", "页码": "page", "页数": "page_num",
    "每页条数": "page_size", "每页数量": "page_size", "排序": "sort",
    "登录": "login", "登陆": "login", "注册": "register", "退出登录": "logout", "支付": "pay", "退款": "refund",
    "购物车": "cart", "收藏": "favorite", "文件": "file", "图片": "image", "上传": "upload",
    "下载": "download", "角色": "role", "部门": "department", "权限": "perms", "用户": "user",
    "通知": "notify", "回调": "callback", "导入": "import", "导出": "export", "取消": "cancel",
    "优惠券": "coupon", "卡券": "coupon", "签名": "sign", "时间戳": "timestamp", "随机数": "nonce",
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
    "tuikuan": "refund", "gouwuche": "cart", "shoucang": "favorite", "paixu": "sort",
    "yema": "page", "quxiao": "cancel", "beizhu": "remark", "quxian": "coupon",
}

# 参数同义/近义组(双向扩展: 命中同义组给 0.78, 稳过 0.6 阈值且保留全部合理变体, 但低于自身 1.0)
SYNONYM_GROUPS = {
    "username": {"username", "user_name", "uname", "account", "login_name", "loginname", "member_name"},
    "password": {"password", "passwd", "pwd", "pass", "userpwd", "login_password"},
    "phone": {"phone", "mobile", "tel", "telephone", "mobilephone"},
    "email": {"email", "mail", "e_mail", "mailbox"},
    "code": {"code", "vcode", "verifycode", "authcode", "validatecode"},
    "captcha": {"captcha", "imgcode", "piccode"},
    "sms_code": {"sms_code", "smscode", "phonecode", "msgcode"},
    "otp": {"otp", "totp", "hotp"},
    "token": {"token", "access_token", "refresh_token", "jwt", "ticket", "session_id", "sessionid"},
    "id": {"id", "ids"},
    "file": {"file", "files", "filename", "file_name", "attachment", "upfile", "upload_file"},
    "path": {"path", "filepath", "file_path", "dir", "folder"},
    "openid": {"openid", "open_id", "unionid", "union_id"},
    "goods": {"goods", "product", "item", "sku"},
    "page": {"page", "pagenum", "page_num", "pageindex", "page_index", "currentpage", "current_page",
             "current", "pages", "page_no", "pageno"},
    "order_id": {"order_id", "orderid", "order_no", "orderno", "order_sn", "ordersn", "out_trade_no"},
    "sort": {"sort", "orderby", "order_by", "sortby", "sort_by", "sortfield", "sort_field", "sorting"},
    "keyword": {"keyword", "keywords", "kw", "search_key", "searchkey", "query", "q"},
    "nickname": {"nickname", "nick", "nick_name", "displayname", "display_name"},
    "goods_id": {"goods_id", "goodsid", "product_id", "productid", "item_id", "itemid"},
}

SYNONYM_REV = {}
for _k, _v in SYNONYM_GROUPS.items():
    SYNONYM_REV[_k] = _k
    for _m in _v:
        SYNONYM_REV[_m] = _k

# ==================== 动作 × 资源 三层语义模型 ====================

# 动作词 → 规范动作名
ACTION_ALIASES = {
    "signin": "login", "auth": "login", "authen": "login", "authenticate": "login", "sso": "login",
    "dologin": "login", "userlogin": "login", "adminlogin": "login",
    "reg": "register", "signup": "register", "signinup": "register",
    "signout": "logout", "loginout": "logout",
    "accesstoken": "token", "refreshtoken": "refresh",
    "changepassword": "change_password", "changepwd": "change_password", "modifypassword": "change_password",
    "updatepassword": "change_password", "updatepwd": "change_password", "editpassword": "change_password",
    "resetpassword": "reset", "resetpwd": "reset", "findpwd": "reset", "forget": "reset",
    "forgot": "reset", "retrieve": "reset", "forgetpwd": "reset",
    "sendsms": "sms", "sendcode": "sms", "send": "sms", "smscode": "sms", "message_sms": "sms",
    "mailcode": "sms", "emailcode": "sms",
    "getcaptcha": "captcha", "captchaimage": "captcha", "verifycode": "captcha",
    "allocatedlist": "list", "apilist": "list", "booklist": "list", "linklist": "list",
    "doclist": "list", "pagelist": "list", "querylist": "list", "getlist": "list",
    "articlelist": "list", "userlist": "list", "orderlist": "list", "goodslist": "list",
    "query": "list", "search": "list", "select": "list", "find": "list", "page": "list",
    "all": "list", "history": "list", "record": "list", "records": "list", "market": "list",
    "info": "detail", "get": "detail", "read": "detail", "view": "detail", "show": "detail",
    "getuserinfo": "detail", "getdetail": "detail", "getinfo": "detail",
    "modify": "update", "edit": "update", "change": "update", "patch": "update", "save": "update",
    "del": "delete", "remove": "delete", "destroy": "delete", "drop": "delete", "batchdelete": "delete",
    "create": "add", "insert": "add", "new": "add", "additem": "add", "batchadd": "add",
    "close": "cancel", "finish": "confirm", "complete": "confirm",
    "audit": "approve", "review": "approve", "verify": "check", "check": "check",
    "valid": "check", "validate": "check", "verification": "check", "checkcaptcha": "check",
    "assign": "assign", "assignperms": "assign", "authuser": "assign", "grant": "assign",
    "receive": "receive", "claim": "receive", "obtain": "receive",
    "importdata": "import", "importexcel": "import", "importcsv": "import",
    "exportexcel": "export", "exportcsv": "export",
    "notifyurl": "notify", "webhook": "notify",
    "wechatcallback": "callback", "paycallback": "callback", "paynotify": "notify",
    "payment": "pay", "wxpay": "pay", "alipay": "pay", "payorder": "pay",
    "checkout": "checkout",
    "policy": "oss_policy", "sts": "oss_policy", "osspolicy": "oss_policy",
    "bindphone": "bind", "bindmobile": "bind", "bindemail": "bind", "bindwechat": "bind",
}

# 动作定义: params=动作自身参数(1.0), mode=与路径资源交互方式
#   narrow_id    : 强动词收窄(只补 {resource}_id / id 族, 绝不倾倒资源全部字段)
#   narrow_strict: 强动作独占(几乎只看动作+显式补充键, 防 captcha/check 混入登录字段)
#   list_merge   : 列表/导出(动作分页过滤 + 资源核心过滤字段)
#   write_merge  : 创建/更新(动作写槽位 + 资源可写字段, 不带分页)
#   full         : 完整业务动作(动作核心 + 可选资源补充)
ACTION_SCHEMA = {
    "login": {
        "mode": "narrow_strict",
        "params": ["username", "password", "captcha", "code", "remember", "type", "phone", "email",
                   "openid", "account", "device_id"],
    },
    "register": {
        "mode": "narrow_strict",
        "params": ["username", "password", "repassword", "phone", "email", "code", "captcha",
                   "invite_code", "nickname", "type"],
    },
    "logout": {"mode": "narrow_strict", "params": ["token", "refresh_token"]},
    "refresh": {"mode": "narrow_strict", "params": ["refresh_token", "token", "grant_type", "client_id"]},
    "token": {
        "mode": "narrow_strict",
        "params": ["token", "access_token", "refresh_token", "username", "password", "code",
                   "grant_type", "client_id", "client_secret"],
    },
    "oauth": {
        "mode": "narrow_strict",
        "params": ["code", "client_id", "client_secret", "redirect_uri", "grant_type", "state", "type"],
    },
    "sms": {"mode": "narrow_strict", "params": ["sms_code", "phone", "mobile", "code", "captcha", "type"]},
    "captcha": {"mode": "narrow_strict", "params": ["captcha", "code", "key", "type", "image", "width", "height"]},
    "check": {"mode": "narrow_strict", "params": ["code", "captcha", "key", "type", "value", "token"]},
    "verify": {"mode": "narrow_strict", "params": ["code", "phone", "email", "token", "type"]},
    "change_password": {
        "mode": "narrow_strict",
        "params": ["old_password", "new_password", "repassword", "confirm_password", "confirm_pwd",
                   "password", "code", "verify_code", "phone", "email", "username", "type"],
    },
    "reset": {
        "mode": "narrow_strict",
        "params": ["password", "old_password", "new_password", "repassword", "confirm_password",
                   "confirm_pwd", "code", "verify_code", "phone", "email", "token", "username"],
    },
    "bind": {
        "mode": "narrow_strict",
        "params": ["phone", "email", "openid", "unionid", "type", "code", "verify_code", "token", "user_id"],
    },
    "detail": {"mode": "narrow_id", "params": ["id", "type", "lang"]},
    "delete": {"mode": "narrow_id", "params": ["id", "ids", "type"]},
    "cancel": {"mode": "narrow_id", "params": ["id", "ids", "reason", "remark", "type", "status"]},
    "confirm": {"mode": "narrow_id", "params": ["id", "ids", "status", "type", "remark", "code"]},
    "approve": {"mode": "narrow_id", "params": ["id", "ids", "status", "reason", "remark", "opinion", "type"]},
    "notify": {
        "mode": "narrow_strict",
        "params": ["order_id", "trade_no", "out_trade_no", "status", "sign", "signature",
                   "timestamp", "nonce", "code", "type", "amount", "appid"],
    },
    "callback": {
        "mode": "narrow_strict",
        "params": ["code", "state", "order_id", "token", "sign", "timestamp", "nonce", "type", "openid", "status"],
    },
    "oss_policy": {
        "mode": "narrow_strict",
        "params": ["bucket", "dir", "path", "filename", "file", "type", "size", "content_type", "md5", "key"],
    },
    "upload": {
        "mode": "narrow_strict",
        "params": ["file", "files", "filename", "type", "chunk", "md5", "size", "dir", "path", "name", "category_id"],
    },
    "import": {
        "mode": "write_merge",
        "params": ["file", "files", "filename", "type", "mode", "update_support"],
    },
    "download": {
        "mode": "narrow_id",
        "params": ["id", "file", "filename", "path", "url", "type", "name"],
    },
    "export": {
        "mode": "list_merge",
        "params": ["format", "type", "status", "start_time", "end_time", "ids", "keyword", "page", "page_size", "sort"],
    },
    "list": {
        "mode": "list_merge",
        "params": ["page", "page_size", "limit", "size", "keyword", "sort", "start_time", "end_time",
                   "status", "type", "cursor", "filter"],
    },
    "add": {
        "mode": "write_merge",
        "params": ["name", "type", "status", "remark", "sort", "parent_id"],
    },
    "update": {
        "mode": "write_merge",
        "params": ["id", "name", "title", "content", "type", "status", "remark"],
    },
    "pay": {
        "mode": "full",
        "params": ["order_id", "amount", "price", "type", "pay_type", "channel", "code", "openid", "appid"],
    },
    "refund": {
        "mode": "full",
        "params": ["order_id", "amount", "reason", "type", "remark", "description"],
    },
    "recharge": {"mode": "full", "params": ["amount", "money", "type", "pay_type", "channel", "remark"]},
    "withdraw": {"mode": "full", "params": ["amount", "money", "type", "account", "bank", "remark"]},
    "checkout": {
        "mode": "full",
        "params": ["cart_id", "goods_id", "sku_id", "address_id", "coupon_id", "amount", "price", "num", "pay_type", "remark", "type"],
    },
    "receive": {"mode": "narrow_id", "params": ["id", "coupon_id", "code", "type"]},
    "assign": {
        "mode": "write_merge",
        "params": ["id", "role_id", "user_id", "perms", "menu_id", "dept_id", "ids", "type"],
    },
    "feedback": {"mode": "full", "params": ["content", "title", "type", "images", "phone", "email", "id"]},
    "sign": {"mode": "full", "params": ["sign", "signature", "timestamp", "nonce", "token", "type"]},
    "monitor": {"mode": "list_merge", "params": ["type", "status", "start_time", "end_time", "page", "page_size", "keyword"]},
}

# 领域实体资源: id_param(主键槽位), write(创建/更新/自身核心字段), filter(列表查询额外过滤字段)
RESOURCE_SCHEMA = {
    "user": {
        "id": "user_id",
        "write": ["user_id", "id", "username", "password", "nickname", "phone", "email", "avatar", "sex", "age",
                  "birthday", "address", "type", "status", "dept_id", "role_id", "remark"],
        "filter": ["user_id", "dept_id", "role_id", "username", "phone", "status", "type", "sex"],
        "detail": ["user_id", "id", "username", "nickname", "phone", "email", "status", "type"],
    },
    "profile": {
        "id": "user_id",
        "write": ["id", "user_id", "nickname", "avatar", "sex", "age", "birthday", "phone", "email",
                  "address", "bio", "remark"],
        "filter": ["user_id", "nickname", "phone", "sex"],
    },
    "order": {
        "id": "order_id",
        "write": ["order_id", "order_no", "id", "status", "type", "amount", "price", "num", "goods_id",
                  "sku_id", "address_id", "coupon_id", "remark", "pay_type"],
        "filter": ["order_id", "order_no", "status", "type", "pay_type", "user_id", "goods_id", "amount"],
        "detail": ["order_id", "order_no", "id", "status", "type"],
    },
    "goods": {
        "id": "goods_id",
        "write": ["goods_id", "sku_id", "id", "name", "title", "category_id", "price", "num", "type",
                  "status", "description", "image", "images"],
        "filter": ["goods_id", "sku_id", "category_id", "name", "price", "type", "status"],
    },
    "article": {
        "id": "article_id",
        "write": ["article_id", "id", "title", "content", "summary", "author", "category_id", "type",
                  "status", "tags", "cover"],
        "filter": ["article_id", "category_id", "title", "author", "type", "status", "tag"],
        "detail": ["article_id", "id", "title", "content", "category_id", "type", "status"],
    },
    "file": {
        "id": "file_id",
        "write": ["file", "files", "file_id", "id", "filename", "path", "filepath", "url", "type",
                  "size", "md5", "chunk"],
        "filter": ["file_id", "filename", "type", "path", "md5"],
    },
    "image": {
        "id": "image_id",
        "write": ["image", "file", "filename", "avatar", "url", "width", "height", "type", "size", "id"],
        "filter": ["type", "image", "filename"],
    },
    "address": {
        "id": "address_id",
        "write": ["address_id", "id", "name", "phone", "province", "city", "district", "address",
                  "is_default", "type", "remark"],
        "filter": ["user_id", "phone", "name", "city", "province", "is_default"],
    },
    "coupon": {
        "id": "coupon_id",
        "write": ["coupon_id", "id", "code", "name", "type", "status", "num", "amount", "discount"],
        "filter": ["coupon_id", "type", "status", "code"],
    },
    "cart": {
        "id": "cart_id",
        "write": ["cart_id", "id", "goods_id", "sku_id", "num", "qty", "type"],
        "filter": ["cart_id", "goods_id", "type"],
    },
    "comment": {
        "id": "comment_id",
        "write": ["comment_id", "id", "content", "goods_id", "article_id", "order_id", "score", "type", "images"],
        "filter": ["goods_id", "article_id", "user_id", "score", "type", "status"],
    },
    "message": {
        "id": "message_id",
        "write": ["message_id", "id", "title", "content", "type", "status", "user_id", "receiver_id"],
        "filter": ["user_id", "title", "type", "status"],
    },
    "notice": {
        "id": "notice_id",
        "write": ["notice_id", "id", "title", "content", "type", "status"],
        "filter": ["title", "type", "status"],
    },
    "ad": {
        "id": "ad_id",
        "write": ["ad_id", "id", "title", "type", "position", "goods_id", "url", "image", "status"],
        "filter": ["position", "type", "status"],
    },
    "dept": {
        "id": "dept_id",
        "write": ["dept_id", "id", "name", "parent_id", "leader", "phone", "email", "status", "type", "sort"],
        "filter": ["dept_id", "parent_id", "name", "status"],
    },
    "role": {
        "id": "role_id",
        "write": ["role_id", "id", "name", "perms", "status", "type", "remark", "sort"],
        "filter": ["role_id", "name", "perms", "status"],
    },
    "menu": {
        "id": "menu_id",
        "write": ["menu_id", "id", "name", "parent_id", "path", "type", "status", "perms", "icon"],
        "filter": ["menu_id", "parent_id", "name", "type", "status"],
    },
    "config": {
        "id": "config_id",
        "write": ["config_id", "id", "key", "value", "name", "type", "group", "remark"],
        "filter": ["key", "name", "type", "group"],
    },
    "log": {
        "id": "log_id",
        "write": ["log_id", "id", "type", "status", "keyword", "ip", "user_id", "start_time", "end_time"],
        "filter": ["type", "status", "keyword", "ip", "username", "user_id"],
    },
    "dict": {
        "id": "dict_id",
        "write": ["dict_id", "id", "type", "code", "key", "value", "label", "status", "remark"],
        "filter": ["type", "code", "key", "label", "status"],
    },
    "app": {
        "id": "app_id",
        "write": ["app_id", "id", "appkey", "secret", "name", "type", "status", "remark"],
        "filter": ["app_id", "name", "type", "status"],
    },
    "device": {
        "id": "device_id",
        "write": ["device_id", "id", "uuid", "name", "type", "status", "token"],
        "filter": ["device_id", "uuid", "type", "status"],
    },
    "wechat": {
        "id": None,
        "write": ["code", "openid", "unionid", "appid", "state", "type", "encrypted_data", "iv"],
        "filter": ["openid", "appid", "type"],
    },
    "email": {
        "id": None,
        "write": ["email", "mail", "code", "type", "title", "content"],
        "filter": ["email", "type"],
    },
    "sms": {
        "id": None,
        "write": ["phone", "mobile", "sms_code", "code", "captcha", "type"],
        "filter": ["phone", "type", "status"],
    },
    "captcha": {
        "id": None,
        "write": ["captcha", "code", "key", "type", "image", "width", "height"],
        "filter": ["type", "key"],
    },
    "stat": {
        "id": None,
        "write": ["start_time", "end_time", "type", "status", "page", "page_size", "keyword"],
        "filter": ["type", "status", "date", "days"],
    },
    "invite": {
        "id": None,
        "write": ["invite_code", "code", "phone", "email", "user_id", "type"],
        "filter": ["invite_code", "user_id", "type"],
    },
    "favorite": {
        "id": None,
        "write": ["goods_id", "article_id", "id", "type", "status", "user_id"],
        "filter": ["goods_id", "type", "user_id"],
    },
    "follow": {
        "id": None,
        "write": ["user_id", "follow_id", "id", "type", "status"],
        "filter": ["user_id", "type", "status"],
    },
    "area": {
        "id": "area_id",
        "write": ["area_id", "id", "parent_id", "province", "city", "district", "code", "name", "type"],
        "filter": ["parent_id", "province", "city", "code", "name", "type"],
    },
    "category": {
        "id": "category_id",
        "write": ["category_id", "id", "name", "parent_id", "type", "status", "sort"],
        "filter": ["category_id", "parent_id", "name", "type", "status"],
    },
    "oss": {
        "id": None,
        "write": ["bucket", "dir", "path", "filename", "file", "type", "size", "content_type", "url", "key"],
        "filter": ["bucket", "dir", "type"],
    },
    "api": {
        "id": "api_id",
        "write": ["api_id", "id", "name", "type", "status", "category_id", "url", "description"],
        "filter": ["category_id", "name", "type", "status", "tag"],
    },
    "link": {
        "id": "link_id",
        "write": ["link_id", "id", "name", "title", "url", "type", "status", "category_id"],
        "filter": ["type", "status", "category_id", "name"],
    },
    "book": {
        "id": "book_id",
        "write": ["book_id", "id", "name", "title", "author", "category_id", "type", "status"],
        "filter": ["category_id", "name", "author", "type", "status"],
    },
}

# 路径资源别名 → RESOURCE_SCHEMA 规范 key
RESOURCE_ALIASES = {
    "users": "user", "member": "user", "members": "user", "account": "user", "accounts": "user",
    "operlog": "log", "logininlog": "log", "logs": "log", "logging": "log", "auditlog": "log",
    "dept": "dept", "department": "dept", "org": "dept", "organization": "dept", "company": "dept",
    "goods": "goods", "product": "goods", "products": "goods", "item": "goods", "sku": "goods", "spu": "goods",
    "productsku": "goods", "commodity": "goods",
    "orders": "order", "payorder": "order", "selfbuy": "order",
    "img": "image", "image": "image", "images": "image", "avatar": "image", "photo": "image", "media": "file",
    "files": "file", "attachment": "file", "attach": "file", "oss": "oss", "s3": "oss", "cos": "oss", "storage": "oss",
    "setting": "config", "settings": "config", "conf": "config", "configs": "config",
    "statistics": "stat", "report": "stat", "reportdata": "stat", "stats": "stat", "monitor": "stat", "monitoring": "stat",
    "collect": "favorite", "collection": "favorite",
    "friend": "follow", "fans": "follow", "attention": "follow",
    "region": "area", "city": "area", "province": "area",
    "cate": "category", "cates": "category", "categories": "category", "classify": "category",
    "banner": "ad", "notice": "notice", "news": "article", "post": "article", "posts": "article", "blog": "article",
    "articles": "article", "doc": "article", "book": "book", "books": "book", "link": "link", "links": "link",
    "msg": "message", "chat": "message", "messages": "message",
    "mail": "email", "smtp": "email", "mailcode": "email",
    "roles": "role", "depts": "dept", "menus": "menu", "coupons": "coupon", "carts": "cart",
    "comments": "comment", "dicts": "dict", "devices": "device", "apps": "app",
    "apis": "api", "api": "api",
}

# ==================== 通用参数 & 噪声词防火墙 ====================

# 通用参数: 仅 QUERY 子集在列表类路径给 0.65, 其余(META)一律 0.45 仅兜底
GENERIC = ["id", "ids", "page", "page_size", "limit", "size", "current", "keyword", "status",
           "type", "sort", "order", "start_time", "end_time", "token", "sign", "timestamp",
           "nonce", "version", "app_id", "format", "lang", "name", "title", "remark"]
GENERIC_QUERY = frozenset({"page", "page_size", "limit", "size", "current", "keyword", "sort",
                           "start_time", "end_time", "status", "type"})

LISTY_TOKENS = {"list", "page", "query", "search", "find", "select", "record", "log", "logs",
                "export", "stat", "report", "statistics", "history", "all", "pagelist"}

# token 层面禁止参与匹配的高频泛化 token(仅允许全名/模糊/同义命中)
STOP_TOKENS = frozenset({"id", "ids", "type", "status", "key", "num", "data", "info",
                         "time", "value", "sign", "new", "old", "name", "code",
                         "end", "start", "begin", "index",
                         "by", "no", "sn", "at", "on", "of", "to", "in", "is", "do", "go", "up"})

# PHP/老框架中把真实接口名放在 query 里的路由参数键
ROUTE_QUERY_KEYS = frozenset({"act", "action", "method", "op", "do", "cmd", "mod", "module",
                              "ctrl", "controller", "route", "service", "handler", "s", "c", "m"})

# 版本/通用入口/模块前缀(有业务段时不干扰实体与动作识别)
NEUTRAL_PREFIXES = frozenset({
    "api", "v1", "v2", "v3", "v4", "v5", "rest", "public", "open", "internal", "external",
    "web", "app", "mobile", "h5", "pc", "client", "server", "common", "base", "index",
    "home", "ajax", "ajaxapi", "gateway", "rpc", "service", "extend", "third", "thirdparty",
    "admin", "system", "sys", "manage", "manager", "backend", "monitor", "php", "do", "action",
})

# 明确属于前端 UI / CSS / ECharts / jQuery 内部的词根(绝不作为业务 API 参数)
UI_NOISE_EXACT = frozenset({
    "ajaxsetup", "ajaxsettings", "ajaxprefilter", "ajaxtransport", "valhooks", "csshooks",
    "attrhooks", "prophooks", "queuehooks", "deferred", "noop", "isplainobject", "isemptyobject",
    "globaleval", "readywait", "readystate", "prevall", "nextall", "prevuntil", "nextuntil",
    "parentsuntil", "stoppropagation", "isimmediatepropagationstopped", "isdefaultprevented",
    "ispropagationstopped", "preventdefault", "triggerhandler", "delegatetype", "overridemimetype",
    "getallresponseheaders", "getresponseheader", "setrequestheader", "fadein", "fadeout",
    "fadeto", "fadetoggle", "slideup", "slidedown", "slidetoggle", "toggleclass", "addclass",
    "removeclass", "wrapall", "wrapinner", "unwrap", "replaceall", "appendto", "prependto",
    "pushstack", "cleandata", "clearqueue", "dequeue", "inarray", "makearray", "serializearray",
    "jsonp", "jsonpcallback", "tweener", "tweens", "easing", "specialeasing", "pseudos",
    "expando", "sizzle", "jquery", "col", "rowspan", "colspan", "thead", "tbody", "tfoot",
    "changedtouches", "targettouches", "ctrlkey", "shiftkey", "metakey", "altkey",
    "pagex", "pagey", "screenx", "screeny", "clientx", "clienty", "offsetx", "offsety",
    "scrollleft", "scrolltop", "scrollboxsize", "boxsizingreliable", "reliablemargleft",
    "reliablemarginleft", "reliabletrdimensions", "pixelboxstyles", "pixelposition",
    "lineheight", "letterspacing", "flexshrink", "columncount", "gridcolumn", "gridrow",
    "gridarea", "gridcolumnstart", "gridcolumnend", "gridrowstart", "gridrowend",
    "fontsize", "fontweight", "borderwidth", "bordercolor", "backgroundcolor", "shadowblur",
    "shadowcolor", "itemstyle", "linestyle", "areacolor", "symbolsize", "layoutsize",
    "layoutcenter", "animationdelay", "animationduration", "animationeasing", "rippleeffect",
    "trailength", "traillength", "curveness", "polyline", "geoindex", "seriesindex", "zlevel",
    "brushtype", "inrange", "fillopacity", "datafilter", "prefilter", "flatinoptions",
    "originaloptions", "converters", "responsefields", "pointertype", "pointerenter",
    "pointerleave", "pointerid", "mouseleav", "mouseleave", "mouseenter", "beforeunload",
    "teardown", "bindtype", "origtype", "eventphase", "enumerable", "configurable", "writable",
    "cancelable", "composed", "bubbles", "namespace", "selector", "childlist", "potentialAction".lower(),
    "hotapis", "rankapis", "hotmodels", "hotmodelscope", "hotapiscope", "ajaxservers",
})

UI_NOISE_SUBSTR = (
    "style", "color", "shadow", "border", "margin", "padding", "animation", "easing", "tween",
    "pixel", "pseudo", "scrollbox", "gridcolumn", "gridrow", "opacity", "tooltip", "legend",
    "symbol", "layout", "ripple", "curveness", "polyline", "brush", "emphasis", "zlevel",
    "hooks", "prefilter", "propagation", "classname", "font", "ajaxs", "pointer",
)

# 合法复合词后缀(用于复合词跨界检查: 只有合法后缀才能粘合领域头词)
VALID_ENTITY_SUFFIXES = frozenset({
    "id", "ids", "no", "sn", "code", "num", "number", "type", "status", "state", "mode", "kind",
    "cat", "category", "tag", "tags", "level", "grade", "rank", "group", "class", "flag",
    "url", "uri", "link", "path", "file", "img", "image", "pic", "photo", "icon", "avatar",
    "time", "date", "at", "day", "days", "ts", "timestamp", "start", "end", "begin",
    "amount", "price", "fee", "cost", "money", "balance", "rate", "ratio", "percent", "discount",
    "count", "total", "size", "len", "length", "limit", "max", "min",
    "list", "items", "detail", "record", "log", "logs",
    "val", "value", "key", "secret", "token", "sign", "str", "text", "json", "format",
    "support", "enabled", "default", "required", "visible", "show", "pinned",
})
# 仅允许在特定业务动作下粘合、认证/登录/验证码接口禁止的统计/杂项后缀
AUTH_FORBID_SUFFIXES = frozenset({"count", "total", "info", "data", "state", "stats", "online", "list", "prices", "id", "ids"})

# 常见合法独立英文短词: 各自语义明确, 禁止互相做 difflib 模糊匹配(防 stats↔status, date↔data, form↔from)
_NO_FUZZY = frozenset({
    "stats", "stat", "state", "start", "end", "code", "mode", "type", "data", "date", "time",
    "name", "user", "item", "list", "info", "view", "form", "from", "sort", "port", "post",
    "host", "test", "text", "path", "pass", "file", "mail", "fail", "tail", "detail", "retail",
    "count", "amount", "account", "token", "login", "order", "goods", "price", "image", "video",
    "audio", "model", "index", "input", "level", "label", "limit", "local", "media", "nonce",
    "phone", "photo", "point", "power", "query", "quota", "range", "ratio", "reply", "route",
    "scale", "score", "scope", "share", "shift", "show", "sign", "since", "size", "slice",
    "space", "speed", "split", "stage", "stamp", "store", "story", "strip", "style", "suite",
    "table", "target", "theme", "timer", "title", "today", "topic", "total", "trace", "track",
    "trade", "trend", "trial", "trigger", "trust", "truth", "union", "unique", "unit", "until",
    "valid", "value", "verify", "version", "visit", "voice", "watch", "where", "while", "white",
    "whole", "width", "window", "within", "world", "write", "wrong",
})
# 非参数修饰词(复合词里属于前端/集合/统计噪声, 不可凭单 token 骑乘)
_COMPOUND_NOISE_MODS = frozenset({
    "count", "total", "sum", "avg", "rate", "ratio", "stats", "stat", "online", "hot", "rank",
    "show", "hide", "prices", "price", "row", "col", "column", "grid", "page", "screen",
    "client", "offset", "scroll", "box", "font", "symbol", "layout", "line", "area", "border",
    "shadow", "background", "animation", "style", "color", "width", "height", "margin", "padding",
    "x", "y", "left", "right", "top", "bottom", "state",
})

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


@lru_cache(maxsize=8192)
def _normalize_tokens(name: str) -> tuple:
    """参数/路径名 → 小写 token 元组; 支持连续大写缩写/中文/拼音/数组与嵌套名"""
    s = name.strip()
    if has_chinese(s):
        s = _offline_translate(s)
    else:
        plain = re.sub(r"[^a-zA-Z]", "", s).lower()
        if plain and plain in PINYIN:
            s = PINYIN[plain]
    # 连续大写缩写 + 普通驼峰: HTTPCode→HTTP_Code, APIKey→API_Key, getURL→get_URL, userID→user_ID
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    s = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", s)
    s = s.lower()
    s = re.sub(r"[^a-z0-9_]+", "_", s)
    toks = tuple(t for t in s.split("_") if t and not t.isdigit())
    return toks or ()


_NO_SINGULAR = frozenset({
    "guid", "ids", "status", "news", "bus", "plus", "focus", "alias", "canvas", "series",
    "axis", "basis", "analysis", "lens", "gas", "ios", "macos", "kms", "cms", "crm", "erp",
    "dns", "vps", "cdn", "css", "https", "http", "oss", "cos", "sts", "sms", "sso", "oauth",
    "perms", "datas", "props", "stats", "params", "args", "vars", "attrs", "elems",
})


@lru_cache(maxsize=4096)
def _singular(w: str) -> str:
    """英文安全词形单数化(保护 guid/status/ss/us/is 等伪形态)"""
    if len(w) <= 3 or w in _NO_SINGULAR:
        return w
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"           # categories→category, policies→policy
    if w.endswith("sses") and len(w) > 5:
        return w[:-2]                 # addresses→address, classes→class
    if w.endswith(("ches", "shes", "xes", "zes")) and len(w) > 4:
        return w[:-2]                 # batches→batch, boxes→box
    if w.endswith("s") and not w.endswith(("us", "ss", "is", "os", "as")):
        return w[:-1]                 # users→user, orders→order, files→file
    return w


@lru_cache(maxsize=8192)
def forms(name: str):
    """名称 → (全名形态集, token 集): 带下划线全名/无分隔全名/单数形式 + 各 token(含单数)"""
    toks = _normalize_tokens(name)
    if not toks:
        return frozenset(), frozenset()
    sing_toks = tuple(_singular(t) for t in toks)
    fs = {"_".join(toks), "".join(toks), "_".join(sing_toks), "".join(sing_toks)}
    ts = set(toks) | set(sing_toks)
    return frozenset(x for x in fs if x), frozenset(x for x in ts if x)


@lru_cache(maxsize=8192)
def expand_forms(name: str):
    """forms + 同义组双向扩展(仅全名形态触发, token 层过滤单字母防 e/v/s 污染)"""
    f0, t0 = forms(name)
    fs, ts = set(f0), {t for t in t0 if len(t) >= 2}
    for x in list(fs):
        canon = SYNONYM_REV.get(x)
        if canon:
            for m in SYNONYM_GROUPS[canon]:
                f2, t2 = forms(m)
                fs |= f2
                ts |= {t for t in t2 if len(t) >= 2}
    return frozenset(fs), frozenset(ts)


def is_ui_noise_param(name: str) -> bool:
    """识别前端 UI/CSS/ECharts/jQuery 噪声词与单字母压缩变量(保留搜索参数 q)"""
    s = name.strip()
    if not s:
        return True
    low = s.lower().strip("_")
    if not low or low in UI_NOISE_EXACT:
        return True
    if len(low) == 1 and low != "q":
        return True
    toks = _normalize_tokens(s)
    if toks and len(toks) == 1 and len(toks[0]) == 1 and toks[0] != "q":
        return True
    flat = "".join(toks)
    if flat in UI_NOISE_EXACT:
        return True
    if any(sub in flat for sub in UI_NOISE_SUBSTR):
        return True
    return False


def filter_noise_params(params):
    """从前端参数池滤除明确 UI/CSS/JS 库噪声词, 返回 (保留列表, 噪声列表)"""
    kept, noise = [], []
    for p in params:
        (noise if is_ui_noise_param(p) else kept).append(p)
    return kept, noise


# 动作/资源亲和预展开: 拆成 (own_full, syn_full, own_toks, syn_toks)
# 彻底避免同义词混进 own_full 导致 guid/uuid 等拿 1.0
ACTION_AFFINITY = {}
for _k, _cfg in ACTION_SCHEMA.items():
    _of, _sf, _ot, _st = set(), set(), set(), set()
    for _it in _cfg["params"]:
        _f2, _t2 = forms(_it)
        _of |= _f2
        _ot |= {t for t in _t2 if len(t) >= 2}
        _ef2, _et2 = expand_forms(_it)
        _sf |= _ef2
        _st |= _et2
    ACTION_AFFINITY[_k] = (frozenset(_of), frozenset(_sf), frozenset(_ot), frozenset(_st))

RESOURCE_AFFINITY = {}
RESOURCE_WRITE_KEYS = {}
RESOURCE_FILTER_KEYS = {}
RESOURCE_ID_PARAM = {}
for _k, _cfg in RESOURCE_SCHEMA.items():
    _id_p = _cfg["id"]
    RESOURCE_ID_PARAM[_k] = _id_p
    RESOURCE_WRITE_KEYS[_k] = frozenset(_cfg["write"])
    RESOURCE_FILTER_KEYS[_k] = frozenset(_cfg["filter"])
    _of, _sf, _ot, _st = set(), set(), set(), set()
    _all_items = list(_cfg["write"]) + list(_cfg["filter"]) + ([_id_p] if _id_p else [])
    for _it in _all_items:
        _f2, _t2 = forms(_it)
        _of |= _f2
        _ot |= {t for t in _t2 if len(t) >= 2}
        _ef2, _et2 = expand_forms(_it)
        _sf |= _ef2
        _st |= _et2
    RESOURCE_AFFINITY[_k] = (frozenset(_of), frozenset(_sf), frozenset(_ot), frozenset(_st))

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


_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-\.\[\]]*$")
_PATH_EXT_RE = re.compile(r"\.(php\d?|do|action|aspx?|jsp|json|html?|cgi)$", re.I)
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{16,}$")

# 动作名回声词: 仅靠路径重合时, 这些动词本身不是参数名(避免 /load→load, /send→send, /apilist→apilist)
_ACTION_ECHO_WORDS = frozenset({
    "send", "load", "list", "detail", "delete", "update", "add", "create", "edit", "modify",
    "remove", "get", "set", "put", "post", "view", "show", "read", "check", "verify", "query",
    "search", "find", "select", "export", "import", "upload", "download", "login", "register",
    "logout", "signin", "signup", "cancel", "confirm", "approve", "submit", "save", "reset",
    "apilist", "booklist", "linklist", "doclist", "exclude", "assign", "receive", "notify",
    "callback", "change", "batch", "all",
})

# 非参数修饰词(复合词里属于前端/集合/统计噪声, 不可凭单 token 骑乘)
_COMPOUND_NOISE_MODS = frozenset({
    "count", "total", "sum", "avg", "rate", "ratio", "stats", "stat", "online", "hot", "rank",
    "show", "hide", "prices", "price", "row", "col", "column", "grid", "page", "screen",
    "client", "offset", "scroll", "box", "font", "symbol", "layout", "line", "area", "border",
    "shadow", "background", "animation", "style", "color", "width", "height", "margin", "padding",
    "x", "y", "left", "right", "top", "bottom", "state",
})

# 强认证/校验类动作: 这些动作下, 不允许实体的 info/count/state 等复合词借路径里的 user 骑乘
_STRICT_AUTH_ACTIONS = frozenset({
    "login", "register", "change_password", "reset", "sms", "captcha", "check", "verify",
    "logout", "refresh", "token", "oauth",
})


def _extract_query_pairs(qs):
    """解析 query 串 → [(原键名, 值), ...]; 保留 ids[]/user[name]/a.b 等合法嵌套名"""
    pairs = []
    if not qs:
        return pairs
    for kv in qs.split("&"):
        if not kv:
            continue
        raw_k, _, raw_v = kv.partition("=")
        k = unquote(raw_k).strip()
        v = unquote(raw_v).strip()
        if k and _PARAM_NAME_RE.fullmatch(k):
            pairs.append((k, v))
    return pairs


def clean_paths(lines, mode="loose"):
    """脏数据清洗。
    strict: 仅保留以 / 开头的行(仍做静态资源等过滤)
    loose:  额外从 http(s)://、//、./、裸相对路径中提取路径, 并解码 &amp;
    off:    不过滤, 仅去空行/注释/重复(仍合并同一路径的 query 参数)
    同一路径的多条 query 会合并参数名。返回 (路径列表[含query], 被过滤的原行列表)
    """
    merged, order, dropped = {}, [], []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if mode == "off":
            t = html.unescape(s)
            path_part, _, q = t.partition("?")
            if path_part:
                if path_part not in merged:
                    merged[path_part] = []
                    order.append(path_part)
                for k, _ in _extract_query_pairs(q):
                    if k not in merged[path_part]:
                        merged[path_part].append(k)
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
            for k, _ in _extract_query_pairs(q):
                if k not in merged[path_part]:
                    merged[path_part].append(k)
    out = [p + ("?" + "&".join(merged[p]) if merged[p] else "") for p in order]
    return out, dropped


def split_query_params(line):
    """'路径?a=1&b=2' → (纯路径, [a, b]); 保留 ids[]/user[name]/a.b 等合法参数名"""
    path, _, q = line.partition("?")
    names, seen = [], set()
    for k, _ in _extract_query_pairs(q):
        if k not in seen:
            seen.add(k)
            names.append(k)
    return path, names


# ==================== 结构化路径解析 & 动作×资源槽位合成 ====================

def parse_path(path: str):
    """返回 (原始路径, path 形态集合, 是否含数字段) — 兼容旧接口, 已纳入 PHP 路由 query 值"""
    st = parse_path_struct(path)
    toks = set()
    for seg in st["raw_segs"]:
        f2, t2 = forms(seg)
        toks |= f2 | {t for t in t2 if len(t) >= 2}
    return st["raw"], frozenset(toks), st["has_path_id"]


def _classify_segment(seg):
    """把单个路径/路由段分类为 (actions列表, resources列表, 额外形态tokens)"""
    f2, t2 = forms(seg)
    low_u = "_".join(_normalize_tokens(seg))
    low_c = "".join(_normalize_tokens(seg))

    actions, resources = [], []

    # 1) 优先检查整段复合别名(如 apilist→api+list, changePassword→change_password, wechatCallback→wechat+callback)
    # 特殊复合段先拆出隐藏的实体
    if low_c in ("apilist", "apislist"):
        return ["list"], ["api"], t2
    if low_c in ("linklist", "linkslist"):
        return ["list"], ["link"], t2
    if low_c in ("booklist", "bookslist"):
        return ["list"], ["book"], t2
    if low_c in ("doclist", "articlelist", "newslist", "postlist"):
        return ["list"], ["article"], t2
    if low_c in ("goodslist", "productlist", "skulist"):
        return ["list"], ["goods"], t2
    if low_c in ("orderlist", "orderslist"):
        return ["list"], ["order"], t2
    if low_c in ("userlist", "userslist", "memberlist"):
        return ["list"], ["user"], t2
    if low_c in ("wechatcallback", "wxcallback"):
        return ["callback"], ["wechat"], t2
    if low_c in ("getuserinfo", "userinfo"):
        return ["detail"], ["user"], t2
    if low_c in ("importdata", "importexcel", "importcsv"):
        return ["import"], [], t2
    if low_c in ("exportexcel", "exportcsv", "exportdata"):
        return ["export"], [], t2
    if low_c in ("adclick", "adselfbuyorder"):
        return [], ["ad", "order"] if "order" in low_c else ["ad"], t2
    if low_c in ("adselfbuyquery",):
        return ["list"], ["order"], t2
    if low_c in ("adselfbuymailcode",):
        return ["sms"], ["email"], t2

    # 整段直接命中动作/资源别名
    for cand in (low_u, low_c):
        if cand in ACTION_ALIASES:
            a = ACTION_ALIASES[cand]
            if a not in actions:
                actions.append(a)
        elif cand in ACTION_SCHEMA:
            if cand not in actions:
                actions.append(cand)
        if cand in RESOURCE_ALIASES:
            r = RESOURCE_ALIASES[cand]
            if r not in resources:
                resources.append(r)
        elif cand in RESOURCE_SCHEMA:
            if cand not in resources:
                resources.append(cand)

    # 2) 若整段未完整识别(或为多 token 复合段如 authUser / operlog / sendCode / userProfile), 按 token 拆解
    toks_norm = _normalize_tokens(seg)
    sing_toks = [_singular(t) for t in toks_norm]

    # 处理 *log 后缀(如 operlog, logininlog, auditlog → 资源 log)
    if low_c.endswith("log") and len(low_c) > 3 and "log" not in resources:
        resources.append("log")
    # 处理 *list / *detail / *info 后缀(如 allocatedList → list)
    if len(sing_toks) >= 2:
        last_t = sing_toks[-1]
        if last_t in ACTION_ALIASES and ACTION_ALIASES[last_t] not in actions:
            actions.append(ACTION_ALIASES[last_t])
        elif last_t in ACTION_SCHEMA and last_t not in actions:
            actions.append(last_t)

    for t in sing_toks:
        if len(t) < 2:
            continue
        # 动作词
        a = ACTION_ALIASES.get(t, t)
        if a in ACTION_SCHEMA and a not in actions:
            actions.append(a)
        # 资源词(避免 order 等在动作后误当无关词, 但保留作为同段资源)
        r = RESOURCE_ALIASES.get(t, t)
        if r in RESOURCE_SCHEMA and r not in resources:
            resources.append(r)
        # 特殊词: send → sms, password → reset/change_password, exclude → 忽略不当资源
        if t == "send" and "sms" not in resources and "sms" not in actions:
            resources.append("sms")
        elif t == "password" and "change_password" not in actions and "reset" not in actions:
            actions.append("reset")

    # 消歧: 同一段里若同时含 change_password 和 reset(如 changePassword 拆出 change/update + password), 只留 change_password
    if "change_password" in actions and "reset" in actions:
        actions.remove("reset")
    if "change_password" in actions and "update" in actions:
        actions.remove("update")
    # 若同时命中 add 和 item(如 addItem), item 只是动词宾语, 不把 goods 整个拉进来!
    if "add" in actions and "goods" in resources and any(x in low_c for x in ("additem", "cartitem")):
        resources.remove("goods")
    # 若同时命中 captcha 和 check(如 captcha/check 或 checkCaptcha), 保留 check 为主但记下 captcha 对象
    return actions, resources, {t for t in t2 if len(t) >= 2}


def parse_path_struct(path: str):
    """结构化路径解析: 区分前缀、资源、动作、路径ID与 PHP 路由 query 值"""
    raw = path.strip()
    p_only, _, q = raw.partition("?")
    if "://" in p_only:
        p_only = urlsplit(p_only).path or p_only

    has_path_id = False
    raw_segs = []
    for seg in p_only.split("/"):
        if not seg:
            continue
        if seg.isdigit() or _UUID_RE.fullmatch(seg) or _HEX_ID_RE.fullmatch(seg):
            has_path_id = True
            continue
        # 去掉 .php/.do/.action 等脚本后缀
        seg_clean = _PATH_EXT_RE.sub("", seg)
        if not seg_clean:
            continue
        if re.search(r"[\{\}:*\[\]]+", seg_clean):
            has_path_id = True
        cleaned = re.sub(r"[\{\}:*\[\]]+", " ", seg_clean).strip()
        if not cleaned:
            continue
        for sub in cleaned.split():
            raw_segs.append(sub)
            if any(t == "id" for t in _normalize_tokens(sub)):
                has_path_id = True

    # 提取 PHP/框架路由型 query 参数值(如 ?act=article_view, ?act=api_market)
    for k, v in _extract_query_pairs(q):
        if k.lower() in ROUTE_QUERY_KEYS and v and re.search(r"[A-Za-z]", v):
            for sub in re.split(r"[/.\-\s]+", v):
                sub = _PATH_EXT_RE.sub("", sub.strip())
                if sub and re.search(r"[A-Za-z]", sub):
                    raw_segs.append(sub)

    actions, resources = [], []
    weak_actions, weak_resources = [], []  # 仅来自模块前缀/监控类段的弱信号
    biz_ptoks = set()
    last_seg_actions = []

    for seg in raw_segs:
        seg_toks = {_singular(t) for t in _normalize_tokens(seg)}
        seg_toks = {t for t in seg_toks if len(t) >= 2}
        # 模块前缀段(如 admin/system/monitor/extend/api/v2): 若有业务段时仅作弱上下文
        is_neutral = bool(seg_toks) and all(
            t in NEUTRAL_PREFIXES or t in ("monitor", "monitoring") for t in seg_toks
        )
        if is_neutral:
            if "monitor" in seg_toks or "monitoring" in seg_toks:
                weak_actions.append("monitor")
                weak_resources.append("stat")
            continue

        biz_ptoks |= seg_toks
        seg_a, seg_r, _ = _classify_segment(seg)
        if seg_a:
            last_seg_actions = list(seg_a)
        for a in seg_a:
            if a not in actions:
                actions.append(a)
        for r in seg_r:
            if r not in resources:
                resources.append(r)

    # REST/RPC 末段动作优先原则: /third-login/wechatCallback 主操作是 callback;
    # /role/authUser/allocatedList 主操作是 list; /user-profile/changePassword 主操作是 change_password
    if len(actions) > 1 and last_seg_actions:
        primary = last_seg_actions[-1]
        if primary in ("list", "detail", "callback", "notify", "export", "delete",
                       "cancel", "confirm", "approve", "change_password", "reset",
                       "upload", "download", "import", "check", "verify", "token", "oauth"):
            actions = [primary] + [a for a in actions if a != primary]

    # 消歧: /captcha/get, /sms/get, /token/get 中的 get→detail 是泛化读动词, 应还原为真实领域动作
    if actions and actions[0] == "detail" and resources and resources[0] in ("captcha", "sms", "token"):
        actions = [resources[0]]

    # RESTful 路径参数推断: /api/v1/users/42 (无显式动作 + 有资源 + 含路径ID) → detail
    if not actions and resources and has_path_id:
        actions.append("detail")

    # 若路径里没有任何强业务动作, 才启用弱信号(如 /admin/monitoring.php → monitor)
    if not actions and weak_actions:
        actions.extend(weak_actions)
    if not resources and not actions and weak_resources:
        resources.extend(weak_resources)

    # 特殊消歧:
    if "sms" in resources and not actions:
        actions.append("sms")

    # 去重: 若动作名同时也是资源名(如 pay/feedback/sign/sms/captcha), 视语义而定
    listy = bool((biz_ptoks & LISTY_TOKENS) or any(a in ("list", "export", "monitor") for a in actions))
    is_auth_action = bool(actions) and actions[0] in _STRICT_AUTH_ACTIONS
    is_order_entity = ("order" in resources) and not (actions == ["list"])

    return {
        "raw": raw,
        "raw_segs": raw_segs,
        "biz_ptoks": frozenset(biz_ptoks),
        "has_path_id": has_path_id,
        "actions": actions,
        "resources": resources,
        "listy": listy,
        "is_auth_action": is_auth_action,
        "is_order_entity": is_order_entity,
    }


def build_context(path: str):
    """根据 PathStruct 合成动作 × 资源的精确语义上下文(槽位实例化)"""
    st = parse_path_struct(path)
    actions = st["actions"]
    resources = st["resources"]

    own_params = []       # 自身精确 1.0 参数
    slot_params = []      # 动态槽位实例化 0.95 参数(如 {resource}_id, {resource}_no)
    syn_params = []       # 同义组展开 0.78 参数
    sem_toks = set()      # 当前语境合法语义词根(用于复合词修饰检验)

    def _add_own(names):
        for n in names:
            if n not in own_params:
                own_params.append(n)

    def _add_slot(names):
        for n in names:
            if n not in slot_params and n not in own_params:
                slot_params.append(n)

    # 1) 决定主导模式与动作参数
    primary_action = actions[0] if actions else None
    mode = ACTION_SCHEMA[primary_action]["mode"] if primary_action else ("resource_only" if resources else "unknown")

    if primary_action:
        _add_own(ACTION_SCHEMA[primary_action]["params"])
    # /oauth/token 同时支持 authorization_code(code/redirect_uri) 与 password/refresh_token 模式
    if "oauth" in actions and "token" in actions:
        _add_own(ACTION_SCHEMA["oauth"]["params"])
        _add_own(ACTION_SCHEMA["token"]["params"])

    # 2) 按交互模式结合资源(核心防污染!)
    if mode == "narrow_strict":
        # 强动作独占: 仅针对 check/verify 等按对象补极少量专有键, 绝不倾倒 user/profile/order 全字段
        if primary_action in ("check", "verify"):
            if "captcha" in resources:
                _add_own(["captcha", "code", "key", "type"])
            if "sms" in resources or "phone" in st["biz_ptoks"]:
                _add_own(["sms_code", "phone", "code", "type"])
            if "email" in resources:
                _add_own(["email", "code", "type"])
        elif primary_action == "upload":
            if "image" in resources:
                _add_own(["image", "avatar", "width", "height"])
            if "oss" in resources:
                _add_own(["bucket", "dir", "path", "content_type"])
        elif primary_action == "callback":
            if "wechat" in resources:
                # 微信授权回调只需要 code/state/openid/appid, 不需要支付单号 order_id
                own_params[:] = [p for p in own_params if p != "order_id"]
                _add_own(["openid", "unionid", "appid"])
        elif primary_action == "sms":
            if "email" in resources:
                _add_own(["email", "mail"])

    elif mode == "narrow_id":
        # 强动词收窄:
        #   - detail  : 动作参数 + 资源主键槽位 + 资源精炼读字段(detail), 不混 password/bio/无关实体
        #   - delete/cancel/confirm/approve/receive : 仅动作参数 + 主键槽位
        if primary_action == "download" and resources:
            for r in resources:
                if r in ("file", "image", "oss"):
                    _add_own(RESOURCE_SCHEMA[r]["write"])
        for r in resources:
            id_p = RESOURCE_ID_PARAM.get(r)
            if id_p:
                _add_slot([id_p])
            if r == "order":
                _add_slot(["order_no", "order_sn"])
            if primary_action == "detail" and "detail" in RESOURCE_SCHEMA[r]:
                _add_own(RESOURCE_SCHEMA[r]["detail"])
            if primary_action == "receive" and r == "coupon":
                _add_own(["coupon_id", "code", "user_id"])
            if primary_action == "detail" and r in ("config", "dict"):
                _add_own(["key", "value", "type"])
            if primary_action == "detail" and r in ("article", "goods", "user"):
                _add_slot([f"{r}_no"])

    elif mode == "list_merge":
        # 列表/导出: 动作分页过滤 + 资源 filter 字段(绝不拉密码/创建字段)
        for r in resources:
            _add_own(RESOURCE_SCHEMA[r]["filter"])

    elif mode == "write_merge":
        # 创建/更新/导入/授权: 动作写槽位 + 资源 write 字段(绝不拉 page/page_size/keyword)
        for r in resources:
            _add_own(RESOURCE_SCHEMA[r]["write"])

    elif mode == "full":
        for r in resources:
            if r in ("order", "pay", "cart", "goods"):
                _add_own(["order_id", "goods_id", "sku_id", "amount", "price", "pay_type"])

    elif mode == "resource_only":
        # 无显式动作: 使用资源自身核心字段
        for r in resources:
            _add_own(RESOURCE_SCHEMA[r]["write"])
            if st["listy"]:
                _add_own(ACTION_SCHEMA["list"]["params"])
                _add_own(RESOURCE_SCHEMA[r]["filter"])
        if st["has_path_id"]:
            _add_own(["id"])

    # 3) 处理多实体场景(如 /role/authUser/allocatedList → role + user + list)
    if st["has_path_id"]:
        _add_own(["id"])

    # 4) 预展开 own vs syn(彻底分离! own_full 绝不混入同义词!)
    own_full, syn_full = set(), set()
    for p in own_params:
        f2, t2 = forms(p)
        own_full |= f2
        sem_toks |= {t for t in t2 if len(t) >= 2 and t not in STOP_TOKENS}
        # 创建/更新接口里的 sort 表示排序权重(数字), 不展开为 SQL orderBy 同义组
        if mode == "write_merge" and p == "sort":
            continue
        ef2, et2 = expand_forms(p)
        syn_full |= ef2
        if p not in ("order_by", "orderby", "sort_by", "sortby", "group_by", "groupby"):
            sem_toks |= et2

    slot_full = set()
    for p in slot_params:
        f2, t2 = forms(p)
        slot_full |= f2
        sem_toks |= {t for t in t2 if len(t) >= 2 and t not in STOP_TOKENS}
        ef2, et2 = expand_forms(p)
        syn_full |= ef2
        sem_toks |= et2

    # 防止 sort/order_by 拆出的 'order' 污染非订单路径的 sem_toks(否则会拉入 order_id/orderNo)
    if not st["is_order_entity"]:
        sem_toks.discard("order")

    # 仅当需要 ID 时允许 uuid/guid 走低档 0.62(绝不进 own_full 拿 1.0!)
    has_id_slot = (
        st["has_path_id"]
        or primary_action in ("detail", "delete", "cancel", "confirm", "approve", "receive")
        or bool(slot_full)
    )
    id_alias_full = expand_forms("uuid")[0] | expand_forms("guid")[0] if has_id_slot else frozenset()

    # 若动作是 list/export, 把 sort/page/keyword 同义组也纳入 syn_full(召回 orderBy/sortBy/pageNum)
    if st["listy"]:
        for kw in ("sort", "page", "keyword"):
            ef2, et2 = expand_forms(kw)
            syn_full |= ef2

    # 5) 纯模糊目标只保留单词级参数(防止多 token 复合词拿连接串去碰瓷, 如 captchaId <-> captcha)
    fuzzy_targets = set()
    for p in own_params + slot_params:
        ptoks_p = _normalize_tokens(p)
        if len(ptoks_p) == 1:
            fuzzy_targets |= forms(p)[0]

    return {
        "struct": st,
        "own_full": frozenset(own_full),
        "slot_full": frozenset(slot_full),
        "syn_full": frozenset(syn_full - own_full - slot_full),
        "id_alias_full": frozenset(id_alias_full - own_full - slot_full),
        "fuzzy_targets": frozenset(fuzzy_targets),
        "sem_toks": frozenset(sem_toks),
        "path_toks": st["biz_ptoks"],
        "numeric": has_id_slot,
        "listy": st["listy"],
        "is_auth": st["is_auth_action"],
        "is_order_entity": st["is_order_entity"],
    }


# ==================== 复合词防骑乘 & 打分 ====================

def _id_prefix_toks(param: str):
    """*_id 形态参数 → 前缀 token 元组(user_id→(user,), ids→()); 非 *_id 形态返回 None"""
    toks = _normalize_tokens(param)
    if toks and toks[-1] in ("id", "ids"):
        return toks[:-1]
    for v in forms(param)[0]:
        if v.endswith("ids") and len(v) > 3:
            return _normalize_tokens(v[:-3])
        if v.endswith("id") and len(v) > 2:
            return _normalize_tokens(v[:-2])
    return None


_REASON_PRIO = {"exact": 6, "slot": 5, "path": 4, "synonym": 3, "fuzzy": 3, "token": 2, "query": 1, "id": 1}


def _compound_allowed(toks, ctx, hit_tok):
    """复合词(len>=2)跨界防骑乘检查: 仅靠单 token 碰中时, 其余修饰语必须语义合法。
    返回 (是否放行, 权重系数)"""
    sing = [_singular(t) for t in toks]
    hit_s = _singular(hit_tok)
    others = [t for t in sing if t != hit_s]

    # 1) 前端 UI/样式修饰语一票否决(fontSize/symbolSize/layoutSize/gridRowEnd/pageX…)
    if any(is_ui_noise_param(t) for t in others):
        return False, 0.0

    # 2) 统计/集合/杂项后缀在强认证动作里禁止骑乘(如 /login 上的 userCount/online_users/state_user/user_info)
    if ctx["is_auth"] and any(t in AUTH_FORBID_SUFFIXES for t in others):
        return False, 0.0

    # 3) 其余修饰词明确属于当前路径或当前语义(如 /user/profile 上的 user_avatar, /pay 上的 pay_type)
    #    注意: id/ids 常由 device_id/openid 拆出进入 sem_toks, 绝不能仅靠 id in sem_toks 放行(拦截 captchaId@/login.php)
    #    注意: by 后缀(orderBy/sortBy)仅允许在 listy 路径放行
    if "by" in others and not ctx["listy"]:
        return False, 0.0
    path_toks = ctx["path_toks"]
    sem_toks = ctx["sem_toks"]
    if others and all(
        (t in path_toks or (t in sem_toks and t not in ("id", "ids")))
        and t not in _COMPOUND_NOISE_MODS
        for t in others
    ):
        return True, 1.0

    # 4) 领域头词 + 合法实体后缀(如 role_id / dept_id / coupon_code / goods_name / start_date)
    #    但: (a) 强认证动作里禁止 captchaId/userInfo/userState 骑乘;
    #        (b) 列表通用词 limit/end/start/page 不可随意粘合非分页词(limit_show/limit_paytype/page_prices/gridRowEnd)
    if hit_s in ("limit", "end", "start", "size", "sort", "order", "keyword", "filter"):
        # 这些查询词只允许跟标准时间/分页后缀搭配, 绝不跟业务/UI词乱拼
        if all(t in ("time", "date", "at", "day", "days", "ts", "timestamp",
                     "num", "no", "index", "size", "count", "by", "field", "key", "word", "words")
               for t in others):
            return True, 1.0
        return False, 0.0

    if not ctx["is_auth"] and all(
        t in VALID_ENTITY_SUFFIXES and t not in _COMPOUND_NOISE_MODS
        and not (ctx["is_auth"] and t in ("id", "ids"))
        for t in others
    ):
        # 至少头词本身在当前语义里(而非外部无关词)
        if hit_s in sem_toks or hit_s in path_toks:
            return True, 0.85

    # 5) 兜底: 若修饰词命中当前路径核心业务词且非噪声修饰, 仅在非认证动作放行
    if not ctx["is_auth"]:
        matched = [t for t in others if t in path_toks and t not in _COMPOUND_NOISE_MODS]
        if matched and len(matched) == len(others):
            return True, 0.9

    return False, 0.0


def _score_one(param: str, ctx: dict):
    """对单个参数打分, 返回 (score, reason)"""
    toks = _normalize_tokens(param)
    if not toks:
        return 0.0, ""
    own_f, own_t = forms(param)
    pf, pt = expand_forms(param)
    sing_toks = tuple(_singular(t) for t in toks)

    best_s, best_r = 0.0, ""

    def bump(s, r):
        nonlocal best_s, best_r
        if s > best_s or (s == best_s and _REASON_PRIO.get(r, 0) > _REASON_PRIO.get(best_r, 0)):
            best_s, best_r = s, r

    # 1) 自身全名精确命中动作/资源表 → 1.0
    if own_f & ctx["own_full"]:
        bump(1.0, "exact")

    # 2) 实体主键槽位实例化命中(如 /order/cancel 上的 order_id / orderNo) → 0.95
    elif own_f & ctx["slot_full"]:
        bump(0.95, "slot")

    # 3) 同义组双向命中(pwd↔password, mobile↔phone, pageNum↔page, orderBy↔sort) → 0.78
    #    保留全部合理同义变体, 绝不裁切! (orderBy/sortBy 仅在列表类路径作 sort 同义词, 非列表 add 的 sort 是数字权重)
    elif own_f & ctx["syn_full"] or (pf & (ctx["own_full"] | ctx["slot_full"]) and not (not ctx["listy"] and any(x in own_f for x in ("orderby", "order_by", "sortby", "sort_by")))):
        bump(0.78, "synonym")

    # 4) 全名模糊匹配(仅单词 vs 单词, 排除常见合法独立英文词如 stats/status, 且禁止子序列碰瓷)
    if best_s < 0.78 and len(toks) == 1:
        cand_targets = ctx.get("fuzzy_targets") or (ctx["own_full"] | ctx["slot_full"])
        v = next(iter(own_f), "")
        if len(v) >= 5 and v not in _NO_FUZZY:
            for a in cand_targets:
                if len(a) < 5 or abs(len(v) - len(a)) > 2 or v[0] != a[0]:
                    continue
                if v in a or a in v:
                    continue
                r = difflib.SequenceMatcher(None, v, a).ratio()
                if r >= 0.85:
                    bump(0.85, "fuzzy")
                elif r >= 0.78:
                    bump(0.55, "fuzzy")

    # 5) 路径业务 token 重合(过滤动作回声词、泛化 token 与复合词跨界骑乘)
    path_toks = ctx["path_toks"]
    overlap = {t for t in sing_toks if len(t) >= 2 and t in path_toks}
    if overlap and not (set(sing_toks) & _ACTION_ECHO_WORDS):
        non_stop = overlap - STOP_TOKENS
        if non_stop:
            if len(sing_toks) == 1:
                # 单词重合: 消歧 orderBy 在非列表订单路径上绝不靠 order 拿 0.8
                if sing_toks[0] == "order" and ctx["is_order_entity"]:
                    pass
                elif not (ctx["is_auth"] and sing_toks[0] in ("user", "order", "goods", "pay")):
                    bump(0.8, "path")
            else:
                # 复合词重合: 必须通过修饰语检查(拦截 /login 上的 state_user/online_users/userCount)
                ok, mult = _compound_allowed(toks, ctx, next(iter(non_stop)))
                if ok:
                    bump(round(0.8 * mult, 2), "path")
                else:
                    bump(0.35, "path")
        elif overlap and len(sing_toks) == 1:
            bump(0.55, "path")

    # 6) token 层级命中亲和表(排除泛化 token + 复合词防骑乘)
    if best_s < 0.7:
        sem_toks = ctx["sem_toks"]
        cand_hits = [t for t in sing_toks if len(t) >= 2 and t not in STOP_TOKENS and t in sem_toks]
        if cand_hits:
            if len(sing_toks) == 1:
                bump(0.7, "token")
            else:
                # 多 token 复合词必须通过修饰语相关性检查
                passed = False
                for h in cand_hits:
                    ok, mult = _compound_allowed(toks, ctx, h)
                    if ok:
                        bump(round(0.7 * mult, 2), "token")
                        passed = True
                        break
                if not passed:
                    bump(0.35, "token")

    # 7) 通用参数: 仅 QUERY 子集在列表类路径给 0.65, 其余(META)一律 0.45 仅兜底
    norm_full = ("_".join(toks), "".join(toks))
    if any(x in GENERIC_SET for x in norm_full):
        is_query = any(x in GENERIC_QUERY for x in norm_full)
        # orderBy 在非列表路径不作为订单实体加分
        if is_query and ctx["listy"]:
            bump(0.65, "query")
        else:
            bump(0.45, "query")

    # 8) 数字段 / ID 槽位场景: uuid/guid 仅给 0.62(排在 id 之后), 前缀相关的 *_id 给 0.6
    if ctx["numeric"] and best_s < 0.6:
        if own_f & ctx["id_alias_full"]:
            bump(0.62, "id")
        else:
            pre = _id_prefix_toks(param)
            if pre is not None:
                pset = {_singular(t) for t in pre}
                if (not pset
                        or pset & (ctx["path_toks"] - STOP_TOKENS)
                        or pset & ctx["sem_toks"]):
                    bump(0.6, "id")

    return round(best_s, 2), best_r


def score_param(param: str, aff_full: frozenset, aff_toks: frozenset,
                ptoks: frozenset, numeric: bool, listy: bool) -> float:
    """兼容旧签名的打分入口(内部使用新版复合词防骑乘逻辑)"""
    ctx = {
        "own_full": aff_full,
        "slot_full": frozenset(),
        "syn_full": frozenset(),
        "id_alias_full": frozenset(),
        "sem_toks": aff_toks,
        "path_toks": ptoks,
        "numeric": numeric,
        "listy": listy,
        "is_auth": False,
        "is_order_entity": "order" in ptoks and not listy,
    }
    return _score_one(param, ctx)[0]


def match_params_ex(path, params, threshold=0.6, top_n=0, verbose=False, fallback=0, denoise=True):
    """扩展匹配入口: 返回 (raw, [(得分, 参数名, 来源), ...], denoised_count)"""
    ctx = build_context(path)
    denoised_cnt = 0
    if denoise:
        params, noise = filter_noise_params(params)
        denoised_cnt = len(noise)

    scored = []
    seen = set()
    for p in params:
        # 中文翻译后按英文规范去重(username 与 用户名不重复), 英文按小写原名去重
        # (保留 page_size 与 pageSize、user_name 与 username 等不同风格的真实参数!)
        dedup_key = "".join(_normalize_tokens(p)) if has_chinese(p) else p.strip().lower()
        if not dedup_key or dedup_key in seen:
            continue
        seen.add(dedup_key)
        s, reason = _score_one(p, ctx)
        scored.append((s, p, reason))

    chosen = [(s, p, r) for s, p, r in scored if s >= threshold]
    # 排序: 高分优先 → 来源优先级(自身>槽位>路径>同义>token) → 规范无下划线短名优先 → 字典序
    chosen.sort(key=lambda x: (-x[0], -_REASON_PRIO.get(x[2], 0), "_" in x[1], len(x[1]), x[1]))

    if not chosen:
        chosen = [(0.0, p, "fallback") for p in GENERIC[:max(fallback, 0)]]
    elif top_n:
        chosen = chosen[:max(top_n, 0)]

    if verbose:
        detail = ", ".join(
            f"{p}={s}({r})" for s, p, r in sorted(
                scored, key=lambda x: (-x[0], -_REASON_PRIO.get(x[2], 0), "_" in x[1], len(x[1]), x[1])
            )[:20] if s > 0
        )
        detail = detail or "(无命中)"
        sys.stderr.write(f"[debug] {ctx['struct']['raw']}: {detail}\n")
    return ctx["struct"]["raw"], chosen, denoised_cnt


def match_params(path, params, threshold=0.6, top_n=0, verbose=False, fallback=0, denoise=True):
    """返回 (路径, [(得分, 参数名), ...]); 无匹配且 fallback=0 时返回空列表(调用方跳过该路径)"""
    raw, chosen, _ = match_params_ex(path, params, threshold=threshold, top_n=top_n,
                                     verbose=verbose, fallback=fallback, denoise=denoise)
    return raw, [(s, p) for s, p, _ in chosen]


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
                                "photo", "avatar", "image", "img"})
NON_UPLOAD_ACTIONS = frozenset({"download", "delete", "export", "list", "detail", "cancel"})
FILE_PARAMS = frozenset({"file", "files", "filedata", "filename", "filepath",
                         "attachment", "media", "image", "upfile", "upload_file"})


def is_upload_path(path, matched_params=()):
    """路径语义(上传/导入/图片/文件…)或命中文件类参数(排除 download/delete/list 等非上传动作) → 视为上传接口"""
    st = parse_path_struct(path)
    if st["actions"] and st["actions"][0] in NON_UPLOAD_ACTIONS:
        return False
    if st["biz_ptoks"] & UPLOAD_PATH_TOKENS:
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
    ap.add_argument("--no-denoise", dest="no_denoise", action="store_true",
                    help="关闭前端 UI/CSS/jQuery 噪声参数池过滤(默认开启)")
    ap.add_argument("--burp", action="store_true",
                    help="上传类路径追加生成 Burp multipart 上传包(可直接粘贴 Repeater)")
    ap.add_argument("--upload-file", dest="upload_file", default="test.txt",
                    help="上传包使用的文件名(默认 test.txt)")
    ap.add_argument("--verbose", action="store_true", help="打印匹配得分明细")
    ap.add_argument("--out", help="输出文件")
    ARGS = ap.parse_args()

    if ARGS.base_url and not ARGS.base_url.endswith("/"):
        ARGS.base_url += "/"

    denoise = not ARGS.no_denoise
    params, results = [], []

    if ARGS.combined:
        for line in load_lines(ARGS.combined):
            parts = [x for x in line.split(",") if x.strip()]
            full_p = html.unescape(parts[0].strip())
            p_only, qparams = split_query_params(full_p)
            forced = split_params(",".join(parts[1:])) if len(parts) > 1 else []
            forced = qparams + [f for f in forced if f not in set(qparams)]
            if forced:
                results.append((p_only, forced))
            else:
                _raw, pairs = match_params(full_p, params or [], ARGS.threshold,
                                           ARGS.top, ARGS.verbose, ARGS.fallback, denoise=denoise)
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
        if denoise:
            params, noise = filter_noise_params(params)
            if noise:
                preview = "; ".join(noise[:6]) + (" ..." if len(noise) > 6 else "")
                sys.stderr.write(f"[denoise] 已滤除 {len(noise)} 个前端 UI/JS 噪声词: {preview}\n")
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
            _raw, pairs = match_params(path, params, ARGS.threshold,
                                       ARGS.top, ARGS.verbose, ARGS.fallback, denoise=False)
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
