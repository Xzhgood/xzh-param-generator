#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
参数匹配引擎量化回归评测集 (tests/eval_matching.py)

用法:
  python3 tests/eval_matching.py

设计原则:
  1) 零合理召回损失: 同一语义下的常见同义变体(password/passwd/pwd, phone/mobile/tel,
     page/pageNum, pageSize/page_size/limit/size, file/files/attachment 等)必须全部召回
  2) 精准降误报: 单字母泄漏、前端 ECharts/CSS 跨界骑乘、动作×资源无脑并集、
     一词多义(order vs orderBy)、模糊子序列碰瓷(stats↔status)必须全部归零
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import apifuzz as core  # noqa: E402

# 模拟真实大词表(150+ 参数: 合法业务词 + 同义变体 + 缩写 + 中文 + ECharts/jQuery/JS 噪声 + 跨界探针)
MIXED_POOL = [
    # 身份 / 认证 / 同义变体
    "username", "user_name", "uname", "account", "loginName",
    "password", "passwd", "pwd", "oldPwd", "newPwd", "confirmPwd",
    "phone", "mobile", "tel", "email", "mail",
    "captcha", "code", "vcode", "verifyCode", "smsCode", "otp",
    "token", "access_token", "refresh_token", "jwt", "session_id",
    "openid", "unionid", "appid", "client_id", "client_secret", "grant_type", "redirect_uri",
    "device_id", "invite_code", "nickname", "remember",
    # 中文参数
    "用户名", "密码", "手机号", "验证码",
    # 拼写错误变体
    "usrname", "passwrd",
    # ID 族
    "id", "ids", "uuid", "guid", "user_id", "uid", "member_id",
    "order_id", "orderNo", "order_sn", "out_trade_no", "trade_no",
    "goods_id", "product_id", "sku_id", "category_id", "article_id",
    "comment_id", "role_id", "dept_id", "parent_id", "file_id", "address_id",
    "coupon_id", "cart_id", "ad_id", "notice_id", "area_id", "menu_id", "config_id",
    # 文件 / 路径 / 上传 / 云存储
    "file", "files", "filename", "filepath", "path", "attachment", "upfile",
    "image", "avatar", "url", "dir", "bucket", "chunk", "md5", "size",
    # 列表 / 分页 / 排序 / 过滤 / 同义变体
    "page", "pageNum", "pages", "page_size", "pageSize", "limit",
    "keyword", "keywords", "q", "query", "search", "filter", "cursor",
    "sort", "orderBy", "sortBy", "order",
    "status", "type", "mode", "format", "lang",
    "start_time", "end_time", "startTime", "endTime",
    # 金额 / 业务 / 文本 / 地区
    "amount", "price", "num", "qty", "pay_type", "channel", "discount", "score",
    "name", "title", "content", "remark", "reason", "key", "value", "perms",
    "sex", "age", "birthday", "bio", "address", "province", "city", "district", "is_default",
    "sign", "signature", "timestamp", "nonce", "state", "ip", "tag", "author", "update_support",
    # 明确前端 UI / ECharts / jQuery / 压缩变量 / 跨界误报探针
    "e", "v", "s", "c", "a",
    "lineStyle", "borderWidth", "shadowBlur", "areaColor", "itemStyle", "symbolSize",
    "backgroundColor", "animationDelay", "layoutSize", "geoIndex", "seriesIndex",
    "pageX", "pageY", "fontSize", "gridRowEnd", "gridColumnStart", "scrollboxSize",
    "ajaxSetup", "valHooks", "cssHooks", "isImmediatePropagationStopped",
    "captchaId", "userCount", "user_info", "state_user", "online_users",
    "stats", "end", "index", "paid", "valid", "android", "limit_show", "limit_paytype",
    "perform", "updateTime",
]

# (路径, 必含参数[含同义变体召回], 禁含参数[精准防误报])
EVAL_CASES = [
    # --- 1. 认证 / 密码 / 验证码 ---
    ("/api/login",
     ["username", "user_name", "uname", "account", "loginName", "password", "passwd", "pwd",
      "phone", "mobile", "tel", "email", "mail", "captcha", "code", "vcode", "verifyCode"],
     ["e", "v", "stats", "captchaId", "userCount", "user_info", "state_user", "online_users",
      "user_id", "uuid", "guid", "smsCode"]),
    ("/login.php",
     ["username", "password", "passwd", "pwd", "code", "captcha", "verifyCode"],
     ["e", "stats", "captchaId", "userCount", "state_user", "online_users", "user_info", "user_id"]),
    ("/api/user/register",
     ["username", "uname", "password", "pwd", "phone", "mobile", "email", "captcha", "code",
      "invite_code", "nickname"],
     ["user_id", "id", "uuid", "guid", "stats", "captchaId", "userCount"]),
    ("/api/v1/users/password/reset",
     ["oldPwd", "newPwd", "confirmPwd", "password", "pwd", "code", "verifyCode",
      "phone", "mobile", "email", "username"],
     ["birthday", "sex", "age", "content", "title", "userCount", "captchaId"]),
    ("/api/v2/user-profile/changePassword",
     ["oldPwd", "newPwd", "confirmPwd", "password", "passwd", "pwd",
      "phone", "mobile", "email", "code", "verifyCode", "username"],
     ["birthday", "sex", "age", "bio", "title", "content", "nickname", "address",
      "captcha", "otp", "user_id", "id", "uuid", "guid"]),
    ("/api/sms/send",
     ["smsCode", "phone", "mobile", "tel", "code", "captcha", "type"],
     ["e", "user_id", "password", "page", "stats"]),
    ("/monitor/send",
     ["code", "type"],
     ["page", "pageSize", "limit", "sort", "keyword", "fontSize", "gridRowEnd", "send"]),
    ("/api/v1/sms/sendCode",
     ["smsCode", "phone", "mobile", "tel", "code", "captcha"],
     ["password", "username", "user_id", "page"]),
    ("/api/v1/captcha/get",
     ["captcha", "code", "verifyCode", "key", "type", "image"],
     ["phone", "mobile", "smsCode", "password", "username"]),
    ("/api/v1/captcha/check",
     ["captcha", "code", "verifyCode", "key", "type"],
     ["username", "password", "pwd", "email", "phone", "mobile", "smsCode", "user_id"]),
    ("/api/oauth/token",
     ["token", "refresh_token", "access_token", "client_id", "client_secret", "grant_type",
      "username", "password", "code"],
     ["smsCode", "captcha", "user_id", "page"]),
    ("/api/v2/third-login/wechatCallback",
     ["code", "state", "openid", "unionid", "appid", "sign", "timestamp", "nonce", "token"],
     ["password", "pwd", "username", "phone", "mobile", "email", "orderBy", "orderNo"]),

    # --- 2. RESTful CRUD(资源 × 动作隔离) ---
    ("/api/v1/users/42",
     ["id", "user_id", "type"],
     ["birthday", "sex", "bio", "password", "article_id", "order_id", "goods_id", "captcha"]),
    ("/api/v1/users/42/delete",
     ["id", "ids", "user_id"],
     ["password", "username", "email", "phone", "birthday", "article_id", "order_id", "page"]),
    ("/api/v1/users/create",
     ["username", "nickname", "phone", "mobile", "email", "password", "sex", "age", "dept_id", "role_id"],
     ["page", "pageSize", "keyword", "orderBy", "order_id", "orderNo", "article_id"]),
    ("/api/v1/users/42/update",
     ["id", "user_id", "nickname", "phone", "email", "sex", "age", "avatar", "status"],
     ["page", "pageSize", "keyword", "orderBy", "order_id", "orderNo"]),
    ("/api/v1/users/search",
     ["page", "pageNum", "pages", "page_size", "pageSize", "limit", "size",
      "keyword", "keywords", "q", "query", "search", "sort", "orderBy", "sortBy",
      "start_time", "end_time", "status", "user_id", "dept_id", "role_id"],
     ["password", "pwd", "birthday", "bio", "captcha", "e", "fontSize", "pageX", "limit_show"]),
    ("/api/v1/users/export",
     ["format", "start_time", "end_time", "status", "type", "keyword", "sort", "orderBy", "ids", "user_id"],
     ["password", "pwd", "birthday", "bio", "avatar", "captcha", "fontSize"]),

    # --- 3. 业务域 & 动作隔离 ---
    ("/api/order/detail/123",
     ["order_id", "orderNo", "order_sn", "id", "type"],
     ["user_id", "article_id", "goods_id", "sku_id", "category_id", "amount", "price",
      "password", "orderBy", "page", "captcha", "paid", "valid", "android"]),
    ("/api/v1/order/cancel",
     ["order_id", "orderNo", "order_sn", "id", "reason", "remark", "status"],
     ["goods_id", "sku_id", "amount", "price", "address_id", "user_id", "article_id",
      "orderBy", "page", "start_time", "end_time"]),
    ("/api/v1/order/refund",
     ["order_id", "orderNo", "amount", "price", "reason", "remark", "type"],
     ["orderBy", "page", "password", "captcha", "userCount"]),
    ("/api/v1/pay/wxpay/notify",
     ["order_id", "orderNo", "out_trade_no", "trade_no", "sign", "timestamp", "nonce",
      "status", "amount", "appid", "code"],
     ["orderBy", "captcha", "password", "username", "page", "goods_id"]),
    ("/api/v2/cart/addItem",
     ["cart_id", "goods_id", "product_id", "sku_id", "num", "qty", "type"],
     ["page", "pageSize", "keyword", "orderBy", "order_id", "orderNo", "title", "content"]),
    ("/api/v2/cart/checkout",
     ["cart_id", "goods_id", "sku_id", "address_id", "coupon_id", "amount", "price", "num", "pay_type"],
     ["orderBy", "page", "keyword", "password", "captcha"]),
    ("/api/v2/coupon/receive",
     ["coupon_id", "id", "code", "type"],
     ["captcha", "otp", "orderBy", "page", "password"]),
    ("/api/article/456",
     ["article_id", "id", "title", "content", "category_id", "type", "status"],
     ["user_id", "order_id", "orderNo", "goods_id", "sku_id", "amount", "price", "captcha"]),
    ("/api/goods/list",
     ["page", "pageNum", "page_size", "pageSize", "limit", "size", "keyword", "sort", "orderBy",
      "goods_id", "product_id", "sku_id", "category_id", "status", "type"],
     ["password", "sign", "timestamp", "nonce", "token", "captcha", "user_id", "order_id",
      "fontSize", "pageX", "layoutSize", "gridRowEnd", "limit_show"]),
    ("/api/upload/avatar",
     ["file", "files", "filename", "attachment", "upfile", "image", "avatar", "type"],
     ["password", "phone", "user_id", "order_id", "page", "limit"]),
    ("/api/v1/file/upload",
     ["file", "files", "filename", "attachment", "upfile", "type", "chunk", "md5", "size"],
     ["password", "phone", "page", "limit", "orderBy"]),
    ("/api/v1/file/download",
     ["file", "files", "filename", "filepath", "path", "id", "file_id", "url"],
     ["password", "phone", "page", "limit", "orderBy", "captcha"]),
    ("/api/v2/oss/policy",
     ["bucket", "dir", "path", "filename", "file", "type", "size"],
     ["password", "username", "phone", "page", "orderBy", "captcha"]),
    ("/api/v2/user-profile/getUserInfo",
     ["user_id", "id", "type"],
     ["password", "birthday", "bio", "sex", "age", "article_id", "order_id", "captcha", "otp"]),
    ("/api/message/board",
     ["content", "title", "type", "status", "id", "user_id"],
     ["password", "avatar", "sex", "goods_id", "order_id", "amount"]),
    ("/api/system/config",
     ["key", "value", "name", "type"],
     ["token", "page", "password", "amount", "captcha"]),
    ("/system/role/authUser/allocatedList",
     ["role_id", "user_id", "name", "status", "perms", "page", "pageNum", "page_size", "pageSize",
      "limit", "size", "keyword", "sort", "orderBy"],
     ["password", "pwd", "birthday", "bio", "captcha", "order_id", "orderNo"]),
    ("/system/dept/list/exclude/100",
     ["dept_id", "parent_id", "id", "name", "status", "page", "page_size", "pageSize", "limit", "keyword", "sort"],
     ["password", "order_id", "orderNo", "captcha", "userCount"]),
    ("/system/user/importData",
     ["file", "files", "filename", "type", "mode", "update_support"],
     ["page", "pageSize", "keyword", "orderBy", "captcha"]),
    ("/monitor/operlog/list",
     ["page", "pageSize", "limit", "size", "keyword", "sort", "orderBy", "start_time", "end_time", "status", "type", "ip"],
     ["password", "order_id", "orderNo", "captcha", "goods_id"]),
    ("/admin/monitoring.php",
     ["page", "pageSize", "limit", "size", "keyword", "start_time", "end_time", "status", "type"],
     ["password", "captcha", "fontSize", "pageX", "gridRowEnd", "order_id"]),

    # --- 4. PHP 路由 query(?act=xxx) ---
    ("/extend/ajaxApi.php?act=article_view&id=",
     ["article_id", "id", "type"],
     ["password", "birthday", "bio", "page", "orderBy", "captcha", "user_id"]),
    ("/extend/ajaxApi.php?act=ad_click&id=2",
     ["ad_id", "id", "type", "goods_id", "url", "title"],
     ["password", "page", "orderBy", "captcha"]),
    ("/extend/ajaxApi.php?act=ad_selfbuy_order",
     ["order_id", "orderNo", "goods_id", "amount", "price", "num", "pay_type"],
     ["password", "page", "orderBy", "captcha"]),

    # --- 5. 歧义/短路径 & 拼写错误 ---
    ("/api/list",
     ["page", "pageNum", "page_size", "pageSize", "limit", "size", "keyword", "q", "sort", "orderBy",
      "start_time", "end_time", "status", "type"],
     ["order_id", "orderNo", "password", "captcha", "fontSize", "pageX", "gridRowEnd", "limit_show"]),
    ("/api/detail",
     ["id", "type"],
     ["captcha", "otp", "code", "password", "page", "order_id", "user_id"]),
    ("/api/notify",
     ["order_id", "orderNo", "out_trade_no", "trade_no", "sign", "timestamp", "nonce", "status", "amount", "appid"],
     ["orderBy", "captcha", "password", "page"]),
    ("/api/callback",
     ["code", "state", "token", "openid", "sign", "timestamp", "nonce", "order_id", "status"],
     ["orderBy", "password", "page"]),
    ("/api/health",
     [],
     ["id", "page", "password", "username", "e"]),
    # 拼写错误召回 + 前端 UI 噪声拦截
    ("/api/v1/user/login",
     ["usrname", "passwrd", "username", "password"],
     ["e", "stats", "captchaId", "userCount", "borderWidth", "backgroundColor"]),
]


def run_unit_tests():
    """词法、单复数、清洗、嵌套参数、上传包判定单元测试"""
    # 1. 连续大写驼峰拆分
    assert core._normalize_tokens("HTTPCode") == ("http", "code")
    assert core._normalize_tokens("APIKey") == ("api", "key")
    assert core._normalize_tokens("SMSCode") == ("sms", "code")
    assert core._normalize_tokens("getURL") == ("get", "url")
    assert core._normalize_tokens("userID") == ("user", "id")
    assert core._normalize_tokens("WXPay") == ("wx", "pay")
    # 2. 安全单复数还原
    assert core._singular("guid") == "guid"
    assert core._singular("status") == "status"
    assert core._singular("address") == "address"
    assert core._singular("categories") == "category"
    assert core._singular("policies") == "policy"
    assert core._singular("batches") == "batch"
    # 3. 嵌套/数组参数名 & clean off 保留 query
    assert core.split_query_params("/api/save?ids[]=1&user[name]=a&filter.status=1") == (
        "/api/save", ["ids[]", "user[name]", "filter.status"]
    )
    cleaned_off, _ = core.clean_paths(["/extend/ajaxApi.php?act=ad_click&id=2"], "off")
    assert cleaned_off == ["/extend/ajaxApi.php?act&id"], f"clean off 异常: {cleaned_off}"
    # 4. 上传包动作感知(下载/删除不误判为上传)
    assert core.is_upload_path("/api/v1/file/upload", ["file"]) is True
    assert core.is_upload_path("/api/v1/file/download", ["file"]) is False
    assert core.is_upload_path("/api/v1/file/delete", ["id", "file_id"]) is False
    # 5. 同分排序: 自身精确(1.0)高于同义(0.78), guid/uuid 不再是 1.0
    _, ch, _ = core.match_params_ex("/api/v1/users/42/delete", MIXED_POOL, 0.6)
    score_map = {p: (s, r) for s, p, r in ch}
    assert score_map["id"][0] == 1.0 and score_map["id"][1] == "exact"
    assert score_map["user_id"][0] == 0.95 and score_map["user_id"][1] == "slot"
    assert score_map["guid"][0] < 0.7 and score_map["uuid"][0] < 0.7
    # 6. 中文词表独立匹配(无英文同名覆盖时准确命中)
    _, zh_ch, _ = core.match_params_ex("/api/login", ["用户名", "密码", "手机号", "验证码", "订单号"], 0.6)
    zh_names = [p for _, p, _ in zh_ch]
    assert set(zh_names) == {"用户名", "密码", "手机号", "验证码"}, f"中文匹配异常: {zh_names}"
    print("[PASS] 词法 / 单复数 / 清洗 / 嵌套参数 / 上传判定 / 分级排序 / 中文匹配 单元测试全部通过")


def run_eval():
    run_unit_tests()
    print(f"\n评测集: {len(EVAL_CASES)} 条路径 × {len(MIXED_POOL)} 个混合参数 (默认阈值 0.6, denoise=True)")
    print("-" * 88)

    total_cases = len(EVAL_CASES)
    passed_cases = 0
    total_must = 0
    hit_must = 0
    total_forbid_hits = 0
    total_selected = 0
    failures = []

    for path, must, forbid in EVAL_CASES:
        _, chosen, _ = core.match_params_ex(path, MIXED_POOL, threshold=0.6, denoise=True)
        names = [p for _, p, _ in chosen]
        name_set = set(names)
        total_selected += len(names)

        missing = [m for m in must if m not in name_set]
        bad = [f for f in forbid if f in name_set]
        total_must += len(must)
        hit_must += len(must) - len(missing)
        total_forbid_hits += len(bad)

        ok = not missing and not bad
        if ok:
            passed_cases += 1
        else:
            failures.append((path, missing, bad, names))

    recall = (hit_must / total_must * 100) if total_must else 100.0
    avg_len = total_selected / total_cases

    print(f"路径全通过 : {passed_cases}/{total_cases}")
    print(f"必含召回率 : {hit_must}/{total_must} ({recall:.2f}%)")
    print(f"禁含误报数 : {total_forbid_hits} (目标: 0)")
    print(f"均路径参数 : {avg_len:.1f} 个")

    if failures:
        print("\n未通过明细:")
        for path, missing, bad, names in failures:
            print(f"  [FAIL] {path}")
            if missing:
                print(f"         漏配: {missing}")
            if bad:
                print(f"         误配: {bad}")
            print(f"         实际({len(names)}): {', '.join(names)}")
        sys.exit(1)

    print(f"\n[ALL PASS] {passed_cases}/{total_cases} 全部路径通过, 必含(含合理同义变体)召回 {recall:.2f}%, 禁含误报 0!")


if __name__ == "__main__":
    run_eval()
