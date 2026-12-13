# xzh 参数生成器

API 路径 × 参数 **语义匹配** 的 fuzz payload 生成器。给一批路径和参数池,自动按语义把可能匹配的参数挂到对应路径,并生成 4 种 payload 变体;上传类接口还会自动生成 Burp multipart 上传包。

**纯本地运行,零第三方依赖(仅 Python 标准库),默认不出网。**

> ⚠️ 本工具仅供**授权的安全测试**使用,请勿用于未授权目标。

## 特性

- **语义匹配引擎**:camelCase/snake_case 归一化、参数同义组(pwd≈password、mobile≈phone…)、60+ 类路径亲和表(login/register/order/pay/upload…)+ 别名(product→goods、signin→login),分层打分 + 模糊匹配
- **中文/拼音离线词典**:用户名→username、yanzhengma→code,不需要任何翻译 API;可选本地 argos-translate 兜底
- **脏数据自动清洗**:从页面/JS 里捞出来的原始数据直接粘进来 —— 自动提取 URL/相对路径中的真路径,滤掉 `.js/.css/.vue/.png` 等静态资源和 Content-Type、纯数字等无效行;路径自带 `?a=1&b=2` 的参数自动并入
- **4 种 payload 变体**:`a=1&b=1`(GET 有值)、`a=&b=`(GET 空参)、`{"a":1}`(JSON 有值)、`{"a":""}`(JSON 空参)
- **Burp 上传包**:路径语义命中上传类(upload/import/image/avatar/file…)时,自动生成可直接粘贴到 Repeater 的 `multipart/form-data` 报文(Content-Length 精确计算)
- **WebUI 可视化**:暗色主题本地网页,评分徽章/过滤明细/一键复制,快捷键 `Ctrl+Enter` 生成

## 启动

```bash
# 一键启停(推荐; macOS 可直接双击「一键启停.command」)
./xzh.sh                # 无参数 = 切换: 未运行→启动, 运行中→关闭
./xzh.sh start|stop|restart|status|log
XZH_PORT=9000 ./xzh.sh start    # 自定义端口/地址: XZH_HOST=0.0.0.0

# 或直接运行
python3 webui.py                 # 默认 http://127.0.0.1:8899 并自动打开浏览器
python3 webui.py --port 9000
python3 webui.py --host 0.0.0.0  # 允许局域网访问(默认仅本机)

# 命令行
python3 apifuzz.py --paths paths.txt --params-file params.txt
python3 apifuzz.py /api/login /api/user/register -p "username,password,pwd,phone"
python3 apifuzz.py --paths raw_dump.txt --burp          # 脏数据清洗 + 上传包
```

需要 Python 3.8+,无需安装任何依赖。

## 输入格式

| 方式 | 说明 |
|---|---|
| `--paths` 文件 / 文本框 | 每行一条路径(支持完整 URL、相对路径、脏数据) |
| `--params-file` / `-p` / 参数池文本框 | 参数池,逗号/空格/换行分隔,支持中文 |
| `路径,参数1,参数2` | 该路径**强制指定**参数,跳过语义匹配 |

示例见 [`examples/`](examples/)。

## 匹配打分

| 得分 | 含义 |
|---|---|
| 1.0 | 参数(或同义词)命中路径亲和表;路径自带的 query 参数 |
| 0.8 | 参数 token 与路径 token 重合(如 `user_id` ↔ `/api/user/123`) |
| 0.85/0.6 | 全名模糊匹配(≥0.85 / ≥0.78) |
| 0.7 | 参数 token 命中亲和表(泛化 token 除外) |
| 0.65/0.45 | 通用参数(page/status/token…):列表类路径 / 其他路径 |
| 0 | 兜底参数(`--fallback N`,**默认 0 关闭**;关闭时无匹配路径直接跳过) |

阈值 `--threshold`(默认 0.6)越低参数越多;`--verbose` 查看打分明细。

## 主要选项

```text
--threshold 0.6      匹配阈值          --top 0          每路径参数上限(0=不限)
--value 1            payload 值        --json-str       JSON 值强制字符串
--clean loose        清洗模式(loose/strict/off)         --generic       追加通用参数
--fallback 0         无匹配兜底数(默认关闭)              --base-url URL   GET 变体补全完整 URL
--burp               上传路径生成 Burp 上传包             --upload-file   上传包文件名
--engine builtin     中文翻译兜底(builtin/argos, 均为本地推理)
--oneline            单行输出: 路径<TAB>变体1/变体2/变体3/变体4
```

## 文件

```
apifuzz.py   匹配核心 + CLI
webui.py     WebUI 后端(http.server, 仅标准库)
webui.html   WebUI 前端(单文件, 无外部资源)
examples/    示例词表
```

## License

MIT
