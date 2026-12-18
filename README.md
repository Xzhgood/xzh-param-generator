# xzh 参数生成器

API 路径 × 参数 **语义匹配** 的 fuzz payload 生成器。给一批路径和参数池,自动按语义把可能匹配的参数挂到对应路径,并生成 4 种 payload 变体;上传类接口还会自动生成 Burp multipart 上传包。

**纯本地运行,零第三方依赖(仅 Python 标准库),默认不出网。**

> ⚠️ 本工具仅供**授权的安全测试**使用,请勿用于未授权目标。

![WebUI 界面预览](docs/webui.png)

## 特性

- **动作 × 资源三层语义模型**:结构化解析路径(区分版本/模块前缀、领域实体、末段动作、路径 ID 与 PHP `?act=` 路由参数),按动作槽位精确绑定资源字段(如 `/order/cancel` 只取订单号/原因、`/captcha/check` 不混入登录密码、`/users/42/delete` 只取 ID 族)
- **复合词防骑乘 & 全同义保留**:保留合理同义变体(`phone/mobile/tel`、`password/passwd/pwd`、`page_size/pageSize` 全部召回),同时拦截单字母泄漏、复合词单 token 跨界骑乘(`fontSize / gridRowEnd / state_user`)与常见短词模糊误撞
- **前端噪声词过滤**:自动滤除参数池中混杂的 ECharts/CSS/jQuery 渲染属性(`--no-denoise` 可关闭)
- **中文/拼音离线词典**:用户名→username、yanzhengma→code,不需要任何翻译 API;可选本地 argos-translate 兜底
- **脏数据自动清洗**:从页面/JS 里捞出来的原始数据直接粘进来 —— 自动提取 URL/相对路径中的真路径,滤掉 `.js/.css/.vue/.png` 等静态资源和 Content-Type、纯数字等无效行;路径自带 `?a=1&b=2` 及 `ids[]`、`user[name]`、`filter.status` 参数自动并入
- **4 种 payload 变体**:`a=1&b=1`(GET 有值)、`a=&b=`(GET 空参)、`{"a":1}`(JSON 有值)、`{"a":""}`(JSON 空参)
- **Burp 上传包**:路径语义命中上传类(upload/import/image/avatar/file…)时,自动生成可直接粘贴到 Repeater 的 `multipart/form-data` 报文(Content-Length 精确计算;自动排除 download/delete/list 等非上传动作)
- **WebUI 可视化**:暗色主题本地网页,评分徽章(带匹配来源提示)/过滤明细/一键复制,快捷键 `Ctrl+Enter` 生成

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
| 1.0 | 参数**自身**精确命中动作/资源亲和表;路径自带的 query 参数 |
| 0.95 | 实体主键槽位实例化命中(如 `/order/cancel` → `order_id / order_no`) |
| 0.85 | 单词级拼写模糊匹配(如 `usrname↔username`、`passwrd↔password`) |
| 0.8 | 参数 token 与路径业务 token 重合(排除动作回声词与泛化 token) |
| 0.78 | **同义组推断**(`pwd↔password`、`mobile↔phone`、`pageNum↔page`、`orderBy↔sort`,全部保留不裁切) |
| 0.7 | 词根亲和命中(复合词须通过修饰语相关性检查,拦截跨界骑乘) |
| 0.65 / 0.45 | 通用参数:列表类路径仅**过滤类子集**(page/keyword/status/type…)给 0.65,其余(token/sign/timestamp/name/id…)一律 0.45 仅兜底 |
| 0.62 / 0.6 | 数字段/`{id}` 模板路径上的 `uuid/guid` 或前缀相关的 `*_id`(`user_id`↔`/users/42`) |
| 0.55 | 仅泛化 token 重合 / 较弱模糊 —— 低于默认阈值,调低阈值时参与排序 |
| 0 | 兜底参数(`--fallback N`,**默认 0 关闭**;关闭时无匹配路径直接跳过) |

阈值 `--threshold`(默认 0.6)越低参数越多;`--verbose` 查看打分明细。token 等全局鉴权参数默认只挂在鉴权类路径,需要全局挂载用 `--generic`。

## 主要选项

```text
--threshold 0.6      匹配阈值          --top 0          每路径参数上限(0=不限)
--value 1            payload 值        --json-str       JSON 值强制字符串
--clean loose        清洗模式(loose/strict/off)         --generic       追加通用参数
--fallback 0         无匹配兜底数(默认关闭)              --base-url URL   GET 变体补全完整 URL
--burp               上传路径生成 Burp 上传包             --upload-file   上传包文件名
--engine builtin     中文翻译兜底(builtin/argos, 均为本地推理)
--no-denoise         关闭前端 UI/CSS/jQuery 噪声词过滤(默认开启)
--oneline            单行输出: 路径<TAB>变体1/变体2/变体3/变体4
```

## 匹配评测

```bash
python3 tests/eval_matching.py    # 50+ 路径 × 含噪声大词表的量化回归测试
```

## 文件

```
apifuzz.py              匹配核心 + CLI
webui.py                WebUI 后端(http.server, 仅标准库)
webui.html              WebUI 前端(单文件, 无外部资源)
tests/eval_matching.py  48 路径 × 190 混合参数量化回归评测集
docs/webui.png          WebUI 界面预览图
examples/               示例词表
```

## License

MIT
