#!/usr/bin/env bash
# xzh 参数生成器 — 一键启动/关闭
# 用法:
#   ./xzh.sh            无参数 = 一键切换(未运行→启动, 运行中→关闭)
#   ./xzh.sh start      启动(后台运行, 自动开浏览器)
#   ./xzh.sh stop       关闭
#   ./xzh.sh restart    重启
#   ./xzh.sh status     查看状态
#   ./xzh.sh log        实时日志
# 自定义: XZH_PORT=9000 ./xzh.sh start   /   XZH_NOOPEN=1 ./xzh.sh start
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
PID_FILE="$DIR/.webui.pid"
LOG_FILE="$DIR/.webui.log"
PORT="${XZH_PORT:-8899}"
HOST="${XZH_HOST:-127.0.0.1}"
[ "$HOST" = "0.0.0.0" ] && DISPLAY_HOST=127.0.0.1 || DISPLAY_HOST=$HOST
URL="http://$DISPLAY_HOST:$PORT/"

is_running() { [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; }

port_pids() { lsof -ti "tcp:$PORT" 2>/dev/null | tr '\n' ' '; }

start() {
  if is_running; then
    echo "✓ 已在运行: $URL  (PID $(cat "$PID_FILE"))"
    return 0
  fi
  if [ -n "$(port_pids)" ]; then
    echo "✗ 端口 $PORT 被占用 (PID $(port_pids)), 先执行 ./xzh.sh stop 或: XZH_PORT=其他端口 ./xzh.sh start"
    return 1
  fi
  : > "$LOG_FILE"
  nohup python3 "$DIR/webui.py" --host "$HOST" --port "$PORT" --no-browser >> "$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  for _ in $(seq 1 20); do
    if curl -s -o /dev/null --max-time 1 "$URL"; then
      echo "✓ 已启动: $URL  (PID $(cat "$PID_FILE"), 日志 $LOG_FILE)"
      [ "${XZH_NOOPEN:-0}" = "1" ] || open "$URL" 2>/dev/null
      return 0
    fi
    sleep 0.3
  done
  echo "✗ 启动失败, 查看日志: tail -40 $LOG_FILE"
  return 1
}

stop() {
  if is_running; then
    PID=$(cat "$PID_FILE")
    kill "$PID" 2>/dev/null
    for _ in $(seq 1 10); do is_running || break; sleep 0.2; done
    is_running && kill -9 "$PID" 2>/dev/null
    rm -f "$PID_FILE"
    echo "✓ 已关闭 (PID $PID)"
  else
    rm -f "$PID_FILE"
    if [ -n "$(port_pids)" ]; then
      kill $(port_pids) 2>/dev/null
      echo "✓ 已关闭 (按端口清理: $(port_pids))"
    else
      echo "未在运行"
    fi
  fi
}

status() {
  if is_running; then
    echo "运行中: PID $(cat "$PID_FILE") · $URL · 日志 $LOG_FILE"
  elif [ -n "$(port_pids)" ]; then
    echo "端口 $PORT 有进程 (PID $(port_pids)) 但非本脚本启动, 可用 ./xzh.sh stop 清理"
  else
    echo "未运行 (启动: ./xzh.sh start)"
  fi
}

toggle() {
  if is_running || [ -n "$(port_pids)" ]; then stop; else start; fi
}

case "${1:-toggle}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  log) [ -f "$LOG_FILE" ] && tail -n 40 -f "$LOG_FILE" || echo "暂无日志" ;;
  toggle|help|-h|--help) toggle; echo; echo "子命令: start | stop | restart | status | log | toggle(默认)" ;;
  *) echo "未知命令: $1"; echo "用法: ./xzh.sh [start|stop|restart|status|log]"; exit 1 ;;
esac
