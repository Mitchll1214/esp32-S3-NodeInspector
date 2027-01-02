# 阶段 1 验收：启动 / 停止 / 掉电回 IDLE

> 对应 PRD §9（运行模式）与 §15.5（运行模式验收）。
> 执行环境：板子已烧录并被 PC 访问（同一局域网）。下面每条都给出**期望**，不符即为缺陷。

## 0. 约定

```bash
IP=<设备 IP>          # 串口打印 "station connected, IP ..." 的地址
                      # 未配置 Wi-Fi 时为 192.168.4.1（先连热点 ProxyInspector-XXXX）
```

Windows 用 Git Bash（自带 curl）；PowerShell 可用 `Invoke-RestMethod` 对应改写。

## 1. 上电自检（串口）

期望（数值来自芯片，不是板子名字）：

```
pi_hwinfo: chip: 2 core(s), rev <n>
pi_hwinfo: flash: 16777216 bytes (16 MB)
pi_hwinfo: psram: 8388608 bytes (8 MB), free ..., largest ...
pi_hwinfo: internal heap: free ..., largest block ...
pi_app: device '<name>', config loaded
pi_state: state BOOT -> IDLE (boot done)
pi_web: http server on port 80
```

```bash
curl -s http://$IP/api/state | grep -o '"hardware":{[^}]*}'
```

## 2. 上电后不工作（核心要求）

上电后**不得**采集、解析、检测、复检。串口在启动日志后应保持安静，直到收到 START。

```bash
curl -s http://$IP/api/state | grep -o '"state":"[A-Z]*","armed":[a-z]*'
# 期望："state":"IDLE","armed":false
```

## 3. 设置凭据与后台密码

```bash
curl -s -X POST http://$IP/api/config -H 'Content-Type: application/json' \
  -d '{"admin_pass":"hunter2","wifi_ssid":"MyWifi","wifi_pass":"secret123"}'
# 期望：{"ok":true,"saved":true}
# 串口：pi_wifi: station credentials updated, connecting to 'MyWifi'
#       随后 "station connected, IP ..."（无需重启）

curl -s -c /tmp/pi_cookie.txt -X POST http://$IP/api/login -d '{"password":"hunter2"}'
# 期望：{"ok":true,"session":true} 且响应头 Set-Cookie: pi_sess=...

curl -s -o /dev/null -w '%{http_code}\n' -X POST http://$IP/api/login -d '{"password":"wrong"}'
# 期望：401
```

## 4. 手动启动

```bash
curl -s -b /tmp/pi_cookie.txt -X POST http://$IP/api/control/start
# 期望：{"ok":true,"state":"running"}
curl -s http://$IP/api/state | grep -o '"history":"[^"]*"'
# 期望：history 中含 "IDLE->RUNNING start"
```

## 5. 手动停止

```bash
curl -s -b /tmp/pi_cookie.txt -X POST http://$IP/api/control/stop
# 期望：{"ok":true,"state":"stopping"}
sleep 2
curl -s http://$IP/api/state | grep -o '"state":"[A-Z]*","armed":[a-z]*'
# 期望："state":"STOPPED","armed":false
# 若仍有短连接，先 PAUSING，最迟 PI_STOP_DRAIN_TIMEOUT_MS(30s) 后强制 STOPPED
```

## 6. 断电重启（必须回 IDLE）

1. `start` 确认 RUNNING；
2. **在 RUNNING 状态下拔掉 USB 供电**，等 5 秒，重新上电。

期望：

```
pi_state: state BOOT -> IDLE (boot done)
```

且 `/api/state` 为 `"state":"IDLE","armed":false`，**不恢复**之前的 RUNNING，不自动采集/检测（PRD §9.4）。

## 7. 重复停止不卡死

```bash
curl -s -b /tmp/pi_cookie.txt -X POST http://$IP/api/control/stop
curl -s -b /tmp/pi_cookie.txt -X POST http://$IP/api/control/stop
# 两次都返回 {"ok":true}；第二次被状态机忽略，设备不得停在 PAUSING
```

## 8. 认证与校验

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://$IP/api/control/start
# 期望：401（无会话/无密码头）

curl -s -b /tmp/pi_cookie.txt -X POST http://$IP/api/config \
  -H 'Content-Type: application/json' -d '{"batch_size":10}'
# 期望：400 invalid config: batch_size must be 50..500
```

## 9. 归档

把完整启动日志、第 2/4/5/6 步的 `/api/state` 输出、以及第 6 步结论写入本文件末尾的表格：

| 步骤 | 结果 | 备注 |
|---|---|---|
| 1 硬件自检 | 待实测 | |
| 2 上电 IDLE | 待实测 | |
| 3 凭据 + 登录 | 待实测 | |
| 4 启动 | 待实测 | |
| 5 停止 | 待实测 | |
| 6 断电回 IDLE | 待实测 | |
| 7 重复停止 | 待实测 | |
| 8 认证/校验 | 待实测 | |
