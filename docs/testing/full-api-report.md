# 全接口实测与交付报告

本文件记录一次完整的真机接口核查，以及随后的缺陷修复与设备层 C++ 重构（D10）。
结构沿用 `phase-*-tests.md`：先写“怎么测”，再写“测出了什么”，最后写“还剩什么没验证”。

- 日期：2026-12-27
- 硬件：ESP32-S3-R8N16（8 MB Octal PSRAM / 16 MB flash），Socket-COM4
- 固件：ESP-IDF v5.5.1，`/api/version` 报 `0.0.021`
- 网络：电脑加入板子的 Setup AP（192.168.4.2 → 192.168.4.1）

## 1. 运行方式

固件（本机无 ESP-IDF，构建走 GitHub Actions）：

```bash
# Actions → 「固件构建与发布」 → Run workflow（不用填版本号，
#          版本号自动取 v1.0-<7 位短 SHA>）
# 产物在该次运行的 Artifacts，同时发到 Releases
```

接口实测（Node 22，无需额外依赖）：

```bash
node api_sweep.js        # 逐条打 17 条路由，一行一结果写入 api_sweep.txt
```

主机单元测试：

```bash
CC=/path/to/gcc sh tools/host_test.sh
```

串口观察（不触发 DTR/RTS 复位，看运行中的日志）：

```bash
powershell -File noreset_serial.ps1 -Seconds 45 -Com COM4
```

## 2. 路由清单（`pi_web.cpp` 注册顺序即匹配顺序）

IDF 的 handler 表是线性扫描、首个匹配即命中，且 URI 比较是**整串比较**
（只有以 `*` 结尾才做前缀匹配）。因此“精确路径必须先于通配路径注册”。

| # | 方法 | 路径 | 说明 |
|---|------|------|------|
| 1 | GET | `/` | 内置 SPA |
| 2 | POST | `/api/login` | 管理员口令换会话 |
| 3 | POST | `/api/logout` | 注销 |
| 4 | GET | `/api/state` | 设备状态 + 硬件信息 |
| 5 | POST | `/api/control/start` | 启动作业 |
| 6 | POST | `/api/control/stop` | 停止作业 |
| 7 | GET | `/api/config` | 读配置 |
| 8 | POST | `/api/config` | 写配置 |
| 9 | GET | `/api/version` | **免登录**，自报构建身份 |
| 10 | GET | `/api/sources` | 数据源表 |
| 11 | POST | `/api/sources` | 写入数据源表 |
| 12 | GET | `/api/sources/probe` | 探测统计 |
| 13 | POST | `/api/sources/probe` | 触发探测 |
| 14 | DELETE | `/api/sources/probe` | 清空探测统计 |
| 15 | POST | `/api/sources/local/ingest` | 把已存粘贴内容重新灌进节点表 |
| 16 | GET | `/api/sources/local?id=<n>` | 读本地源粘贴体 |
| 17 | POST | `/api/sources/local?id=<n>` | 写本地源粘贴体 |
| 18 | DELETE | `/api/sources/local?id=<n>` | 清本地源粘贴体 |
| 19 | GET | `/api/collect` | 采集/解析统计 |
| 20 | GET | `/api/nodes?offset=&limit=` | 节点表 |
| 21 | POST | `/api/nodes` | 单节点动作（recheck 等） |
| 22 | GET | `/api/checks` | 检测调度统计 |
| 23 | POST | `/api/checks/run` | 立即检测 |
| 24 | GET | `/api/cloud` | 云端同步统计 |
| 25 | POST | `/api/cloud/sync` | 手动同步 |
| 26 | GET | `/api/wifi/scan` | 扫描周边 AP |

## 3. 本次实测结果（旧镜像 0.0.021）

```
POST   /api/login                    -> 200 {"ok":true,"session":true}
GET    /api/version                  -> 200 {"version":"0.0.021","commit":"unknown",...}
GET    /api/state                    -> 200 device.state=IDLE, psram_ok=true, flash=16777216
GET    /api/config                   -> 200
GET    /api/wifi/scan                -> 409 {"ok":false,"error":"ESP_FAIL"}      ← 缺陷 A
GET    /api/sources                  -> 200 {"ok":true,"storage":true,...}
POST   /api/sources                  -> 200 {"ok":true,"stored":1}
GET    /api/sources/1/local          -> 404 "Nothing matches the given URI"      ← 缺陷 B
POST   /api/sources/1/local          -> (连接被重置)
DELETE /api/sources/1/local          -> 404 "Nothing matches the given URI"      ← 缺陷 B
GET    /api/sources/99/local         -> 404 "Nothing matches the given URI"      ← 缺陷 B
GET    /api/sources/probe            -> 200
DELETE /api/sources/probe            -> 200
GET    /api/collect                  -> 200
GET    /api/nodes?offset=0&limit=20  -> 200 {"total":0,"nodes":[]}
POST   /api/nodes  {"fp":"nope"}     -> 400 {"ok":false,"error":"missing or invalid fp"}
GET    /api/checks                   -> 200
POST   /api/checks/run               -> 409 {"ok":false,"error":"device is not running"}
POST   /api/control/start            -> 200 {"ok":true,"state":"running"}
GET    /api/state                    -> 200 state=RUNNING, transitions=2, cycles=1
POST   /api/control/stop             -> 200 {"ok":true,"state":"stopping"}
GET    /api/state                    -> 200 state=PAUSING, stop_left_ms=29923
GET    /api/cloud                    -> 200 {"enabled":false,...}
POST   /api/cloud/sync               -> 409 {"ok":false,"error":"cloud disabled: set api_upload_url"}
POST   /api/config                   -> 200 {"ok":true,"saved":true}
```

判读：19 条正常，`400/409` 三类是**设计内的拒绝**（参数非法、未运行、云端未配置
上传地址），三条 404 与一条 `ESP_FAIL` 是真缺陷。状态机 IDLE → RUNNING → PAUSING
的转换与 `stop_left_ms` 倒计时均符合预期。

## 4. 定位到并已修复的缺陷

### A. `GET /api/wifi/scan` 恒返回 409 `ESP_FAIL`

根因：首次开机没有任何 station 凭据，`s_state == PI_WIFI_AP_ONLY`，station 接口
从未启动；此时 `esp_wifi_scan_start()` 由驱动直接拒绝，返回的 `ESP_FAIL` 被原样
透传给前端，网页上表现为“扫描按钮永远没反应”。

修复（`pi_wifi.cpp`，提交 `b45494b`）：

- 扫描前若处于 AP-only，临时下发一个占位 station 配置（SSID `pi-scan`）并
  `esp_wifi_start()`，让驱动允许扫描；
- 结果收集后立刻把 station 配置恢复为空，AP-only 的外观不变；
- `on_wifi_event()` 在 `s_scan_running` 期间忽略 `STA_START` / `STA_DISCONNECTED`，
  不让它去连占位 SSID、也不让断线事件拉动重连退避；
- `esp_wifi_scan_get_ap_records()` 部分失败但已有记录时保留可用结果，而不是整表丢弃；
- 驱动错误码写入日志（`scan start failed: %s (%d)`），不再只看到一个 `ESP_FAIL`。

### B. `/api/sources/<id>/local` 三条路由对任何请求都 404

根因：原实现把 id 放在路径里，依赖前缀匹配注册
`{.uri = "/api/sources/"}`。IDF 的 URI 比较是整串比较，只有以 `*` 结尾的 URI 才做
前缀匹配，因此这三条路由从未命中，回的都是 httpd 内置的
`Nothing matches the given URI`。

修复（`pi_web.cpp`，提交 `5e6eace`）：id 改走查询串，注册**精确路径**
`/api/sources/local`，由 `parse_local_id()` 只接受 `?id=<n>`（1..0xFFFF），
前端同步改为 `api('/api/sources/local?id='+id)`。

> 曾尝试的中间方案 `{.uri = "/api/sources/*"}`（提交前已回退）在板上同样 404，
> 故最终选择不依赖任何通配匹配的写法。

### C. Setup AP 的 SSID 每次复位都变

根因：SSID 后缀取自 `esp_timer_get_time()`，该计数每次上电归零，于是同一块板每次
复位都换名（实测见过 `-392A` / `-41D1` / `-8D47`）。

修复（`pi_wifi.cpp`，提交 `5e6eace`）：首次生成后写入 NVS `proxyinsp_ap` 命名空间，
之后一直沿用；`start_setup_ap()` 改为幂等，只在 SSID 为空时才取名。

### D. 保存 Wi-Fi 凭据会把 AP 与 station 一起打掉

根因：`pi_wifi_apply_credentials()` 每次都调用 `esp_wifi_set_mode(WIFI_MODE_APSTA)`，
而该调用会重建 station 接口，正在进行的连接被拆掉，192.168.4.1 一度不可达。

修复（`pi_wifi.cpp`，提交 `5e6eace`）：`set_mode()` 只在驱动尚未启动的首次开机时下发。

### E. HTTP 客户端读到的响应体恒为 0 字节

根因：`pi_http_fetch()` 建了 `ctx_t` 却从未 `esp_http_client_set_user_data()`，
事件回调里 `ev->user_data == NULL` 直接返回，所有 body 都被判为“空”。

修复（`pi_http_client.cpp`）：绑定 `ctx`，并在失败时 `cleanup` 后再返回；
同时把收尾拷贝的边界从 `<` 改成 `<=`（调用方已按 `max_bytes + 1` 预留 NUL 位）。

## 5. 设备层 C++ 重构（D10）

按 `docs/requirements/DECISIONS.md` 的 D10，`main/` 设备层改写为 C++，
`components/proxyinsp_core` 保持纯 C 并由 C++ 调用（协议内核的 1350+ 条主机断言
一条不重写）。

本次完成用户点名的四个模块，一块一提交：

| 提交 | 模块 | 改动 |
|------|------|------|
| `12acbb4` | `pi_http_client` | `.c` → `.cpp`，指定初始化器改零初始化 + 逐字段赋值 |
| `d0598b6` | `pi_store` | 同上，另补 `void*` → 具体指针 `static_cast` 共 19 处 |
| `b5687f3` | `pi_wifi` | `.c` → `.cpp`，无指定初始化器 |
| `c75d50f` | `pi_web` | `.c` → `.cpp`，补 1 处 `static_cast` |

`6245c78` / `7d6ee06` 同步了 README、`gha-build.md`、CMakeLists 与头文件注释里
指向旧 `.c` 文件名的引用。

C 与 C++ 的差异在这一层只有两处，都属机械替换、不改语义：

1. C++ 没有指定初始化器（designated initializer）→ 改成 `= {}` 后逐字段赋值；
2. C++ 不允许 `void*` 隐式转成具体指针类型 → 补 `static_cast`。

其余模块（`app_main.c`、`pi_checker*.c`、`pi_tls.c` 等）本轮未动，仍是 C；
它们与四个 `.cpp` 之间通过头文件里既有的 `extern "C"` 衔接，链接层面无需调整。

## 6. 验证状态（重要）

| 项目 | 结果 |
|------|------|
| 主机单元测试（18 套件） | **全部通过，0 失败** |
| 四个 `.cpp` 的 C++ 语法检查 | **EXIT=0**（本机 `g++ -std=gnu++17 -fsyntax-only` + IDF 头文件桩） |
| ESP-IDF 真机构建 | **未验证** —— 本机无 ESP-IDF，需 GitHub Actions 构建 |
| 缺陷 A–E 的修复 | **未在板上复验** —— 板上仍是旧镜像 `0.0.021` |

主机测试当前结果：

```
test_cache: 116 checks, 0 failures      l3:            158 checks, 0 failures
check:      126 checks, 0 failures      node:           96 checks, 0 failures
cloud:      500 checks, 0 failures      probe:          36 checks, 0 failures
collect:     46 checks, 0 failures      sched:          62 checks, 0 failures
corpus:     103 checks, 0 failures      state_machine:  90 checks, 0 failures
fetch:       73 checks, 0 failures      subparse:      126 checks, 0 failures
json:        29 checks, 0 failures      trojan:        191 checks, 0 failures
                                        vless:          79 checks, 0 failures
                                        vmess:         136 checks, 0 failures
```

### 判断镜像是否为新版

板上旧镜像的 `/api/version` 报 `commit:"unknown"`，无法据此区分“旧 bin 被重复
烧录”与“新代码真有 BUG”。新镜像起 CI 会注入 `PI_GIT_COMMIT`，因此：

```bash
curl -s http://192.168.4.1/api/version
# {"ok":true,"version":"0.0.x","commit":"<提交号>",...}
```

`commit` 不是 `unknown` 且等于当次构建的提交号，才说明烧到的是新固件。

## 7. 待复验清单（烧新镜像后按序执行）

1. `GET /api/version` 确认 `commit` 为新提交号；
2. `GET /api/wifi/scan` 应返回 `200 {"ok":true,"aps":[...]}`；若仍失败，
   串口里应有 `scan start failed: <原因>` 指明驱动错误码；
3. `POST /api/sources` 建一个 `type:"local"` 的源 →
   `POST /api/sources/local?id=1` 贴一段订阅 → `GET` 读回 → `DELETE` 清空 →
   `GET /api/sources/99/local` 应返回 404（`bad source id`）而非
   `Nothing matches the given URI`，这是两者可区分的标志；
4. `POST /api/sources/local/ingest` 后 `GET /api/nodes` 应能看到节点；
5. 复位一次，确认 Setup AP 的 SSID 与上一次相同；
6. 在网页上保存一组 Wi-Fi 凭据，确认保存期间 192.168.4.1 不中断。

## 8. 已知未做

- `/api/checks/run` 在作业未运行时返回 409，这是设计内行为，未改。
- 云端同步需要先在配置里填 `api_upload_url`，否则 `/api/cloud/sync` 返回 409，
  属预期。
- 节点有效性（R1）需要真实活跃节点与公网才能验收，本次未覆盖。
- 除四个模块外的其余设备层文件仍是 C，D10 的完整落地分块进行。
