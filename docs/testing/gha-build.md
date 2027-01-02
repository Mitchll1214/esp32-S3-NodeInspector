# 用 GitHub Actions 构建固件（并烧录到真机）

本仓库已包含 `.github/workflows/firmware.yml`。构建**只手动触发**：在 GitHub
Actions 页面选 `firmware` → Run workflow，CI 在 Linux + ESP-IDF 容器里跑
主机单元测试、构建固件，并发布可直接烧录的镜像。push / PR / 打 tag 都不会
自动触发，避免每次提交都消耗 CI 时间、也避免未经确认就发出固件。

目标板：**ESP32-S3-R8N16**（16 MB flash + 8 MB 八线 PSRAM），ESP-IDF **v5.5.x**。

---

## 1. 触发方式

只有一种：**手动 `workflow_dispatch`**，**不需要填版本号**。

在 Actions 页面点击 `firmware` → **Run workflow**，只有一个可选输入：

| 输入 | 说明 | 默认 |
| --- | --- | --- |
| `idf_version` | ESP-IDF 容器 tag，留空用默认值 | `v5.5.1` |

版本号全自动生成：**`v1.0-<提交短 SHA（7 位）>`**，例如 `v1.0-0754e1c`。它同时是

- GitHub Release 的 tag 和标题；
- 写进固件的 `PROJECT_VER`（真机 `/api/version` 与 Web 后台的 `fw.version` 直接可见）；
- 启动日志首行的提交号（`PI_GIT_COMMIT`），与版本号里的 SHA 一致。

同一个提交重复构建：**覆盖**同名 tag 与 Release，附件替换成最新那次的产物；
不同提交各留一个 Release，历史全部保留。

push / PR / 打 tag 都不会自动触发，避免每次提交都消耗 CI 时间、也避免未经确认就发出固件。

---

## 2. 产物说明

每次构建只产出三样东西，都在 Actions → 该次运行 → Artifacts
（`固件-esp32s3-v1.0-<sha>`）以及 Release 里：

| 文件 | 用途 |
| --- | --- |
| `esp32-s3-proxy-inspector-factory-16MB.bin` | **整片烧录（USB）**：从 0x0 起、按 16 MB 填满的合并镜像，含 bootloader、分区表和应用 |
| `esp32-s3-proxy-inspector.elf` / `esp32-s3-proxy-inspector.map` | 串口崩溃 backtrace 的地址反解，必须与镜像同一次构建 |
| `build-info.txt` | 版本号、提交、IDF 版本、构建序号对照 |

不再产出分片 `bootloader.bin` 等单体 bin 与 `flasher_args.json`：
内容已被 factory 镜像全部包含，单独下载没有额外用处。

---

## 3. 首次烧录（USB）

Windows / macOS / Linux 都需要 Python + esptool：

```sh
pip install esptool
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 esp32-s3-proxy-inspector-factory-16MB.bin
```

`<PORT>` 在 Windows 上是 `COM3` 之类，在 macOS 上是 `/dev/cu.usbserial-*`，
在 Linux 上是 `/dev/ttyUSB0`。

进下载模式的两种办法（任选其一）：

1. 按住 **BOOT**，点一下 **RST**，松开 **BOOT**；
2. 直接插 USB，若是原生 USB-Serial/JTAG，`esptool` 可自动复位进下载模式。

烧录完成后按 **RST**，设备启动。

## 4. 之后的升级（重烧）

本固件**不支持 OTA**：分区表里只有一个 `factory` 应用槽，没有 `otadata` /
`ota_0` / `ota_1`，升级一律用 USB 重烧整片镜像：

```sh
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 esp32-s3-proxy-inspector-factory-16MB.bin
```

> 注意：整片烧录会覆盖 `nvs`（Wi-Fi 凭据、后台密码、数据源、云端设置）和
> `storage`（代理表、检测历史、同步队列），即等于恢复出厂。

---

## 5. 第一次上电

1. 设备广播**开放热点** **ProxyInspector-XXXX**（`WIFI_AUTH_OPEN`，无密码）；
2. 连上热点后浏览器打开 `http://192.168.4.1`，配 Wi-Fi 名称/密码与后台密码；
3. 保存后设备立即切到 STA 连接（**无需重启**），热点随即关闭；
4. 在同一网段访问 `http://<设备IP>/` 进入后台（用刚设的后台密码登录）；
5. 在“数据源”里加订阅地址，再点“开始”，设备才开始采集与检测。

---

## 6. 本地复现 CI 的构建

```sh
# 主机单元测试（不需要 ESP-IDF）
CC=gcc sh tools/host_test.sh          # C 核心
(cd rust && cargo test)               # Rust 核心，共用同一份语料期望

# Rust 核心静态库（固件链接的就是它）
# 归档按目标架构编译，不能跨板共用；仓库里提交的是 CI 构建出的那一份。
# 改过 rust/proxyinsp-core 之后必须重新生成，否则固件链接的是旧代码。
sh tools/build_rust_lib.sh            # 需要 esp-rs（espup install -t esp32s3）
# 同时会重新生成 include/proxyinsp/ffi.h；只改导出时也可以单独跑：
node tools/gen_ffi_header.mjs

# 固件
. $IDF_PATH/export.sh
cd firmware
rm -f sdkconfig sdkconfig.old
idf.py set-target esp32s3
# 版本号与 CI 规则相同：v1.0-<7 位短 SHA>。不传 PROJECT_VER 时固件会落到默认值 "1"。
export PI_GIT_COMMIT="$(git rev-parse --short=7 HEAD)"
idf.py -DPROJECT_VER="v1.0-$PI_GIT_COMMIT" build
idf.py -p <PORT> flash monitor
```

CI 里的命令与上面完全一致，唯一的差别是：CI 每次都会先删掉 `sdkconfig`，从
`sdkconfig.defaults` 重新生成，避免旧配置掩盖问题。

---

## 7. 排错

| 现象 | 处理 |
| --- | --- |
| `host tests` 失败 | 核心逻辑的回归：C 版先本地 `CC=gcc sh tools/host_test.sh` 复现，Rust 版 `cd rust && cargo test` |
| `set-target` 报错找不到 IDF | 容器镜像 tag 与 `idf_version` 输入不匹配（`env.IDF_VER`），改 `workflow_dispatch` 的 `idf_version` |
| 同一提交重跑后 Release 附件是旧的 | 看该次运行里 `创建 / 覆盖 Release` 步骤是否成功；同 tag 的发布会串行（`concurrency`），等前一次结束再重试 |
| 管理器组件下载失败 | 缓存键含 `idf_component.yml`，重试一次；`joltwallet/littlefs` 版本已固定 |
| 烧录后反复重启 | 多半是 PSRAM 配置：必须用 R8N16 板（八线 PSRAM），串口日志会打印 `SPIRAM` 初始化失败 |
| 设备连不上 Wi-Fi | 串口日志看 `pi_wifi` 的失败原因；热点不会关闭，可重新进 192.168.4.1 重新配网 |
