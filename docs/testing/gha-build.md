# 用 GitHub Actions 构建固件（并烧录到真机）

本仓库已包含 `.github/workflows/firmware.yml`。构建**只手动触发**：在 GitHub
Actions 页面选 `firmware` → Run workflow，CI 在 Linux + ESP-IDF 容器里跑
主机单元测试、构建固件，并发布可直接烧录的镜像。push / PR / 打 tag 都不会
自动触发，避免每次提交都消耗 CI 时间、也避免未经确认就发出固件。

目标板：**ESP32-S3-R8N16**（16 MB flash + 8 MB 八线 PSRAM），ESP-IDF **v5.5.x**。

---

## 1. 触发方式

只有一种：**手动 `workflow_dispatch`**。

在 Actions 页面点击 `firmware` → **Run workflow**，可填两个输入：

| 输入 | 说明 | 默认 |
| --- | --- | --- |
| `idf_version` | ESP-IDF 容器 tag | `v5.5.1` |
| `release_tag` | 填了才创建 GitHub Release（如 `v0.1.0`）；留空只构建并上传 artifact | 空 |

- 只填 `idf_version`：跑主机测试 + 构建，产物作为 workflow artifact 上传。
- 填了 `release_tag`：构建完成后再创建同名 GitHub Release，附带烧录镜像。

发布示例：在 Actions 页面手动触发时把 `release_tag` 填成 `v0.1.0` 即可。

---

## 2. 产物说明

每次构建后，在 Actions → 该次运行 → Artifacts 下载 `firmware-esp32s3-<sha>`，或
在 Release 页面直接下载：

| 文件 | 用途 |
| --- | --- |
| `nodeinspector-factory-16MB.bin` | **首次烧录**：从 0x0 开始的合并镜像，含 bootloader、分区表、ota_data 和应用 |
| `nodeinspector-ota.bin` | **OTA 升级**：只含应用分区 |
| `bootloader.bin` / `partition-table.bin` / `ota_data_initial.bin` / `nodeinspector.bin` | 分片烧录时用 |
| `flasher_args.json` | `esptool.py write_flash @flasher_args.json` 可直接使用 |
| `bootloader.bin` 等 + `build.log` / `size.txt` | 排查构建问题 |

---

## 3. 首次烧录（USB）

Windows / macOS / Linux 都需要 Python + esptool：

```sh
pip install esptool
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 nodeinspector-factory-16MB.bin
```

`<PORT>` 在 Windows 上是 `COM3` 之类，在 macOS 上是 `/dev/cu.usbserial-*`，
在 Linux 上是 `/dev/ttyUSB0`。

进下载模式的两种办法（任选其一）：

1. 按住 **BOOT**，点一下 **RST**，松开 **BOOT**；
2. 直接插 USB，若是原生 USB-Serial/JTAG，`esptool` 可自动复位进下载模式。

烧录完成后按 **RST**，设备启动。

## 4. 之后的升级（重烧）

当前版本固件**没有** Web 后台的 OTA 上传接口（`ni_web.cpp` 里没有 `/api/ota`
路由，也没有 `esp_ota_write` 调用），所以升级仍然走 USB：

```sh
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x0 nodeinspector-factory-16MB.bin
```

重烧 factory 镜像会覆盖 `nvs`（Wi-Fi 凭据、后台密码、数据源、云端设置）和
`storage`（节点表、检测历史、同步队列），即等于恢复出厂。只想换固件、保留
数据的分片烧法：

```sh
esptool.py --chip esp32s3 -p <PORT> -b 460800 \
  write_flash 0x20000 nodeinspector.bin
```

`nodeinspector-ota.bin` 只含应用分区，是为以后接入 `esp_https_ota` 预留的，
现在**不能**直接上传到设备。分区表里预留了两个 3.5 MB 的 OTA 槽
（`ota_0` / `ota_1`），接线后可以做到失败回滚。

---

## 5. 第一次上电

1. 设备广播**开放热点** **NodeInspector-XXXX**（`WIFI_AUTH_OPEN`，无密码）；
2. 连上热点后浏览器打开 `http://192.168.4.1`，配 Wi-Fi 名称/密码与后台密码；
3. 保存后设备立即切到 STA 连接（**无需重启**），热点随即关闭；
4. 在同一网段访问 `http://<设备IP>/` 进入后台（用刚设的后台密码登录）；
5. 在“数据源”里加订阅地址，再点“开始”，设备才开始采集与检测。

---

## 6. 本地复现 CI 的构建

```sh
# 主机单元测试（不需要 ESP-IDF）
CC=gcc sh tools/host_test.sh

# 固件
. $IDF_PATH/export.sh
cd firmware
rm -f sdkconfig sdkconfig.old
idf.py set-target esp32s3
idf.py build
idf.py -p <PORT> flash monitor
```

CI 里的命令与上面完全一致，唯一的差别是：CI 每次都会先删掉 `sdkconfig`，从
`sdkconfig.defaults` 重新生成，避免旧配置掩盖问题。

---

## 7. 排错

| 现象 | 处理 |
| --- | --- |
| `host tests` 失败 | 纯 C 核心的回归，先本地 `CC=gcc sh tools/host_test.sh` 复现 |
| `set-target` 报错找不到 IDF | 容器镜像 tag 与 `IDF_VERSION` 不匹配，改 `workflow_dispatch` 的 `idf_version` |
| 管理器组件下载失败 | 缓存键含 `idf_component.yml`，重试一次；`joltwallet/littlefs` 版本已固定 |
| 烧录后反复重启 | 多半是 PSRAM 配置：必须用 R8N16 板（八线 PSRAM），串口日志会打印 `SPIRAM` 初始化失败 |
| 设备连不上 Wi-Fi | 串口日志看 `ni_wifi` 的失败原因；热点不会关闭，可重新进 192.168.4.1 重新配网 |
