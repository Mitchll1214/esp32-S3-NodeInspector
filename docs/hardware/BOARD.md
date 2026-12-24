# 硬件规格与板级假设（阶段 1 基线）

> 目标板：**ESP32-S3-R8N16**。R8N16 的命名含义：**8MB PSRAM + 16MB Flash**。
> 依据：开发板型号 + ESP-IDF v5.5 硬件抽象。**实际可用容量以板上自检输出为准**，
> 自检值会显示在串口日志与本地 `/api/state` 中，并归档到 `docs/testing/`。

## 1. 芯片

| 项目 | 规格 | 固件中的用法 |
|---|---|---|
| MCU | ESP32-S3（双核 Xtensa LX7，最高 240MHz） | 主频由 IDF 决定 |
| 片内 SRAM | 512KB（部分被 ROM/bootloader 占用） | TLS 缓冲、网络栈、任务栈、多级解析中间层 |
| PSRAM | 8MB Octal SPI | 节点结构体、订阅中间数据、批次缓存 |
| Flash | 16MB 外部 SPI | OTA 双槽 + LittleFS + NVS |
| Wi-Fi | 2.4GHz（802.11 b/g/n） | STA 连路由器；**不支持 5GHz-only 网络** |
| USB | 原生 USB-Serial-JTAG | 烧录和串口日志 |
| 天线 | 板载 PCB 天线或 IPEX（取决于具体批次） | — |

## 2. 分区布局（`firmware/partitions.csv`）

| 分区 | 类型 | 偏移 | 大小 | 用途 |
|---|---|---|---|---|
| `nvs` | data/nvs | 0x9000 | 24KB | Wi-Fi 凭据、后台密码、数据源、协议开关、云端设置、运行配置 |
| `otadata` | data/ota | 0xf000 | 8KB | OTA 选择器（阶段 6） |
| `phy_init` | data/phy | 0x11000 | 4KB | RF 校准 |
| `ota_0` | app/ota_0 | 0x20000 | 3.5MB | 应用槽 0（固件 + 内嵌前端） |
| `ota_1` | app/ota_1 | 0x3a0000 | 3.5MB | 应用槽 1 |
| `storage` | data/littlefs | 0x720000 | ~8.8MB | 节点缓存、同步队列、检测历史、断点 |

## 3. 烧录默认参数

```bash
# 一次
idf.py set-target esp32s3
# 每次
idf.py build
idf.py -p COMx flash monitor     # Windows；Linux 一般是 /dev/ttyACM0 或 /dev/ttyUSB0
```

- 驱动：板子原生 USB 口需要 WinUSB（Zadig）或 ESP32-S3 驱动；若板上有 CH343/CP210x 则另装对应驱动。
- 烧录波特率默认 460800，若失败降到 115200。
- `sdkconfig.defaults` 关键项：`CONFIG_SPIRAM_MODE_OCT=y`（R8 的 8MB PSRAM 是 Octal 模式，Quad 模式会识别不到），`CONFIG_ESPTOOLPY_FLASHSIZE_16MB`，`CONFIG_LWIP_MAX_SOCKETS=16`。

## 4. 首次上电（阶段 1 之后）

1. 上电 → 串口打印 `BOOT` 和硬件自检（Flash/PSRAM/连续堆块）。
2. 设备会以 AP 模式广播热点（SSID 形如 `NodeInspector-XXXX`）；若 `NVS` 已有 Wi-Fi 配置则直接 STA 连接。
3. 连接热点 → 打开 `http://192.168.4.1` → 填写 Wi-Fi 名称/密码/后台密码 → 设备重启进入 STA。
4. 等待 STA 获得 IP（串口或 API 查看），浏览器访问 `http://<设备IP>`。
5. **首次接通后设备处于 IDLE**，不会自动检测任何节点。

## 5. 已知限制

- **5GHz-only Wi-Fi 不可用**（ESP32-S3 只支持 2.4GHz）。
- CSR（PSRAM/Flash 实际值）以自检输出为准。
- 本仓库当前状态：设计文档 + 阶段 1 代码均已提交，但**固件二进制未在 CI/本机构建**（遵循 D9：本机未安装 ESP-IDF 工具链）。
  构建命令与预期输出见 `docs/testing/phase-1-build.md`，用户执行后的日志会被归档到同一目录。
