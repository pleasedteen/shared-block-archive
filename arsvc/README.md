# arsvc — 归档卷在线读取服务

运维人员在归档卷还在传入（甚至传输暂停）时，就能按文件名查询状态并下载已经完整的文件。
接收、解析、查询、下载全部在**同一个 C++ 进程**内完成，峰值常驻内存不随卷大小增长。

```
 发送方（不可回读、任意字节分批）         arsvcd (单进程)                 运维人员
 ───────────────────────────────►  ┌────────────────────────┐  ◄── HTTP 查询 / 下载
  MANIFEST → BLOCK... → END         │ 增量解析 → 落盘 → 校验  │
                                    │ 内存中只有清单和索引     │
                                    └────────────────────────┘
```

---

## 1. 归档格式 `ARX1`

一个卷是一条字节流；发送方可以在**任意字节处**切开，分成任意多批送达。服务对每个批次
做增量解析，解析状态跨批次保留。

### 1.1 记录（所有整数小端）

```
magic "ARX1" | type u8 | payload_len u32 | payload[payload_len] | crc32 u32
```

`crc32` 为 `type|payload_len|payload` 的 CRC-32（IEEE）。`payload_len` 是**实际发送**
的载荷长度，这是"外层边界完整"的定义依据。

| type | 含义 | payload |
|------|------|---------|
| `M` | 文件清单，整卷仅一条，**先于所有数据块** | UTF-8 JSON |
| `B` | 数据块 | `id u32 \| inner_len u64 \| sha256[32] \| data[...]` |
| `E` | 卷正常结束 | `total_data_bytes u64 \| block_records u32` |
| `P` | 填充，内容忽略 | 任意字节 |

* `payload_len = 44 + 实际 data 字节数`。
* `inner_len` 是块**声明**的完整长度。当 `实际 data < inner_len`（而记录本身
  `payload_len`/CRC 都正确）时，这块就是"**外层边界完整、块内正文提前结束**"的坏块。
* `P` 记录让发送方能把一批补齐到任意目标大小，不影响解析。
* 卷的"结束"只认 `E` 记录。批次在记录边界上 EOF 视为**暂停**（可以继续追加），
  不是卷结束；这正是"输入暂停时已完整文件仍要能下载、后续块还能继续开放文件"的依据。

### 1.2 清单 JSON

```json
{
  "format": "arx/1",
  "blocks": [ {"id": 0, "size": 1048576, "sha256": "<hex>"} ],
  "files": [
    {"id": 0, "path": "big/alpha.bin", "size": 169870336, "sha256": "<hex>",
     "extents": [ {"block": 0, "pos": 0, "len": 1048576} ]}
  ]
}
```

* 文件按 `extents` 顺序拼接还原：一个块可被多个文件共用，一个文件也可以重复引用同一个块
  （甚至只取块内一段：`pos`/`len`）。
* `blocks[].sha256` 在**块到达时**校验；`files[].sha256` 在**依赖块全部到齐时**对拼装结果
  校验，校验通过才置为 `readable`。

---

## 2. 服务接口

单进程、HTTP/1.1、无第三方依赖（仅 OpenSSL libcrypto 提供 SHA-256）。

| 方法 & 路径 | 说明 |
|---|---|
| `PUT /v1/volume` | **追加**一批卷字节。`Content-Length` 或 `Transfer-Encoding: chunked` 均可，批次内可在任意字节切翻。返回本批统计。 |
| `POST /v1/volume/close` | 显式结束卷（等价于收到 `E`）。仍在等待的文件判为 `failed`。 |
| `GET /v1/files` | 全部文件状态。 |
| `GET /v1/file?name=...` | 单文件状态。未知文件 404。 |
| `GET /v1/download?name=...` | 可读：`200` + 原文 + `X-File-Sha256`；等待中：`425 Too Early`；失败：`409 Conflict`。**非可读时响应体长度恒为 0**，不返回任何前缀字节。 |
| `GET /v1/badblocks` | `[{id, declared, arrived, reason, files[]}]`，坏块及其受影响文件。 |
| `GET /v1/stats` | 计数器、卷是否结束、峰值 RSS。 |
| `GET /healthz` | 存活探针。 |

文件状态机：

```
waiting ──全部依赖块 OK 且整文件 sha256 通过──► readable
   │
   ├─某依赖块被判定坏/截断──────────────► failed   （坏块的其它文件互不影响）
   └─卷关闭时仍缺块 / 发送方中途断流──────► failed
```

查询与下载**在传输期间始终可用**：接收线程只在写入索引的瞬间持锁，等待网络数据时绝不持锁。

---

## 3. 内存策略

* 清单一次性解析成内存索引（文件、块、extent 的关系），这是唯一随清单规模增长的部分。
* 数据块**逐字节流式**写入临时文件、同时流式 SHA-256，落盘后 `rename`/追加到 `blocks.dat`；
  任何时刻都不在内存里攒整块或整卷。
* 下载用 `pread` 按 extent 从 `blocks.dat` 流出，256 KiB 缓冲。
* 演示实测峰值常驻内存 **~7.4 MiB**（含 160 MiB 有效块 + 下载 160 MiB 文件）。

---

## 4. 构建与运行

```bash
make                       # -> bin/arsvcd bin/arsdemo bin/arstest
bin/arsvcd --port 8080 --data-dir /tmp/arsvc

# 发送方（示例，用 curl 分批发）
curl -X PUT -H 'Transfer-Encoding: chunked' --data-binary @batch1.bin localhost:8080/v1/volume
curl -s 'localhost:8080/v1/file?name=big/alpha.bin'
curl -OJ 'localhost:8080/v1/download?name=big/alpha.bin'
```

---

## 5. 对照演示（可复现）

```bash
make demo        # = bin/arsdemo --bin bin/arsvcd --workdir demo-run
# 或直接
bin/arsdemo --bin bin/arsvcd --workdir demo-run --keep
```

`arsdemo` 自行拉起 `arsvcd` 子进程，通过 HTTP 分两轮送入同一套合成卷：

* 160 个**互异、内容确定、只发一次**的 1 MiB 块（合计 160 MiB ≥ 128 MiB）；
* 两个大文件 `big/alpha.bin`、`big/beta.bin` 都引用全部这些块，并**同时等待同一个晚到块**
  （`big/alpha.bin` 还重复引用一个块、对另一个块只取中间 1 KiB，用来验证"共用/重复引用/局部引用"）；
* 晚到块**之前**送一个可独立读出的 `small/before-late.bin`，**之后**送
  `small/after-late.bin`。

每轮在"卷只到一半、输入暂停"时查所有文件状态并尝试下载，然后送晚到块，再查再下载；
最后用 `POST /v1/volume/close` 收尾，报告 `arsvcd` 的峰值 RSS。

| 轮次 | 晚到块 | 期望 |
|---|---|---|
| **A** | 完整 | 两个大文件 `waiting`→`readable`，下载内容逐字节/整文件 SHA-256 校验一致；两个小文件始终 `readable`。 |
| **B** | 截断（外层记录完整、正文只到 60%） | `/v1/badblocks` 报出该块并列出两个大文件；两文件 `failed`，下载 `409` 且**零字节**；坏块前后的小文件保持/变为 `readable`，且晚到块之后到达的有效块仍能开放文件。 |

每轮模拟进程从启动到退出，两轮都断言峰值 RSS ≤ 64 MiB。

也可单独跑测试：

```bash
bin/arstest parser   # 逐字节切分、各种块长、截断、CRC 损坏、记录中途 EOF
bin/arstest http     # 端到端：暂停、晚到、坏块、发送方断流、未知资源
bin/arstest all
```
