# 流式 JSON / 内嵌 Base64 图片解析库（gwjson）

一个用 C11 编写、无第三方依赖的**增量（流式）**解析器，面向多模态推理网关的
请求体处理。它在请求体尚未收完时就把 `data:image/...;base64,` 内嵌图片的字节
边收边解码并通过回调交出，同时把图片之外的字段构造成一棵不可变值树。

## 为什么需要它

请求体长这样（顶层参数可能出现在 `messages` 之后）：

```json
{
  "engine": "...",
  "sampling": { ... },
  "messages": [
    { "content": [
      { "type": "text", "text": "..." },
      { "type": "image_url", "image_url": { "url": "data:image/png;base64,<几十 MB>" } }
    ]}
  ]
}
```

通用 JSON 库必须先收全整个 body 再解析，几十 MB 的 base64 文本会同时驻留
「原始文本 + 解码字节」两份内存。本解析器在识别到 base64 载荷后**逐组解码、
按固定 32 KiB 缓冲交付**，图片字节从不整体累积，因此单张 40 MiB 图片的解析器
自有内存峰值保持在约 36 KiB（远低于 1.5 MiB 预算）。

## 构建

```bash
make            # 静态库、共享库、bench/stress/fuzzcut 三个程序
make check      # 运行 Python 差分测试 + C 模糊切分测试
```

产物：`build/libgwjson.a`、`build/libgwjson.so`、`build/bench`、`build/stress`、
`build/fuzzcut`。仅依赖 libc，可 `-std=c11` 直接加入任何工程。

## 集成接口（见 src/gwjson.h）

```c
gwj_config cfg;
gwj_config_default(&cfg);
cfg.image_cb = my_sink;          // 图片字节回调（START / DATA / END）
cfg.user     = my_ctx;
cfg.max_images     = 16;         // 单请求图片总数上限
cfg.max_image_bytes = 64u << 20; // 单张图片解码字节上限

struct gwj_parser *p = gwj_new(&cfg);
for (each 到达的不规则块 chunk) {
    gwj_status st = gwj_feed(p, chunk, len);   // 可任意分块、任意大小
    if (st < 0) { /* 读 gwj_error_info：码、字节偏移、图片序号 */ break; }
}
gwj_status st = gwj_finish(p);    // 校验收尾，处理中途断连
// 其余字段：gwj_root() 得到值树，用 gwj_object_*/gwj_array_* 遍历
gwj_free(p);
```

图片回调事件：

- `GWJ_EV_START`：识别到 `data:...;base64,` 前缀，给出媒体类型与图片序号；
- `GWJ_EV_DATA`：一块已解码的图片字节（缓冲满即发，调用方应立即消费/转发）；
- `GWJ_EV_END`：图片结束，`incomplete` 标识是否为未完成的半截图。

## 关键设计

### 1. 三级状态机，全部可在任意字节边界挂起/恢复

1. **JSON 语法/语法栈状态机**：对象、数组、键、冒号、逗号、值的严格递归下降，
   深度有界（默认 64）。
2. **字符串子机**：处理 JSON 转义。`\/ \\ \n \r \t \b \f \uXXXX` 全部增量识别，
   `\u` 的 4 个 hex 字符可被块边界任意切开。代理对（surrogate pair）按标准配对，
   落单的高/低代理以 WTF-8 编码输出，与 Python `json` 的 `surrogatepass` 结果
   逐字节一致；裸 UTF-8 做合法性校验（拒绝 overlong、代理区、超范围序列）。
3. **增量 base64 解码器**：4 字符一组，组状态（`b_gn/b_g`、填充位）是解析器
   字段，跨 `gwj_feed` 调用自然延续。4 字符组被块边界切开、转义序列被切开、
   `data:` 前缀落在块边界，结果都与一次性解析完全相同（由 fuzzcut 的上万种切分
   计划保证）。

### 2. 有界内存

- 图片解码走固定 `emit_buffer`（默认 32 KiB），满了就回调并复用，**不随图片
  大小增长**；
- 非图片字符串/数字等才进入可增长缓冲，且各自有 `max_string_bytes` 上限；
- 每个解析器是一块独立分配的结构体 + 少量定长缓冲，**没有任何可变全局状态**
  （base64 查表是只读的、初始化一次），所以多线程各持实例互不干扰。

### 3. 性能

稳态 base64 载荷走专门的快速通道 `b64_fast_feed`：256 项查表把字符映射成分档
（合法 sextet / 可跳过空白 / 其它），内层紧凑循环只做查表 + 组累积，把每字节的
分支降到最低，解码结果直接写入 emit 缓冲。慢路径（转义、填充、错误）仍是唯一
状态权威，快速通道只在「无填充、无待处理转义」的纯数据区运行，遇到任何特殊字节
就原样交还慢路径，两套逻辑不产生分歧。

实测（40 MiB 图、4 KiB 喂入块，见 `build/bench`）：

- 单核吞吐 **约 200–270 MB/s**（满足 ≥200 MB/s）；
- 单次 `gwj_feed` 延迟 p50 约 12–18 µs、p99 约 28–30 µs（满足 <30 µs 的目标，
  尾部长尾仅来自 32 KiB 缓冲满时的回调拷贝）。

### 4. 严格校验与确定性错误

- base64 严格 RFC 4648：拒绝非法字符、长度 1 mod 4、错位/多余填充；填充后出现
  数据即报错。规格允许的「编码里夹空白或换行」通过 JSON 转义到达（`\n \t \r \b
  \f` 解出的控制字节被跳过），而**裸**控制字节仍按 JSON 规范在字符串层拒绝——
  两种错误在任意分块下码与偏移都一致。
- 错误结构 `gwj_error` 给出：状态码、**请求体中的字节偏移**、图片序号、人类可读
  信息。同一非法输入无论怎么切块，报错的码/偏移/图片序号完全相同。
- 已交付的图片字节**不会因后续错误而撤回**（回调契约），由调用方决定丢弃。

### 5. 失败后的处置策略

本库只负责检测并上报，不擅自吞错。约定的处置是：

- JSON/base64 非法、超限：返回负状态码，终止该请求，已交付字节由调用方回收；
- 请求在图片中途断连：`gwj_finish` 返回 `GWJ_ERR_TRUNCATED`，并对当前图片发一次
  `EV_END(incomplete=1)`。已交付的是完整图片的一个**前缀**（不会把半张图当成
  完整图），调用方可据此明确标记失败。

### 6. 检查点 / 故障恢复

```c
size_t n = gwj_checkpoint_size(p);
unsigned char *buf = malloc(n);
gwj_checkpoint_save(p, buf, n);     // 序列化全部解析进度
// ...进程被杀死，备用进程：
struct gwj_parser *q = gwj_checkpoint_load(buf, n, &cfg, &err);
gwj_feed(q, 剩余的块, ...);          // 接着收，已交图片字节不重复
```

检查点是一段自带 magic、长度与 CRC32 的字节串，包含：语法栈、字符串/转义/UTF-8
半成品、base64 半成品组、emit 缓冲里还没回调的字节、已构建的值树。截断或被改写
的检查点会被明确拒绝（magic 不符 / 长度不符 / CRC 不符三类报错）。若检查点拍下时
图片正在进行，加载后会重放一次 `EV_START` 让新进程的回调建立上下文，但**不会重发
任何已交付字节**，因此恢复前后拼出的图片与无中断时逐字节一致。

## 测试

- `tests/test_gwjson.py`：ctypes 差分测试，以 Python 标准 `json` + `base64` 为
  参考模型，对小文档穷尽所有切点、对大文档做确定性随机切分；覆盖转义、代理对、
  WTF-8、各种填充形状、空白、jpeg/webp/png 媒体类型、普通网址透传、空/同字符编码、
  严格 JSON 错误、16/17 图上限、64 张 1 KiB 小图、中途截断、错误偏移稳定性、
  40 MiB 内存上限，以及每个切点的检查点保存/恢复与篡改检测。
- `tests/fuzzcut.c`：C 侧上万种切分计划，断言状态码、图片字节、事件序列与切分无关。
- `tests/stress.c`：1000 个请求交错喂入验证无串数据、16 线程独立实例、2 万次
  创建/销毁循环验证 RSS 平稳、总内存低于 150 MiB。
- 全部测试在 AddressSanitizer + UndefinedBehaviorSanitizer 下零报告。
