# 委托披露档案格式

委托披露档案让外部审核方在只持有委托确认摘要、没有内部案件库和完整追踪的情况下，核实某次运行中单个操作的签名迁移证据。档案由发行团队从已封存案件生成，版本为 1，类型标识为 `boreal-scoped-disclosure`。

## 信任模型

- 审核方通过独立信任渠道取得本次委托的确认信息：档案摘要（64 位十六进制 SHA-256）。
- 档案内 `source.seal` 是原始完整案件的封存摘要，供发行团队内部与完整档案交叉核对；审核方无法仅凭它访问未披露数据。
- 每条披露记录附带相对原始 BRL1 分片的 Merkle 证明。分片的记录承诺根 `merkleRoot` 与原始分片校验和 `checksum` 一并进入封存清单，因此记录无法在不破坏承诺的情况下被调包，也无需暴露同一分片中的邻接记录。
- 档案被整体替换会在摘要核验处失败；单条记录被改写会在 Merkle 路径核验处失败，即使攻击者重新计算档案摘要也无法通过。

## 顶层信封

`disclosure` 命令输出信封，`check-disclosure` 同时接受信封和其中的规范清单：

| 字段 | 含义 |
| --- | --- |
| `version` | 信封版本，当前为 1 |
| `seal` | 对 `manifest` 的规范 JSON 计算的 SHA-256，即独立渠道传递的委托确认 |
| `case` | 案件名 |
| `operation` | 委托操作 |
| `coverage` | 覆盖范围摘要，与清单内字段一致 |
| `manifest` | 下文描述的完整披露清单 |

## 清单字段

| 字段 | 含义 |
| --- | --- |
| `version` / `kind` | 固定为 `1` 与 `boreal-scoped-disclosure` |
| `case` / `trace` | 案件名与 32 字节追踪标识 |
| `scope.operation` | 档案覆盖的唯一操作，必须与委托一致 |
| `source` | 完整案件封存摘要、完整目录摘要和完整策略摘要 |
| `delegation` | 委托操作与区间 `fromSeq`、`toSeq`（`toSeq` 为具体序号，不使用开放区间） |
| `context.processes` | 窗口开始时已在运行、其 `start` 记录落在区间外的进程。每项含 pid、代际和 `mappings`：该进程在窗口起点仍然存活、但建立于窗口之前的映射（含原始映射序号、基址、长度、映像偏移和构建 ID）。用于重建重放上下文，进程标识本身不含地址 |
| `catalog` | 脱敏目录：仅承载授权调用的映像，按构建 ID 标识，无映像名称；符号仅保留委托操作的区间、操作和模式，无符号名称 |
| `policy` | 脱敏策略：仅委托操作的接受模式与样本、回退、失败额度 |
| `coverage` | 委托区间、实际披露序号区间、运行终止序号、`partialRun` 标志和披露分片数 |
| `packets` | 含披露记录的原始分片子集 |

### 分片与记录

每个披露分片保留原始 `first`、`last`、`checksum`、记录总数 `recordCount`、终止标志，并新增 `merkleRoot`。分片之间允许有空隙（部分区间委托不会披露中间分片），但序号必须单调有序。

`records` 每项包含：

- `index`：记录在原始分片中的叶子序号；
- `event`：与 BRL1 解码结果一致的原始记录，保留授权调用所需的程序地址和构建 ID；
- `proof`：从叶子到 `merkleRoot` 的兄弟节点摘要路径，奇数层的单节点直接提升，不出现在路径中。

叶子哈希对记录的规范 JSON 加域分隔前缀 `boreal-disclosure-leaf-v1\n` 计算，内部节点用前缀 `boreal-disclosure-node-v1\n` 对左右子摘要拼接计算。

## 最小披露边界

- 脱敏目录没有映像名称和符号名称；未承载授权调用的映像整体不出现。
- 未授权操作的符号区间、策略规则和调用记录不出现；无操作符号（内务例程）不出现。
- 携带程序地址或映像标识的记录（`enter`、`leave`、`map`、`unmap`）必须全部落在委托区间内，否则核验报 `scope-violation`。
- 窗口外的 `start` 记录不披露，代之以 `context.processes` 中的进程标识；`start` 本身不含地址。
- 窗口外建立、窗口内仍有效的映射不进入披露记录，改写为 `context.processes[].mappings` 中的前置映射声明，只保留地址解析所必需的基址、偏移和构建 ID，不携带任何调用或符号明细。窗口内的 `map`/`unmap` 仍作为带 Merkle 证明的原始记录披露。
- 同一基址复载所需的 `unmap` 属于授权调用的配对证据链，在区间内时保留。
- 核验输出只回报委托操作的样本、模式和窗口内判定，不包含任何未授权映像、符号或地址。

## 覆盖范围与结论

`coverage.partialRun` 为真当且仅当委托区间未覆盖从序号 1 到运行终止记录的完整运行。核验结果的 `coverage.runCoverage` 取值：

- `full-run-window`：委托覆盖整段运行，结论可代表该运行的完整操作证据；
- `partial-run-window`：委托只覆盖部分区间，结论仅对披露区间有效，不得外推到未披露运行。

`conclusion.verdict` 是窗口内判定 `within-window-eligible` 或 `within-window-blocked`，阻塞原因沿用完整引擎的 `insufficient-accepted-samples`、`fallback-budget-exceeded`、`error-budget-exceeded`，完整性标记沿用 `trace-loss` 与 `unresolved-trace-evidence`。

## 内部复核

`review-disclosure` 只在发行团队内部运行。它从完整封存档案重建预期披露清单，与提交给审核方的清单逐字段比对，并额外检查：

- 脱敏目录中不得出现 `name` 字段或非委托操作；
- 不得包含完整目录中未授权的映像；
- 委托区间内的授权调用抽取数量必须与完整重放一致。

审核方环境无法判断“是否漏抽了授权调用”，这一完整性责任由内部复核承担；审核方负责检测档案替换、样本调包和超出授权范围。
