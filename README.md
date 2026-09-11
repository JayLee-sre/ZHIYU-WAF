<div align="center">
  <img src="web/public/logo.png" width="108" alt="ZHIYU-WAF V2 logo" />

  # ZHIYU-WAF V2

  **本地优先 · 可解释风险决策 · 免费自部署的 Web 应用防火墙**

  [![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](go.mod)
  [![Vue](https://img.shields.io/badge/Vue-3-42B883?logo=vuedotjs&logoColor=white)](web/)
  [![License](https://img.shields.io/badge/License-AGPL--3.0-2563EB)](LICENSE)
  [![Local%20First](https://img.shields.io/badge/Design-Local%20First-0F766E)](#设计原则)
</div>

---

ZHIYU-WAF V2 是一个本地优先、可免费自部署的开源 WAF：Go 反向代理承接业务流量，在本地完成规范化、
访问控制、规则匹配、速率与行为分析，再由统一风险引擎给出唯一最终动作。V2 取消了版本授权、联网激活、
功能套餐与专业版门控，代码中已实现的防护能力与控制面全部免费可用。

## 🛡️ 核心能力

| 能力 | 说明 |
| --- | --- |
| 本地规则引擎 | SQL 注入、XSS、命令注入、路径穿越、敏感路径等检测证据，规则为可审计的本地 YAML |
| 统一风险引擎 | 汇聚规则、ACL、限速与行为证据，按「严重度 × 置信度」输出一次最终动作 |
| 四级风险动作 | `allow` / `log` / `rate_limit` / `block`，低风险只观测、高风险才拦截 |
| 内核封禁 | Go Netlink 管理独立 `zhiyu` nftables 表，不执行 `iptables`，也不调用防火墙 shell 命令 |
| 多站点防护 | 按域名配置回源与 `monitor` / `protect` / `emergency` 模式 |
| 治理控制面 | 规则、IP、地理策略、证书、SSH、审计、备份与 RBAC，白色极简控制台 |
| 本地存储 | SQLite（默认、零依赖）或 MySQL / MariaDB，重启可回放未过期临时封禁 |
| AI 辅助分析 | OpenAI 兼容模型，异步补充证据；可选启用，不参与核心防护链 |

### 设计原则

- **Local First** —— 决策、策略、事件与封禁状态都在本地完成，不依赖中心化许可证服务。
- **Evidence Before Action** —— 检测器只产出证据，由风险引擎决定动作，避免多个检测器各自阻断。
- **Explicit Enforcement** —— 不使用 `iptables REDIRECT` 劫持业务端口，流量通过显式反代进入 WAF。
- **Safe Degradation** —— 内核封禁不可写时保留应用层判定与阻断，并公开报告降级状态。
- **Privacy by Default** —— 只保存定位、关联与审计所需字段，不把完整请求体写入事件表。

## 🗺️ 架构与请求流程

<div align="center">
  <img src="docs/images/zhiyu-waf-v2-architecture.png" width="100%" alt="ZHIYU-WAF V2 分层防护架构：流量入口、本地风险决策链、唯一最终动作和本地状态与内核执行" />
</div>

<sub>可维护源文件见 [`docs/architecture/zhiyu-waf-v2-architecture.dot`](docs/architecture/zhiyu-waf-v2-architecture.dot)。</sub>

```text
流量入口  →  证据采集            →  风险聚合        →  唯一动作           →  状态执行
            规范化可信来源 IP         按严重度×置信度      allow / log /        事件落库 + 封禁同步
            规则 / ACL / 限速 / 行为   汇总全部证据        rate_limit / block   SQLite · nftables
```

AI 是**可选的异步补充证据**：未配置模型、超时或外网不可达时，规则、风险判定与 HTTP 阻断照常运行。

## 🚀 快速开始

运行前置：Go `1.25+`、Node.js `20+`、CGO 可用；**内核封禁**额外需要 Linux 与 `CAP_NET_ADMIN` 权限。

### 方式一：一键脚本（Linux）

```bash
sudo bash scripts/install-zhiyu-waf.sh --backend 127.0.0.1:3000
```

还支持 `--waf-port`、`--dashboard-port`、`--jwt-secret`、`--open-firewall` 等参数，详见 `--help`。

### 方式二：Docker Compose

```bash
export JWT_SECRET=$(openssl rand -hex 32)
docker compose up -d

# 需要把恶意 IP 同步到主机内核时，叠加特权 overlay（仅 Linux）
docker compose -f docker-compose.yml -f docker-compose.host.yml up -d
```

默认容器以非 root 运行、只做应用层防护；overlay 会使用主机网络并挂载 `NET_ADMIN`，等价于主机防火墙的 root 权限。

### 方式三：源码构建

```bash
git clone https://github.com/JayLee-sre/ZHIYU-WAF.git
cd ZHIYU-WAF

make build    # 构建 Vue 控制台 → 复制进嵌入目录 → 编译 Go 二进制
make run      # 同上构建，并以 sudo 启动
```

CI 与 Dockerfile 使用 `npm run build:raw`（跳过前端混淆），手动构建时可参考 `.github/workflows/ci.yml`。

| 入口 | 默认地址 | 用途 |
| --- | --- | --- |
| 🌐 业务入口 | `http://<host>:8080` | 进入防护链的 HTTP 流量 |
| 🎛️ 管理控制台 | `http://<host>:9090` | 站点、规则、IP、审计与系统设置 |
| 💚 健康检查 | `GET /health` | 服务健康状态 |
| 📈 指标端点 | `GET /metrics` | Prometheus 文本格式，暴露请求、阻断与 AI 调用计数 |

首次运行请完成初始化并立即修改管理员密码；管理控制台应限制在私有网络、跳板机或受控 VPN 中访问。

## 🧭 接入与站点模式

V2 不再通过 `iptables REDIRECT` 接管业务端口，请让 Ingress、Nginx 或负载均衡器显式把流量转发到 WAF：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

只有 `proxy.trusted_proxies` 中的直接对端，其转发头才会被信任；请勿把未受控的公网网段加入该列表。

| 模式 | 适用阶段 | 行为 |
| --- | --- | --- |
| `monitor` | 上线前验证、规则调优 | 记录风险证据与事件，不执行防护动作 |
| `protect` | 常规生产运行 | 按统一风险决策放行、记录、限流或阻断 |
| `emergency` | 紧急维护、故障处置 | 进入维护策略，快速缩小暴露面 |

推荐顺序：`创建站点 → monitor 观察 → 调优规则 / 白名单 → 切换 protect`。不要在未观察业务流量前直接启用严格阻断。

## 🧮 风险评分

```text
单条证据贡献 = 严重度(0–100) × 置信度(0–1)
同类别取最大值，总分 = min(100, Σ 各类别贡献)
```

| 总分 | 动作 | 说明 |
| ---: | :--- | --- |
| `< 30` | `allow` | 仅放行，证据仍写入事件流 |
| `30–59` | `log` | 记录事件，不干预请求 |
| `60–84` | `rate_limit` | 应用层限流 |
| `≥ 85` | `block` | 应用层阻断，并发起内核封禁 |

总分是**跨类别求和**的，多条低严重度信号叠加也可能进入 `block` 档；若更倾向「只有单条高危才阻断」，
可调整 `internal/risk` 中的阈值。触发 `block` 时默认封禁时长随分数递增（85–91 → 10 分钟，
92–97 → 1 小时，98–100 → 24 小时），重启后按剩余时间回放，不会因重启被延长。

## ⚙️ 配置与接口

默认配置见 [`configs/zhiyu-waf.yaml`](configs/zhiyu-waf.yaml)，生产部署最常调整的几项：

| 配置项 | 说明 |
| --- | --- |
| `proxy.listen_addr` / `proxy.backend_addr` | WAF 监听地址与默认回源地址 |
| `proxy.trusted_proxies` | 可影响真实来源 IP 的可信代理 CIDR/IP |
| `dashboard.jwt_secret` | 管理会话签名密钥，使用随机强密钥 |
| `storage.type` | `sqlite`（默认）或 `mysql`（此时 `storage.dsn` 必填） |
| `engine.rules_dir` | 本地 YAML 规则目录 |
| `firewall.reconcile_interval` | 内核与本地封禁缓存对账间隔，默认 300 秒，`0` 关闭 |
| `ai.enabled` | 可选 AI 辅助开关，先完成数据脱敏与出网审批 |

控制面 API 使用统一包装：成功响应含 `data` 与 `request_id`，失败响应含 `error.code`、`error.message`
与 `request_id`。完整定义见 [`docs/api/openapi-v2.yaml`](docs/api/openapi-v2.yaml)。

| 端点 | 用途 |
| --- | --- |
| `GET /api/v1/dashboard/summary?range=24h` | 请求、阻断、风险来源与类别汇总 |
| `GET /api/v1/events` · `GET /api/v1/events/{id}` | 查询风险事件及其证据与最终动作 |
| `GET/POST /api/v1/sites` | 管理域名、回源、模式与启用状态 |
| `GET/POST /api/v1/blocked-ips` | 查看、手工加入或删除本地封禁 |
| `GET /api/v1/system/status` | 查看防火墙、数据库与运行状态 |

### 内核封禁与降级语义

防火墙管理器只操作名为 `zhiyu` 的独立 nftables 表（`inet zhiyu`、链 `input`、集合 `blocked_ipv4` /
`blocked_ipv6`），不会 flush 规则集，也不触碰 `firewalld`、Docker 或用户自建表。权限不足或内核不支持时
WAF 报告 `degraded`，规则判定与应用层 HTTP 阻断继续生效——因此容器化部署若不叠加特权 overlay，应用层
防护完整可用，但内核级 IP 封禁不可用。

## ✅ 生产上线清单

- [ ] 回源可达性、上传、流式响应与 WebSocket 兼容性符合业务预期。
- [ ] `proxy.trusted_proxies` 仅包含受控直接对端，来源 IP 不可被伪造。
- [ ] 规则误报处置、IP 白名单与站点模式切换流程已经演练。
- [ ] IPv4/IPv6 封禁、`degraded` 告警与重启回放均已验证。
- [ ] 数据库、配置文件与规则目录已纳入备份与恢复演练。
- [ ] 控制台已限制在受控网络，启用强管理员密码与最小权限账户，事件/审计/指标接入既有监控。

## 🧪 开发与贡献

```bash
make frontend      # 仅构建控制台（前端热更新用 make frontend-dev）
make test          # go test ./...
go test -race ./... && go vet ./...
make bench         # 规则引擎与代理基准测试
```

```text
cmd/zhiyu-waf/   服务入口与初始化     internal/core/       本地防护流水线
configs/         默认配置示例         internal/risk/       统一风险引擎
web/             Vue 3 管理控制台     internal/firewall/   nftables 管理器
docs/            架构与 API 文档      internal/store/      SQLite / MySQL 持久化
```

欢迎通过 [Issue](https://github.com/JayLee-sre/ZHIYU-WAF/issues) 与 Pull Request 参与 V2 演进。提交前请
保证测试与构建通过，并说明变更的防护语义、兼容影响与验证步骤；规则、风险策略与防火墙相关修改，请附上
可复现的安全事件样例或测试用例。

## 📄 许可证

本项目采用 [AGPL-3.0](LICENSE) 许可证。将本项目用于网络服务、再分发或二次交付前，请评估相应的开源义务。
