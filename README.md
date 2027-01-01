<div align="center">
  <img src="./public/logo.png" alt="AWS MistCloud Logo" width="84" height="84" />
  <h1>AWS MistCloud</h1>
  <p>部署在 Cloudflare Workers + D1 上的轻量级 AWS 多账号实例调度控制台</p>

  [![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/obace/MistCloud)
</div>

---

## 核心特性

- **多账号统一调度**：支持同时托管多组 AWS IAM 密钥，使用 `AES-GCM` 加密存储于 Cloudflare D1；编辑弹窗默认隐藏密钥（按需点击「显示密钥」并记录审计日志），各账号独立记住常用区域。
- **vCPU 配额监控与每账号定时查询**：基于 AWS Service Quotas 查询 EC2 On-Demand Standard vCPU 配额（默认 `us-east-1` 弗吉尼亚），账号卡片右上角分级着色显示（如 `32v`、`16v`、`8v`、`0v`），支持点击单个刷新、批量查询，以及在编辑账号弹窗内按账号配置自动开关、间隔（`1h / 6h / 12h / 24h`）与区域（由 Worker 每小时整点 Cron 自动调度）。
- **全实例类型支持与开关机闭环**：覆盖标准 **EC2**、**Wavelength EC2** 与 **Lightsail**，支持开机、关机、重启、单台刷新、更换公网 IP、批量操作（智能跳过不符合状态的实例）与安全销毁（需输入名称/ID 二次确认）；过渡态实例自动每 4 秒轮询真实状态与最新公网 IP 并回写 D1。
- **IP 管理（防孤儿地址计费）**：内置 EC2 弹性 IP / Carrier IP 与 Lightsail 静态 IP 管理弹窗，高亮未绑定地址并支持一键释放；临时 EIP / 静态 IP 若释放异常会明确提醒。
- **一键创建实例 + 自定义 root 密码**：
  - **EC2**：内置 Debian 12/11、Ubuntu 24.04/22.04、Amazon Linux 2023 官方最新 AMI 自动匹配，支持 **T2 / T3 / T3a / C5 / C6i / M5 / M6i / R5** 及 **ARM64 T4g** 规格；可选安全组策略（`aws-panel-open` 全放行 / `aws-panel-ssh` 仅放行 SSH 22 与 ICMP）。
  - **Lightsail**：实时拉取目标区域可用区、Linux 套餐（标注月流量与 IPv4+IPv6 / 仅 IPv6 提示）及系统镜像。
  - **自动配置 SSH**：通过 `UserData` 自动设置自定义 `root` 密码并开启 `PermitRootLogin` 与 `PasswordAuthentication`，创建完成后弹窗展示并支持一键复制 root 密码。
- **D1 持久化缓存（零 API 消耗）**：
  - 首次扫描后将实例列表与可用区域写入 D1 数据库；日常切换账号、刷新页面或执行单机操作均直接读取/局部更新 D1，避免频繁消耗 AWS API 配额。
  - 删除账号时自动级联清理该账号在 D1 中的所有实例缓存、区域缓存与审计日志；Cron 自动保留最近 1000 条审计日志。
- **Minimal Mist Blue 轻毛玻璃界面**：居中分段式导航、三列等高卡片网格、浅色 / 深色双主题切换与完整操作审计日志。

---

## 一键部署到 Cloudflare

### 方式一：通过按钮一键部署（推荐）

1. 点击下方按钮跳转至 Cloudflare Workers 部署向导：

   [![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/obace/MistCloud)

2. 如果你是 Fork 后独立部署，请注意修改 `wrangler.toml`：
   - 将 `[[d1_databases]]` 中的 `database_id` 替换为你自己账号新建的 D1 数据库 ID；
   - 移除或修改 `routes` 中的自定义域名配置。
3. 在 Cloudflare Dashboard 的 **Worker 设置 → 变量和机密（Variables and Secrets）** 中添加以下 3 个机密：
   - `ADMIN_PASSWORD`：面板登录密码
   - `SESSION_SECRET`：用于签名登录 Cookie 的随机长字符串
   - `ENCRYPTION_KEY`：**64 位十六进制**加密密钥（可用 `python3 -c "import secrets; print(secrets.token_hex(32))"` 生成）
4. 在 D1 控制台或本地执行远程迁移 `migrations/0001_init.sql`、`migrations/0002_instances.sql`、`migrations/0003_vcpu_quota.sql` 与 `migrations/0004_vcpu_schedule.sql`。

### 方式二：CLI 一键初始化并部署

```bash
git clone https://github.com/obace/MistCloud.git
cd MistCloud
npm install

# 1. 创建 D1 数据库（将输出的 database_id 填入 wrangler.toml）
npx wrangler d1 create aws-panel

# 2. 执行远程数据库迁移
npx wrangler d1 migrations apply aws-panel --remote

# 3. 设置运行时机密
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put SESSION_SECRET
python3 -c "import secrets; print(secrets.token_hex(32))" | npx wrangler secret put ENCRYPTION_KEY

# 4. 部署上线
npm run deploy
```

---

## 绑定自定义域名

在 `wrangler.toml` 中配置 `routes` 后重新执行 `npm run deploy`，Cloudflare 会自动签发证书并配置 DNS 解析：

```toml
routes = [
  { pattern = "example.com", custom_domain = true }
]
```

---

## 本地开发

```bash
npm install
cp .dev.vars.example .dev.vars
# 编辑 .dev.vars，填入 ADMIN_PASSWORD、SESSION_SECRET 和 64 位十六进制 ENCRYPTION_KEY

npx wrangler d1 migrations apply aws-panel --local
npm run dev
```

---

## AWS IAM 最小权限配置

请勿在面板中使用 AWS Root 账号密钥。建议新建专用 IAM 用户，并附加仓库内的 [`iam-policy.json`](./iam-policy.json) 权限策略（涵盖身份校验、实例查询/启停/创建/销毁、AMI 查询、安全组管理、EIP/静态 IP/Carrier IP 轮换以及 Lightsail 基础权限）。

---

## 更换 IP 策略说明

面板会根据实例类型与当前网络形态自动匹配更换方式：

| 实例类型 | 当前公网地址类型 | 更换方式 |
| --- | --- | --- |
| 标准 EC2 | 弹性 IP（EIP） | 同区域申请新 EIP → 改绑至实例 → 释放旧 EIP |
| 标准 EC2 | 动态公网 IP | 运行中免关机：临时申请 EIP 绑定再解绑释放，触发 AWS 分配新动态 IP（已关机则重启刷新） |
| Lightsail | 静态 IP | 申请新静态 IP → 绑定至实例 → 释放旧静态 IP |
| Lightsail | 动态公网 IP | 免关机重启：临时申请静态 IP 挂载后立即解绑并释放，自动获得新动态 IP |
| Wavelength EC2 | Carrier IP | 在对应 `networkBorderGroup` 分配新 Carrier IP → 绑定主网卡 → 释放旧地址 |

---

## 安全与使用建议

- 建议在 Cloudflare Dashboard 中为 Worker 域名开启 **Cloudflare Access** 作为外层零信任认证。
- Lightsail 静态 IP 解绑后及 Wavelength Carrier IP 在实例删除后均不会自动释放，请在不需要时及时清理以免产生闲置费用。
- `.dev.vars`、`cf.txt` 等本地敏感文件切勿提交至任何公开仓库。
