<div align="center">
  <img src="./public/logo.png" alt="AWS MistCloud Logo" width="84" height="84" />
  <h1>AWS MistCloud</h1>
  <p>部署在 Cloudflare Workers + D1 上的轻量级 AWS 多账号实例调度控制台</p>

  [![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/obace/MistCloud)
</div>

---

## 核心特性

- **多账号统一调度**：支持同时托管多组 AWS IAM 密钥，使用 `AES-GCM` 加密存储于 Cloudflare D1，支持在控制台内修改备注及只读查看/复制 AK 与 CK。
- **全实例类型支持**：覆盖标准 **EC2**、**Wavelength EC2** 与 **Lightsail**，支持开机、关机、更换公网 IP、批量启停与安全销毁（需输入名称/ID 二次确认）。
- **一键创建实例 + 自定义 root 密码**：
  - **EC2**：内置 Debian 12/11、Ubuntu 24.04/22.04、Amazon Linux 2023 官方最新 AMI 自动匹配，完整支持 **T2 / T3 / T3a** 全系列规格，自动创建/复用全放行安全组 `aws-panel-open`。
  - **Lightsail**：实时拉取目标区域可用区、Linux 套餐（标注月流量与 IPv4+IPv6 / 仅 IPv6）及系统镜像。
  - **自动配置 SSH**：通过 `UserData` 自动设置自定义 `root` 密码并开启 `PermitRootLogin` 与 `PasswordAuthentication`，开机即可直接 `root` 登录（方便重装/DD 系统）。
- **D1 持久化缓存（零 API 消耗）**：
  - 首次扫描后将实例列表与可用区域写入 D1 数据库；日常切换账号、刷新页面或执行单机操作均直接读取/局部更新 D1，避免频繁消耗 AWS API 配额。
  - 删除账号时自动级联清理该账号在 D1 中的所有实例缓存、区域缓存与审计日志。
- **Minimal Mist Blue 轻毛玻璃界面**：支持浅色 / 深色双主题切换，配备完整操作审计日志（支持一键清空）。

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
4. 在 D1 控制台或本地执行远程迁移 `migrations/0001_init.sql` 与 `migrations/0002_instances.sql`。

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
