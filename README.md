# ElGamal 同态加密电子投票系统

基于 ElGamal 乘法同态加密的电子投票系统，集成国密 SM2 数字签名实现选票完整性保护与密文公示。

## 快速启动

```bash
# 进入项目目录
cd /elgamal_voting

# 要求：Python >= 3.8
# 安装依赖
pip install flask==3.1.* werkzeug==3.1.* gmssl==3.2.* pycryptodomex==3.23.*

# 可选：设置管理员密码（否则随机生成并打印）
export ADMIN_PASSWORD=your_secure_password

# 启动
python app.py
```

访问 `http://localhost:5000`

## 使用流程

1. **管理员** 用 `admin` 和启动时打印的密码登录
2. **创建投票**：设置标题、最大选民数（≤50）
3. **添加投票人**：在管理面板 → "投票人" 添加注册用户
4. **用户注册** → 登录 → 参与投票
5. **管理员关闭投票** → 自动计票、销毁私钥 → 查看结果

## 密码学架构

| 模块 | 算法 | 用途 | 标准 |
|------|------|------|------|
| ElGamal | 2048-bit MODP Group 14 | 选票加密、同态聚合 | RFC 3526 |
| SM2 | 256-bit 椭圆曲线 | 选票签名、验签 | GM/T 0003.2-2012 |
| SM3 | 256-bit 密码哈希 | 签名前数据摘要 | GM/T 0004-2012 |

### 选票生命周期

```
投票人提交
    ↓
vote=0 → 明文 m=1          vote=1 → 明文 m=g
    ↓                                ↓
ElGamal 加密 (c1, c2)  ←  os.urandom 安全随机数
    ↓
SM3 哈希 Z = SM3(ID||a||b||xG||yG||xA||yA)
         e = SM3(Z || c1||c2)
SM2 签名 (r, s) ←  私钥
    ↓
DB 存储: (c1_hex, c2_hex, signature_hex)
```

### 计票生命周期

```
管理员关闭投票
    ↓
读取所有密文 → SM2验签 → 过滤无效选票
    ↓
同态乘法聚合:   C1 = ∏c1_i  mod p
                C2 = ∏c2_i  mod p
    ↓
ElGamal 解密:   g^sum = C2 / C1^x  mod p
    ↓
离散对数求解:   sum = DLP(g^sum)  → 赞成票数
    ↓
保存结果至 DB → 销毁 ElGamal + SM2 私钥文件 → status=closed
```

## 关键安全设计

| 防护 | 实现 |
|------|------|
| **SQL 注入** | 全程参数化查询 `(?, ?)` |
| **XSS** | Jinja2 模板自动 HTML 转义 |
| **CSRF** | 每表单独立 session token，POST 校验 |
| **密码存储** | `werkzeug.security` PBKDF2-SHA256 哈希 |
| **会话安全** | `HttpOnly` + `SameSite=Lax` Cookie |
| **私钥存储** | 文件系统 `0600` 权限，不存数据库 |
| **私钥销毁** | 关闭投票后自动删除 ElGamal + SM2 私钥文件 |
| **签名防篡改** | 每张选票经 SM2 签名，验签失败自动过滤 |
| **验证局限** | 本系统不支持个体可验证性（投票人无法自查票是否被正确计入），外部审计需依赖SM2公钥验证签名完整性 |
| **线程安全** | SQLite WAL 模式 + `BEGIN IMMEDIATE` + 3 次重试 |
| **随机数安全** | `os.urandom` 密码学安全随机源 |

## 设计约束

- **最大投票人数 ≤ 50**：离散对数求解使用线性扫描（≤20人）或 BSGS 算法（>20人），满足课程设计要求
- **每人限投一票**：DB 层 `UNIQUE(election_id, voter_id)` 约束
- **投票不可修改**：提交后签名锁定，验签失败则选票视为无效
- **验证局限**：系统不提供投票人个体可验证性（cast-as-intended / recorded-as-cast），当前依赖管理员可信。
  真正的端到端可验证需引入零知识证明或区块链技术，留待后续改进。
- **外部审计**：私钥销毁后无法重现计票过程，仅能验证SM2签名确认选票未被篡改

## 项目结构

```
elgamal_voting/
├── app.py                 # Flask 主应用（路由、认证、CSRF）
├── db.py                  # SQLite 数据库层（含表结构迁移）
├── crypto/
│   ├── elgamal.py         # ElGamal 加密核心 (2048-bit MODP)
│   ├── homomorphic.py     # 同态投票聚合 + DLP 求解
│   └── sm2_crypto.py      # SM2 签名/验签实现（GM/T 0003.2-2012）
├── templates/             # Jinja2 页面模板（7个页面）
│   ├── base.html          # 基础模板（导航、Flash消息）
│   ├── index.html         # 首页（投票列表）
│   ├── vote.html          # 投票页（同意/反对卡片）
│   ├── result.html        # 结果页（柱状图+密文公示）
│   ├── admin.html         # 管理后台
│   ├── create.html        # 创建投票
│   ├── participants.html  # 投票人管理
│   ├── login.html         # 登录
│   └── register.html      # 注册
├── static/
│   ├── style.css          # 统一样式
│   └── app.js             # 前端交互（DOM 存在性校验）
├── keys/                  # 密钥文件目录（自动生成，投票关闭后自动删除）
├── voting.db              # SQLite 数据库文件
└── README.md              # 本文件
```

## 已知局限与改进方向

### 功能局限

| 局限 | 说明 | 改进方向 |
|------|------|---------|
| **全同态** | 当前仅支持乘法同态，无法在密文上直接做"是/否"以外的复杂统计 | 可扩展支持加法同态（Paillier）或全同态加密（FHE）库 |
| **投票人管理** | 依赖管理员手动添加投票人，无法自动注册 | 接入 LDAP/OAuth 认证，或使用邀请码机制 |
| **密钥分权** | 管理员单方持有全部私钥，无门限机制 | 引入 (t, n) 门限 ElGamal，多管理员联合解密 |
| **追溯审计** | 投票记录仅存时间戳，缺少完整的审计日志链 | 增加区块链式操作日志，记录每次状态变更 |
| **前端验签** | 当前 SM2 验签在服务端完成，用户无法本地验证 | 使用 WebAssembly 实现浏览器端 SM2 验签 |

### 安全局限

| 局限 | 说明 | 改进方向 |
|------|------|---------|
| **Python int 内存泄露** | Python 整数不可变，私钥 `x` 无法像 C 语言一样 `memset` 覆写 | 使用 C 扩展或 `ctypes` 管理敏感内存；当前采用进程隔离策略缓解 |
| **侧信道攻击** | 离散对数求解耗时与投票数相关，可能泄露计票进度信息 | 使用恒定时间算法，或固定延时策略 |
| **CSRF token 存储** | CSRF token 存储在服务端 session，多实例部署需共享 session | 使用 Redis 集中存储 session，或 JWT 无状态 token |
| **HTTPS 缺失** | 开发模式未启用 TLS，传输层明文 | 生产部署配置 Nginx 反向代理 + Let's Encrypt 证书 |

### 架构改进

| 方向 | 说明 |
|------|------|
| **微服务化** | 将用户认证、投票管理、计票服务拆分为独立服务 |
| **异步计票** | 大选民数场景使用 Celery 异步任务计票，避免 HTTP 超时 |
| **数据库** | SQLite 替换为 PostgreSQL，支持更高并发 |
| **容器化** | 提供 Dockerfile 和 docker-compose.yml，一键部署 |
| **CI/CD** | 增加单元测试覆盖率，GitHub Actions 自动测试+部署 |
