# Ansible HTTP Connection Plugin — 需求设计文档

> 版本: v2.0  
> 更新: Agent 改用 Go 实现 / TLS 可选化 / 自签证书支持

---

## 一、需求背景与问题分析

### 1.1 问题场景

| 场景 | 说明 |
|------|------|
| **容器化环境** | K8s Pod 中未安装 sshd，且安全策略禁止暴露 SSH 端口 |
| **云函数/Serverless** | 无传统操作系统，无法运行 sshd |
| **安全加固网络** | 金融/政务内网仅开放 HTTP/HTTPS 出站端口 |
| **NAT/代理网络** | 目标主机在 NAT 后方，SSH 无法直连，但可通过 HTTP 反向代理 |
| **隔离 DMZ 区** | 跨安全域仅允许 HTTP 协议穿越 |
| **裸金属/嵌入式** | 目标主机无 Python 运行时，无法部署 Python Agent |

### 1.2 核心需求

1. 开发一套 **Ansible HTTP Connection Plugin**，使 Ansible 在不依赖 SSH 的情况下，通过 HTTP 协议连接目标主机并执行 Playbook
2. 目标端 Agent 使用 **Go 语言** 编写，编译为单一静态二进制，**零运行时依赖**
3. TLS 为**可选项**，默认 HTTP 明文传输（适用于内网），按需开启 HTTPS
4. 支持**自签证书**，内网场景无需依赖 CA 机构签发证书

### 1.3 约束条件

| 约束 | 说明 |
|------|------|
| 兼容性 | Ansible Core 2.12+ / Ansible 2.9+ |
| Agent 部署 | 单二进制文件，无 Python/Go 运行时依赖 |
| Agent 资源 | 二进制 < 30MB，运行内存 < 30MB |
| 安全性 | 传输层 TLS 可选；业务层 Token 鉴权始终必须 |
| 性能 | 单次命令执行延迟不超过 SSH 模式的 1.5 倍 |
| 幂等性 | 与原生 Ansible 模块体系完全兼容 |

### 1.4 技术选型理由

| 选择 | 理由 |
|------|------|
| **Go (Agent)** | 编译为静态二进制，零依赖部署；交叉编译覆盖 Linux/Windows/macOS/ARM；内建 net/http + crypto/tls，无需第三方库即可支持 HTTPS；goroutine 天然并发友好；资源占用低，适合嵌入式/容器场景 |
| **Python (Plugin)** | Ansible 插件体系要求 Python，这是唯一选择 |
| **HTTP/1.1** | 兼容性最好，无需额外依赖；Phase 4 可选升级 HTTP/2 |

---

## 二、整体架构设计

### 2.1 架构总览

```
┌──────────────────────────────────────────────────────┐
│                Ansible Control Node                   │
│                                                      │
│  ┌───────────────┐    ┌───────────────────────────┐  │
│  │  Ansible CLI  │───▶│  HTTP Connection Plugin    │  │
│  │  / Playbook   │    │  (Python: connection/http) │  │
│  └───────────────┘    └──────────┬────────────────┘  │
│                                  │                    │
│                       ┌──────────▼────────────────┐  │
│                       │   HTTP Transport Layer     │  │
│                       │   (requests / urllib3)     │  │
│                       └──────────┬────────────────┘  │
└──────────────────────────────────┼───────────────────┘
                                   │
                   ┌───────────────┼───────────────┐
                   │   HTTP (内网默认)              │
                   │   HTTPS + 自签证书 (可选)       │
                   │   HTTPS + CA证书  (可选)       │
                   └───────────────┬───────────────┘
                                   │
         ┌─────────────────────────┼─────────────────────────┐
         │                         │                         │
┌────────▼─────────┐    ┌─────────▼──────────┐    ┌────────▼─────────┐
│  Target Host A   │    │  Target Host B     │    │  Target Host C   │
│                  │    │                    │    │                  │
│  ┌────────────┐  │    │  ┌──────────────┐  │    │  ┌────────────┐  │
│  │ ansibled   │  │    │  │  ansibled    │  │    │  │ ansibled   │  │
│  │ (Go 静态    │  │    │  │ (Go 静态     │  │    │  │ (Go 静态    │  │
│  │  二进制)    │  │    │  │  二进制)     │  │    │  │  二进制)    │  │
│  └─────┬──────┘  │    │  └──────┬───────┘  │    │  └─────┬──────┘  │
│        │         │    │         │          │    │        │         │
│  ┌─────▼──────┐  │    │  ┌──────▼───────┐  │    │  ┌─────▼──────┐  │
│  │ OS Command │  │    │  │ OS Command   │  │    │  │ OS Command │  │
│  │ Executor   │  │    │  │ Executor     │  │    │  │ Executor   │  │
│  └────────────┘  │    │  └──────────────┘  │    │  └────────────┘  │
└──────────────────┘    └────────────────────┘    └──────────────────┘
    Linux x86_64            Windows ARM64           Linux ARM (嵌入式)
```

### 2.2 核心组件清单

| 组件 | 语言 | 类型 | 说明 |
|------|------|------|------|
| `connection/http.py` | Python | Ansible Plugin | 连接插件，替代 SSH |
| `ansibled` | Go | Target Agent | 部署在目标主机的 HTTP 服务（单二进制） |
| `action/http_copy.py` | Python | Ansible Action Plugin | 文件传输优化（可选） |
| `ansibled-token` | Go | CLI Tool | Token 生成/管理工具（单二进制） |
| `ansibled-cert` | Go | CLI Tool | 自签证书生成工具（单二进制） |

---

## 三、TLS 与证书设计

### 3.1 TLS 策略：默认关闭，按需开启

```
┌─────────────────────────────────────────────────────────┐
│                    TLS 开启决策树                         │
│                                                         │
│  网络环境判断:                                           │
│  ├─ 纯内网 (VPC/局域网) ──────────▶ HTTP (默认)          │
│  ├─ 内网跨安全域 ────────────────▶ HTTPS + 自签证书      │
│  ├─ 公网/不可信网络 ─────────────▶ HTTPS + CA 证书       │
│  └─ 合规要求 (金融/政务) ────────▶ HTTPS + CA 证书 + mTLS│
│                                                         │
│  配置方式:                                               │
│  ansible_http_scheme: http | https                       │
│  ansible_http_validate_certs: true | false               │
│  ansible_http_ca_path: /path/to/ca.pem                   │
│  ansible_http_client_cert: /path/to/client.pem  (mTLS)  │
│  ansible_http_client_key: /path/to/client.key   (mTLS)  │
└─────────────────────────────────────────────────────────┘
```

### 3.2 自签证书支持

#### 3.2.1 Agent 端证书配置

```yaml
# ansibled 配置文件 (ansibled.yaml)
server:
  listen: "0.0.0.0:8443"
  
  # TLS 配置 (可选)
  tls:
    enabled: false                    # 默认关闭
    
    # 模式一：使用自签证书
    cert_file: "/etc/ansibled/cert.pem"
    key_file: "/etc/ansibled/key.pem"
    
    # 模式二：使用 CA 签发的证书
    # cert_file: "/etc/ansibled/server-cert.pem"
    # key_file: "/etc/ansibled/server-key.pem"
    
    # mTLS 模式：要求客户端提供证书
    client_ca_file: "/etc/ansibled/ca.pem"  # 用于验证客户端证书的 CA
    
    # TLS 版本与加密套件
    min_version: "1.2"               # 最低 TLS 1.2
    cipher_suites:                    # 留空则使用 Go 默认安全套件
      - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
      - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
```

#### 3.2.2 自签证书生成工具

```bash
# ansibled-cert 工具 — 一键生成自签证书

# 1. 生成 Agent 服务端自签证书 (最简模式)
ansibled-cert gen-server \
  --host "10.0.1.100" \          # IP 地址或主机名 (SAN)
  --host "web-01.internal" \     # 可多次指定
  --days 3650 \                  # 有效期 10 年 (内网长证书)
  --output /etc/ansibled/

# 产出:
#   /etc/ansibled/cert.pem    (服务端证书)
#   /etc/ansibled/key.pem     (私钥)
#   /etc/ansibled/ca.pem      (自签 CA 证书，需分发给 Ansible 控制端)

# 2. 生成专用 CA + 签发证书 (多主机统一管理)
ansibled-cert init-ca \
  --org "MyOrg" \
  --output /opt/ansible-ca/

ansibled-cert sign-server \
  --ca /opt/ansible-ca/ \
  --host "10.0.1.100" \
  --host "web-01.internal" \
  --output /etc/ansibled/

# 3. 生成 mTLS 客户端证书
ansibled-cert gen-client \
  --ca /opt/ansible-ca/ \
  --name "ansible-control-01" \
  --output /etc/ansible/client-certs/
```

#### 3.2.3 Ansible 控制端证书配置

```yaml
# inventory.yaml — 不同 TLS 场景的配置示例

all:
  hosts:
    # 场景1：纯内网，HTTP 无 TLS
    web-01:
      ansible_connection: http
      ansible_http_url: "http://10.0.1.100:8443"
      ansible_http_token: "my-secret-token"

    # 场景2：内网 + 自签证书，跳过验证
    web-02:
      ansible_connection: http
      ansible_http_url: "https://10.0.1.101:8443"
      ansible_http_validate_certs: false      # 接受自签证书
      ansible_http_token: "my-secret-token"

    # 场景3：自签证书，指定 CA 证书验证
    web-03:
      ansible_connection: http
      ansible_http_url: "https://web-03.internal:8443"
      ansible_http_validate_certs: true
      ansible_http_ca_path: /etc/ansible/certs/ca.pem   # 自签 CA
      ansible_http_token: "my-secret-token"

    # 场景4：CA 签发证书 + mTLS 双向认证
    db-01:
      ansible_connection: http
      ansible_http_url: "https://db-01.internal:8443"
      ansible_http_validate_certs: true
      ansible_http_ca_path: /etc/ansible/certs/ca.pem
      ansible_http_client_cert: /etc/ansible/certs/client.pem
      ansible_http_client_key: /etc/ansible/certs/client.key
      ansible_http_token: "my-secret-token"
```

### 3.3 Go Agent TLS 实现要点

```go
// tls_config.go — Go 标准库 crypto/tls 实现，零外部依赖

func BuildTLSConfig(cfg *config.TLSConfig) (*tls.Config, error) {
    if !cfg.Enabled {
        return nil, nil  // HTTP 模式，无需 TLS
    }

    tlscfg := &tls.Config{
        MinVersion: tls.VersionTLS12,
    }

    // 加载服务端证书
    cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
    if err != nil {
        return nil, fmt.Errorf("load server cert: %w", err)
    }
    tlscfg.Certificates = []tls.Certificate{cert}

    // mTLS: 要求客户端证书
    if cfg.ClientCAFile != "" {
        ca, err := loadCertPool(cfg.ClientCAFile)
        if err != nil {
            return nil, fmt.Errorf("load client CA: %w", err)
        }
        tlscfg.ClientCAs = ca
        tlscfg.ClientAuth = tls.RequireAndVerifyClientCert
    }

    // 自定义加密套件 (可选)
    if len(cfg.CipherSuites) > 0 {
        tlscfg.CipherSuites = parseCipherSuites(cfg.CipherSuites)
    }

    return tlscfg, nil
}
```

---

## 四、详细设计

### 4.1 Ansible Connection Plugin 设计

#### 4.1.1 插件元数据

```python
# plugins/connection/http.py
NAME = 'http'
# ansible.cfg: transport = http
# inventory:  ansible_connection=http
```

#### 4.1.2 完整配置项

| 配置项 | 类型 | 默认值 | 说明 |
|--------|------|--------|------|
| `ansible_http_url` | str | **必填** | Agent 完整地址，含 scheme |
| `ansible_http_token` | str | - | 静态认证 Token |
| `ansible_http_token_file` | path | - | Token 文件路径（优先于 token） |
| `ansible_http_validate_certs` | bool | `true` | 是否验证 TLS 证书 |
| `ansible_http_ca_path` | path | - | 自定义 CA 证书路径（自签证书验证） |
| `ansible_http_client_cert` | path | - | mTLS 客户端证书路径 |
| `ansible_http_client_key` | path | - | mTLS 客户端私钥路径 |
| `ansible_http_timeout` | int | `30` | HTTP 请求超时（秒） |
| `ansible_http_proxy` | str | - | HTTP/HTTPS 代理地址 |
| `ansible_http_retry_count` | int | `3` | 重试次数 |
| `ansible_http_retry_interval` | int | `2` | 重试间隔（秒） |
| `ansible_http_session_id` | str | auto | 会话 ID |
| `ansible_http_socket_timeout` | int | `10` | Socket 连接超时（秒） |
| `ansible_http_pipeline` | bool | `true` | 启用 Pipeline 模式 |

> **注意**: `ansible_http_url` 包含完整 scheme (http:// 或 https://)，
> 不再单独设置 `ansible_http_scheme` 和 `ansible_http_port`，
> 这样更直观且避免配置冲突。

#### 4.1.3 核心接口实现

```python
class Connection(ConnectionBase):
    '''HTTP-based connection plugin for Ansible'''

    transport = 'http'
    has_pipelining = True
    has_native_async = False
    always_pipeline_modules = True

    def connect(self):
        """
        建立连接 — 健康检查 + 鉴权
        
        1. 根据 ansible_http_url 构建 TLS/非TLS 的 requests.Session
        2. 配置证书验证策略:
           - validate_certs=False → verify=False
           - validate_certs=True + ca_path → verify=ca_path
           - validate_certs=True (默认) → verify=True (系统 CA)
        3. 配置 mTLS 客户端证书 (如果提供)
        4. 执行健康检查 GET /healthz
        5. 建立会话 POST /api/v1/session/connect
        
        Returns: session_id
        """

    def exec_command(self, cmd, in_data=None, sudoable=True):
        """
        执行命令
        POST /api/v1/command/exec
        """

    def put_file(self, in_path, out_path):
        """
        上传文件
        POST /api/v1/file/upload
        """

    def fetch_file(self, in_path, out_path):
        """
        下载文件
        GET /api/v1/file/download
        """

    def close(self):
        """
        关闭连接 — 清理会话
        POST /api/v1/session/disconnect
        """
```

#### 4.1.4 TLS 配置处理逻辑

```python
def _build_session(self):
    """构建 HTTP Session，根据配置处理 TLS"""
    session = requests.Session()

    # --- 证书验证策略 ---
    if not self.get_option('validate_certs'):
        # 场景: 自签证书，跳过验证
        session.verify = False
    else:
        ca_path = self.get_option('ca_path')
        if ca_path:
            # 场景: 自签证书，指定 CA 验证
            session.verify = ca_path
        else:
            # 场景: CA 签发证书，使用系统 CA 池
            session.verify = True

    # --- mTLS 客户端证书 ---
    client_cert = self.get_option('client_cert')
    client_key = self.get_option('client_key')
    if client_cert and client_key:
        session.cert = (client_cert, client_key)
    elif client_cert:
        session.cert = client_cert  # PEM 包含证书和私钥

    # --- 代理 ---
    proxy = self.get_option('proxy')
    if proxy:
        session.proxies = {'http': proxy, 'https': proxy}

    # --- 超时 ---
    session.timeout = self.get_option('timeout')

    # --- 重试 ---
    retry = Retry(
        total=self.get_option('retry_count'),
        backoff_factor=self.get_option('retry_interval'),
        status_forcelist=[502, 503, 504],
    )
    session.mount('http://', HTTPAdapter(max_retries=retry))
    session.mount('https://', HTTPAdapter(max_retries=retry))

    return session
```

### 4.2 Go Agent (ansibled) 设计

#### 4.2.1 项目结构

```
ansibled/
├── main.go                     # 入口，解析命令行参数 & 启动服务
├── go.mod                      # Go 模块定义
├── go.sum
│
├── config/
│   ├── config.go               # 配置结构体 & 加载逻辑
│   └── config_test.go
│
├── server/
│   ├── server.go               # HTTP 服务器启动 & 路由注册
│   ├── middleware.go            # 中间件: 认证/日志/限流/恢复
│   └── server_test.go
│
├── handler/
│   ├── session.go              # 会话管理 handler
│   ├── command.go              # 命令执行 handler
│   ├── pipeline.go             # Pipeline 执行 handler
│   ├── fileops.go              # 文件上传/下载 handler
│   ├── system.go               # 系统信息 handler
│   └── healthz.go              # 健康检查 handler
│
├── auth/
│   ├── token.go                # Token 验证
│   ├── session.go              # 会话存储 & 生命周期
│   └── hmac.go                 # HMAC 请求签名验证 (可选)
│
├── executor/
│   ├── command.go              # 命令执行 (os/exec)
│   ├── pipeline.go             # Pipeline 模块执行
│   ├── sandbox.go              # 沙箱/资源限制 (可选)
│   └── writer.go               # stdout/stderr 流式输出
│
├── fileops/
│   ├── upload.go               # 文件上传 (内存/分片)
│   ├── download.go             # 文件下载 (支持 Range)
│   └── checksum.go             # 文件校验 (sha256)
│
├── security/
│   ├── acl.go                  # 命令访问控制
│   ├── audit.go                # 审计日志
│   └── ratelimit.go            # 速率限制
│
├── tls/
│   ├── config.go               # TLS 配置构建
│   └── selfcert.go             # 运行时自签证书生成 (开发用)
│
├── version/
│   └── version.go              # 版本信息 (ldflags 注入)
│
└── scripts/
    ├── build.sh                # 交叉编译脚本
    └── install.sh              # 一键安装脚本
```

#### 4.2.2 Go 依赖策略：极简原则

```go
// go.mod — 仅使用 Go 标准库 + 必要最小依赖
module github.com/ansible-http/ansibled

go 1.21

require (
    // 无外部依赖目标 — 尽量只用标准库
    // 以下为可选评估:
    // gopkg.in/yaml.v3      — 配置文件解析 (唯一可能需要的外部依赖)
)

// 所有网络/HTTP/TLS/加密功能均使用 Go 标准库:
//   net/http          — HTTP 服务器
//   crypto/tls        — TLS 支持
//   crypto/sha256     — 校验和
//   crypto/hmac       — 请求签名
//   encoding/json     — JSON 编解码
//   os/exec           — 命令执行
```

#### 4.2.3 Agent 启动与命令行

```bash
# ansibled 命令行接口

# 最简启动 (HTTP 模式)
ansibled --listen 0.0.0.0:8443 --token "my-secret-token"

# 配置文件启动
ansibled --config /etc/ansibled/ansibled.yaml

# HTTPS + 自签证书
ansibled \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/ansibled/cert.pem \
  --tls-key /etc/ansibled/key.pem \
  --token "my-secret-token"

# 开发模式: 自动生成自签证书并启动
ansibled --dev --listen 0.0.0.0:8443

# 显示版本
ansibled --version

# 生成默认配置文件
ansibled --print-config > /etc/ansibled/ansibled.yaml

# 生成自签证书
ansibled --gen-cert --host 10.0.1.100 --host web-01.internal \
  --output /etc/ansibled/ --days 3650
```

#### 4.2.4 Agent 配置文件完整定义

```yaml
# /etc/ansibled/ansibled.yaml

# 服务配置
server:
  listen: "0.0.0.0:8443"           # 监听地址
  max_header_bytes: 1048576         # 1MB，最大请求头
  read_timeout: 300                 # 读超时(秒)，长任务需大值
  write_timeout: 300                # 写超时(秒)
  max_body_bytes: 1073741824        # 1GB，最大请求体(文件上传)

# TLS 配置 (可选)
tls:
  enabled: false                    # 默认关闭

  # 证书文件
  cert_file: ""                     # 服务端证书
  key_file: ""                      # 私钥

  # mTLS
  client_ca_file: ""                # 客户端 CA (双向认证)

  # TLS 参数
  min_version: "1.2"                # 最低 TLS 版本
  # cipher_suites: []               # 留空使用 Go 安全默认值

  # 开发模式: 自动生成自签证书
  auto_cert: false                  # 启动时自动生成 (仅开发)
  auto_cert_hosts:                  # 自签证书 SAN
    - "127.0.0.1"
    - "localhost"

# 认证配置
auth:
  # 静态 Token (最简模式)
  token: ""
  token_file: ""                    # 从文件读取 Token

  # Token 列表 (多 Token)
  tokens: []

  # HMAC 签名 (可选，增强安全性)
  hmac_enabled: false
  hmac_key: ""

  # 会话配置
  session_timeout: 3600             # 会话超时(秒)
  max_sessions: 100                 # 最大并发会话

# 命令执行配置
executor:
  # 命令过滤
  command_filter_mode: "blacklist"  # blacklist | whitelist | none
  command_blacklist:                # 黑名单
    - "rm -rf /"
    - "mkfs"
    - "dd if="
  command_whitelist: []             # 白名单 (mode=whitelist 时生效)
  command_filter_regex: []          # 正则过滤规则

  # 执行限制
  default_timeout: 300              # 默认命令超时(秒)
  max_timeout: 3600                 # 最大命令超时(秒)
  max_output_bytes: 10485760        # 最大输出 10MB

  # sudo 配置
  sudo_allowed: true
  sudo_allowed_users: []            # 空=允许所有
  sudo_require_password: false      # Agent 侧是否要求 sudo 密码

  # 环境变量
  default_env: {}
  forbidden_env:                    # 禁止覆盖的环境变量
    - "LD_PRELOAD"
    - "LD_LIBRARY_PATH"

# 文件操作配置
fileops:
  upload_dir: "/tmp/ansibled"       # 上传临时目录
  max_file_size: 1073741824         # 1GB
  chunk_size: 8388608               # 8MB 分片
  allowed_paths: []                 # 空=不限制，或指定允许的路径前缀
  forbidden_paths:                  # 禁止写入的路径
    - "/etc/shadow"
    - "/etc/passwd"
    - "/boot/"

# 安全配置
security:
  # 速率限制
  rate_limit_enabled: true
  rate_limit_rps: 100               # 每秒请求数
  rate_limit_burst: 200             # 突发上限

  # IP 白名单
  ip_whitelist: []                  # 空=允许所有，如 ["10.0.0.0/8", "172.16.0.0/12"]

  # 审计日志
  audit_enabled: true
  audit_log: "/var/log/ansibled/audit.log"
  audit_format: "json"              # json | text
  audit_syslog: false               # 同时写入 syslog

# 日志配置
log:
  level: "info"                     # debug | info | warn | error
  format: "json"                    # json | text
  output: "stdout"                  # stdout | file
  file: "/var/log/ansibled/ansibled.log"
  max_size_mb: 100
  max_backups: 5
```

#### 4.2.5 命令执行核心实现

```go
// executor/command.go

type ExecResult struct {
    RC     int    `json:"rc"`
    Stdout string `json:"stdout"`    // Base64 编码
    Stderr string `json:"stderr"`    // Base64 编码
    Signal string `json:"signal,omitempty"`
}

type ExecRequest struct {
    SessionID string            `json:"session_id"`
    Command   string            `json:"command"`
    Stdin     string            `json:"stdin,omitempty"`    // Base64 编码
    Sudo      bool              `json:"sudo,omitempty"`
    SudoUser  string            `json:"sudo_user,omitempty"`
    Timeout   int               `json:"timeout,omitempty"`  // 秒
    Env       map[string]string `json:"env,omitempty"`
}

func (e *Executor) Execute(ctx context.Context, req *ExecRequest) (*ExecResult, error) {
    // 1. 命令安全过滤
    if err := e.acl.Check(req.Command, req.Sudo, req.SudoUser); err != nil {
        return nil, err
    }

    // 2. 构建执行命令
    var cmd *exec.Cmd
    if req.Sudo && e.cfg.SudoAllowed {
        args := []string{}
        if req.SudoUser != "" {
            args = append(args, "-u", req.SudoUser)
        }
        args = append(args, req.Command)
        cmd = exec.CommandContext(ctx, "sudo", args...)
    } else {
        cmd = exec.CommandContext(ctx, "sh", "-c", req.Command)
    }

    // 3. 设置环境变量
    cmd.Env = os.Environ()
    for k, v := range req.Env {
        if !isForbiddenEnv(k) {
            cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
        }
    }

    // 4. 设置 stdin
    if req.Stdin != "" {
        stdin, _ := base64.StdEncoding.DecodeString(req.Stdin)
        cmd.Stdin = bytes.NewReader(stdin)
    }

    // 5. 捕获输出 (带大小限制)
    var stdout, stderr limitedWriter
    stdout.limit = e.cfg.MaxOutputBytes
    stderr.limit = e.cfg.MaxOutputBytes
    cmd.Stdout = &stdout
    cmd.Stderr = &stderr

    // 6. 执行 + 超时控制
    timeout := e.getTimeout(req.Timeout)
    ctx, cancel := context.WithTimeout(ctx, timeout)
    defer cancel()

    err := cmd.Run()

    // 7. 构建结果
    result := &ExecResult{
        RC:     exitCode(err),
        Stdout: base64.StdEncoding.EncodeToString(stdout.Bytes()),
        Stderr: base64.StdEncoding.EncodeToString(stderr.Bytes()),
    }

    // 8. 审计日志
    e.audit.Log(ctx, req.SessionID, req.Command, result.RC)

    return result, nil
}
```

### 4.3 API 规范

#### 4.3.1 接口清单

| Method | Path | 功能 | 认证 |
|--------|------|------|------|
| `GET` | `/healthz` | 健康检查 | None |
| `GET` | `/api/v1/system/info` | 系统信息 (OS/Arch/Agent版本) | Token |
| `POST` | `/api/v1/session/connect` | 建立会话 | Token |
| `POST` | `/api/v1/session/disconnect` | 断开会话 | Session |
| `GET` | `/api/v1/session/heartbeat` | 心跳保活 | Session |
| `POST` | `/api/v1/command/exec` | 执行命令 | Session |
| `POST` | `/api/v1/pipeline` | 管道执行模块 | Session |
| `POST` | `/api/v1/file/upload` | 上传文件 (小文件/分片) | Session |
| `POST` | `/api/v1/file/upload/init` | 初始化分片上传 | Session |
| `PUT` | `/api/v1/file/upload/chunk` | 上传分片 | Session |
| `POST` | `/api/v1/file/upload/complete` | 完成分片上传 | Session |
| `GET` | `/api/v1/file/download` | 下载文件 (支持 Range) | Session |

#### 4.3.2 核心接口详细定义

##### POST /api/v1/session/connect

```json
// Request
{
    "token": "my-secret-token"
}

// Response 200
{
    "session_id": "sid-a1b2c3d4",
    "expires_at": 1700086400,
    "agent_version": "1.0.0",
    "system_info": {
        "os": "linux",
        "arch": "amd64",
        "hostname": "web-01",
        "python_version": "3.9.7"
    }
}

// Response 401
{
    "error": "invalid_token",
    "message": "Authentication failed"
}
```

##### POST /api/v1/command/exec

```json
// Request
{
    "session_id": "sid-a1b2c3d4",
    "command": "uname -a",
    "stdin": "",                    // Base64 编码 (可选)
    "sudo": false,
    "sudo_user": "",
    "timeout": 30,
    "env": {}
}

// Response 200
{
    "rc": 0,
    "stdout": "Linux web-01 5.15.0...",  // Base64 编码
    "stderr": "",
    "signal": null,
    "duration_ms": 45
}

// Response 408 (命令超时)
{
    "error": "command_timeout",
    "message": "Command exceeded timeout of 30s",
    "rc": 137,
    "stdout": "...",
    "stderr": "..."
}
```

##### POST /api/v1/pipeline

```json
// Request — Pipeline 模式: 模块代码内联执行，减少 RTT
{
    "session_id": "sid-a1b2c3d4",
    "module": "<base64-encoded-module-py>",   // Ansible 模块代码
    "module_name": "ping",
    "args": {
        "data": "pong"
    },
    "stdin": "",
    "timeout": 30
}

// Response 200
{
    "rc": 0,
    "stdout": "{\"ping\": \"pong\"}",
    "stderr": "",
    "duration_ms": 120
}
```

##### POST /api/v1/file/upload

```json
// 小文件上传 — multipart/form-data
// Fields:
//   session_id: "sid-a1b2c3d4"
//   path: "/tmp/ansible-module-ping"
//   mode: "0700"               (可选)
//   owner: "root"              (可选)
//   file: <binary>

// Response 200
{
    "path": "/tmp/ansible-module-ping",
    "size": 4521,
    "checksum": "sha256:abc123...",
    "mode": "0700"
}
```

##### GET /api/v1/file/download

```
// Query params:
//   session_id=sid-a1b2c3d4
//   path=/etc/hostname

// Response 200 (binary)
// Headers:
//   X-File-Size: 12
//   X-File-Checksum: sha256:def456...
//   X-File-Mode: 0644
//   Content-Type: application/octet-stream
// Body: <binary>

// 支持 Range 请求 (断点续传):
// Range: bytes=1048576-
```

#### 4.3.3 错误响应规范

```json
// 统一错误格式
{
    "error": "error_code",           // 机器可读的错误码
    "message": "Human readable",     // 人类可读的描述
    "details": {}                    // 可选的额外信息
}

// 错误码定义:
//   invalid_token        — Token 无效或过期
//   session_expired      — 会话过期
//   session_not_found    — 会话不存在
//   command_timeout      — 命令执行超时
//   command_filtered     — 命令被安全策略拦截
//   file_not_found       — 文件不存在
//   file_forbidden       — 文件路径被禁止访问
//   upload_too_large     — 文件过大
//   rate_limited         — 请求被限流
//   internal_error       — 服务内部错误
```

### 4.4 Pipeline 优化设计

```
┌────────────────── Ansible Pipeline 模式 ──────────────────┐
│                                                           │
│  传统模式 (每个模块 3 次 RTT):                              │
│    PUT module ──▶ EXEC module ──▶ FETCH result            │
│    RTT × 3                                                 │
│                                                           │
│  Pipeline 模式 (每个模块 1 次 RTT):                         │
│    POST /api/v1/pipeline {                                │
│      "module": "<base64>",     ← 模块代码内联              │
│      "args": {"key": "val"},   ← 模块参数                  │
│      "stdin": "<base64>"       ← 标准输入                  │
│    }                                                      │
│    RTT × 1                                                │
│                                                           │
│  执行流程:                                                 │
│    Agent 收到 module + args                               │
│      ├─ 将 module 写入 /tmp/.ansible/tmp/xxx.py           │
│      ├─ 将 args 序列化为 JSON → stdin                     │
│      ├─ 执行 python3 /tmp/.ansible/tmp/xxx.py             │
│      └─ 返回 {rc, stdout, stderr}                         │
│                                                           │
│  注意: Pipeline 仍依赖目标端 Python (Ansible 模块需要)      │
│  对于 raw/shell/command 模块则无需 Python                  │
│                                                           │
└───────────────────────────────────────────────────────────┘
```

### 4.5 认证与安全设计

#### 4.5.1 认证流程

```
Ansible Plugin                          ansibled Agent
     │                                       │
     │  1. GET /healthz                      │
     │ ──────────────────────────────────────▶│
     │  2. 200 OK                            │
     │ ◀─────────────────────────────────────│
     │                                       │
     │  3. POST /api/v1/session/connect      │
     │     { "token": "my-secret-token" }    │
     │ ──────────────────────────────────────▶│
     │                                       │ 4. 验证 Token
     │                                       │    检查 IP 白名单
     │                                       │    创建会话
     │                                       │
     │  5. { "session_id": "sid-xxx",        │
     │       "expires_at": 1700086400 }      │
     │ ◀─────────────────────────────────────│
     │                                       │
     │  6. POST /api/v1/command/exec         │
     │     X-Session-Id: sid-xxx             │
     │ ──────────────────────────────────────▶│
     │                                       │ 7. 验证会话
     │                                       │    验证权限
     │                                       │    执行命令
     │                                       │
     │  8. { rc, stdout, stderr }            │
     │ ◀─────────────────────────────────────│
```

#### 4.5.2 安全层级

```
┌──────────────── 安全纵深防御 ────────────────┐
│                                              │
│  L1. 网络层 (可选)                            │
│     ├─ TLS 加密传输 (HTTPS)                   │
│     ├─ mTLS 双向认证                          │
│     └─ IP 白名单                              │
│                                              │
│  L2. 认证层                                   │
│     ├─ Token 认证 (必须)                      │
│     ├─ 会话管理 (超时/过期)                    │
│     └─ HMAC 请求签名 (可选)                   │
│                                              │
│  L3. 授权层                                   │
│     ├─ 命令过滤 (黑名单/白名单/正则)           │
│     ├─ 路径限制 (禁止/允许的文件路径)           │
│     └─ sudo 权限控制                          │
│                                              │
│  L4. 执行层                                   │
│     ├─ 超时强制终止 (SIGKILL)                 │
│     ├─ 输出大小限制                            │
│     ├─ 资源限制 (ulimit)                      │
│     └─ 环境变量过滤                            │
│                                              │
│  L5. 审计层                                   │
│     ├─ 操作审计日志                            │
│     ├─ 不可篡改 (只追加)                       │
│     └─ 外部推送 (syslog/webhook)              │
│                                              │
└──────────────────────────────────────────────┘
```

---

## 五、项目完整结构

```
ansible-http-connection/
│
├── plugins/
│   └── connection/
│       └── http.py                 # Ansible 连接插件 (Python)
│
├── ansibled/                       # 目标端 Agent (Go)
│   ├── main.go                     # 入口
│   ├── go.mod
│   ├── go.sum
│   ├── config/
│   │   └── config.go
│   ├── server/
│   │   ├── server.go
│   │   └── middleware.go
│   ├── handler/
│   │   ├── session.go
│   │   ├── command.go
│   │   ├── pipeline.go
│   │   ├── fileops.go
│   │   └── healthz.go
│   ├── auth/
│   │   ├── token.go
│   │   └── session.go
│   ├── executor/
│   │   ├── command.go
│   │   └── pipeline.go
│   ├── fileops/
│   │   ├── upload.go
│   │   └── download.go
│   ├── security/
│   │   ├── acl.go
│   │   └── audit.go
│   ├── tls/
│   │   ├── config.go
│   │   └── selfcert.go
│   ├── version/
│   │   └── version.go
│   └── scripts/
│       ├── build.sh                # 交叉编译: linux/amd64,linux/arm64,windows/amd64,darwin/amd64
│       └── install.sh              # 一键安装脚本
│
├── tools/
│   ├── ansibled-token/             # Token 生成工具 (Go)
│   │   └── main.go
│   └── ansibled-cert/              # 证书生成工具 (Go)
│       └── main.go
│
├── tests/
│   ├── unit/
│   │   ├── test_connection.py      # Plugin 单元测试
│   │   └── test_executor.go        # Agent 执行器测试
│   └── integration/
│       ├── conftest.py
│       ├── test_playbook.yaml
│       └── test_full_workflow.py
│
├── examples/
│   ├── ansible.cfg
│   ├── inventory-http.yaml         # HTTP 模式 inventory
│   ├── inventory-https-selfsigned.yaml  # HTTPS + 自签证书
│   ├── inventory-https-mtls.yaml        # HTTPS + mTLS
│   └── playbook.yaml
│
├── packaging/
│   ├── Dockerfile                  # Agent 容器化
│   ├── ansible-http-connection.spec  # RPM 打包
│   ├── ansible-http-connection.deb   # DEB 打包
│   └── helm/                       # K8s Helm Chart
│       ├── Chart.yaml
│       ├── values.yaml
│       └── templates/
│           ├── deployment.yaml
│           ├── configmap.yaml
│           ├── secret.yaml
│           └── service.yaml
│
├── docs/
│   ├── design.md                   # 本文档
│   ├── deployment.md               # 部署指南
│   ├── security.md                 # 安全指南
│   └── tls-guide.md                # TLS 证书配置指南
│
├── galaxy.yml                      # Ansible Galaxy 元数据
├── setup.py                        # Plugin 安装配置
└── README.md
```

---

## 六、开发计划

### Phase 1: MVP — 最小可用版本

> 目标: 跑通 `ansible all -m ping -c http`

| # | 任务 | 产出物 | 依赖 |
|---|------|--------|------|
| 1.1 | 搭建项目骨架 | 目录结构 + go.mod + galaxy.yml | - |
| 1.2 | Agent: HTTP 服务器 + 健康检查 | `/healthz` 端点 | 1.1 |
| 1.3 | Agent: 静态 Token 认证 + 会话管理 | 认证中间件 | 1.2 |
| 1.4 | Agent: 命令执行器 | `/api/v1/command/exec` | 1.3 |
| 1.5 | Plugin: `connect()` / `close()` 实现 | 会话生命周期 | 1.3 |
| 1.6 | Plugin: `exec_command()` 实现 | 命令执行路径 | 1.4, 1.5 |
| 1.7 | 端到端测试 | `ansible all -m ping` 通过 | 1.6 |

**验收**: `ansible all -m ping -c http` 返回 `pong`

### Phase 2: 文件传输与 Pipeline

> 目标: 支持完整 Playbook (含 copy/template/file 等模块)

| # | 任务 | 产出物 | 依赖 |
|---|------|--------|------|
| 2.1 | Agent: 文件上传 (小文件 multipart) | `POST /api/v1/file/upload` | Phase 1 |
| 2.2 | Plugin: `put_file()` 实现 | 文件上传路径 | 2.1 |
| 2.3 | Agent: 文件下载 (含 Range) | `GET /api/v1/file/download` | Phase 1 |
| 2.4 | Plugin: `fetch_file()` 实现 | 文件下载路径 | 2.3 |
| 2.5 | Agent: Pipeline 执行 | `POST /api/v1/pipeline` | Phase 1 |
| 2.6 | Plugin: Pipeline 模式集成 | 管道优化 | 2.5 |
| 2.7 | 大文件分片上传/断点续传 | 分片上传 API | 2.1 |
| 2.8 | 集成测试: 完整 Playbook | 含 copy/template/shell | 2.6 |

**验收**: 含 `copy`、`template`、`shell`、`systemd` 模块的 Playbook 全部通过

### Phase 3: TLS 与证书支持

> 目标: 安全传输 + 自签证书一键配置

| # | 任务 | 产出物 | 依赖 |
|---|------|--------|------|
| 3.1 | Agent: TLS 配置构建 (crypto/tls) | `tls/config.go` | Phase 2 |
| 3.2 | Agent: 运行时自签证书生成 | `tls/selfcert.go` | 3.1 |
| 3.3 | 工具: `ansibled-cert` 证书生成 CLI | 独立二进制 | 3.1 |
| 3.4 | Agent: mTLS 双向认证支持 | 客户端证书验证 | 3.1 |
| 3.5 | Plugin: TLS 配置处理 (verify/ca/client-cert) | 多 TLS 场景支持 | 3.1 |
| 3.6 | 集成测试: 各 TLS 场景 | HTTP / HTTPS自签 / HTTPS CA / mTLS | 3.5 |

**验收**: 四种 TLS 场景全部测试通过

### Phase 4: 安全加固

> 目标: 生产级安全能力

| # | 任务 | 产出物 | 依赖 |
|---|------|--------|------|
| 4.1 | 命令过滤 (黑名单/白名单/正则) | `security/acl.go` | Phase 3 |
| 4.2 | 审计日志 (file/syslog/webhook) | `security/audit.go` | Phase 3 |
| 4.3 | 速率限制 | `security/ratelimit.go` | Phase 3 |
| 4.4 | IP 白名单 | 网络访问控制 | Phase 3 |
| 4.5 | 文件路径访问控制 | 路径限制 | Phase 3 |
| 4.6 | 动态 Token 体系 + HMAC 签名 | 增强认证 | Phase 3 |
| 4.7 | 安全扫描与测试 | 安全评估 | 4.1-4.6 |

**验收**: 无高危/严重安全漏洞

### Phase 5: 生产级特性

> 目标: 大规模部署、可观测性、容器化

| # | 任务 | 产出物 | 依赖 |
|---|------|--------|------|
| 5.1 | 连接池与长连接复用 | 性能优化 | Phase 4 |
| 5.2 | SOCKS5/HTTP 代理支持 | 网络穿透 | Phase 4 |
| 5.3 | Prometheus 指标暴露 | 可观测性 | Phase 4 |
| 5.4 | Agent 容器化 (Docker + Helm Chart) | K8s 部署 | Phase 4 |
| 5.5 | Agent 交叉编译多平台 | 多 OS/ARCH 支持 | Phase 4 |
| 5.6 | Agent 自动注册与发现 | 大规模管理 | 5.4 |
| 5.7 | 性能基准测试 (vs SSH) | 性能报告 | 5.1-5.6 |
| 5.8 | Ansible Galaxy 发布 | 社区分发 | 5.7 |

**验收**:
- 100 台主机并发执行成功率 > 99%
- 单命令延迟 ≤ SSH 模式 1.5 倍
- Agent 可通过 `helm install` 一键部署

---

## 七、关键配置示例

### 7.1 场景一：纯内网 HTTP (最简)

```yaml
# inventory.yaml
all:
  hosts:
    web-01:
      ansible_connection: http
      ansible_http_url: "http://10.0.1.100:8443"
      ansible_http_token: "my-secret-token"
```

### 7.2 场景二：内网 + 自签证书 (跳过验证)

```yaml
all:
  hosts:
    web-02:
      ansible_connection: http
      ansible_http_url: "https://10.0.1.101:8443"
      ansible_http_validate_certs: false
      ansible_http_token: "my-secret-token"
```

### 7.3 场景三：自签证书 + CA 验证

```yaml
all:
  hosts:
    web-03:
      ansible_connection: http
      ansible_http_url: "https://web-03.internal:8443"
      ansible_http_validate_certs: true
      ansible_http_ca_path: /etc/ansible/certs/ca.pem
      ansible_http_token: "my-secret-token"
```

### 7.4 场景四：mTLS 双向认证

```yaml
all:
  hosts:
    db-01:
      ansible_connection: http
      ansible_http_url: "https://db-01.internal:8443"
      ansible_http_validate_certs: true
      ansible_http_ca_path: /etc/ansible/certs/ca.pem
      ansible_http_client_cert: /etc/ansible/certs/client.pem
      ansible_http_client_key: /etc/ansible/certs/client.key
      ansible_http_token: "my-secret-token"
```

### 7.5 ansible.cfg 全局配置

```ini
[defaults]
transport = http

[connection_http]
# 全局默认值 (inventory 级别可覆盖)
http_validate_certs = False
http_timeout = 30
http_retry_count = 3
```

---

## 八、部署方式

### 8.1 Agent 快速部署

```bash
# 一行命令部署 (Linux x86_64)
curl -sL https://releases.example.com/ansibled/latest/ansibled-linux-amd64 \
  -o /usr/local/bin/ansibled && \
  chmod +x /usr/local/bin/ansibled && \
  ansibled --listen 0.0.0.0:8443 --token "my-secret-token"

# systemd 守护
cat > /etc/systemd/system/ansibled.service << 'EOF'
[Unit]
Description=Ansible HTTP Agent
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ansibled --config /etc/ansibled/ansibled.yaml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl enable --now ansibled
```

### 8.2 容器化部署

```yaml
# K8s DaemonSet — 每个 Node 运行一个 Agent
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: ansibled
spec:
  selector:
    matchLabels:
      app: ansibled
  template:
    metadata:
      labels:
        app: ansibled
    spec:
      hostPID: true           # 需要访问宿主 PID 命名空间
      hostNetwork: true       # 使用宿主网络
      containers:
        - name: ansibled
          image: ansible-http/ansibled:1.0.0
          ports:
            - containerPort: 8443
          volumeMounts:
            - name: config
              mountPath: /etc/ansibled
            - name: host-root             # 挂载宿主根文件系统
              mountPath: /host
              readOnly: false
          env:
            - name: ANSIBLED_TOKEN
              valueFrom:
                secretKeyRef:
                  name: ansibled-secret
                  key: token
      volumes:
        - name: config
          configMap:
            name: ansibled-config
        - name: host-root
          hostPath:
            path: /
```

---

## 九、交叉编译目标

```bash
# scripts/build.sh — 一次性编译所有平台

#!/bin/bash
VERSION=${1:-"1.0.0"}
LDFLAGS="-s -w -X main.version=$VERSION"

# Linux
GOOS=linux GOARCH=amd64 go build -ldflags "$LDFLAGS" -o dist/ansibled-linux-amd64
GOOS=linux GOARCH=arm64 go build -ldflags "$LDFLAGS" -o dist/ansibled-linux-arm64
GOOS=linux GOARCH=arm   go build -ldflags "$LDFLAGS" -o dist/ansibled-linux-arm

# Windows
GOOS=windows GOARCH=amd64 go build -ldflags "$LDFLAGS" -o dist/ansibled-windows-amd64.exe

# macOS
GOOS=darwin GOARCH=amd64 go build -ldflags "$LDFLAGS" -o dist/ansibled-darwin-amd64
GOOS=darwin GOARCH=arm64 go build -ldflags "$LDFLAGS" -o dist/ansibled-darwin-arm64
```

| 平台 | 架构 | 二进制名 | 典型场景 |
|------|------|----------|----------|
| Linux | amd64 | `ansibled-linux-amd64` | 服务器/VM |
| Linux | arm64 | `ansibled-linux-arm64` | ARM 服务器/树莓派4 |
| Linux | arm | `ansibled-linux-arm` | 嵌入式/IoT |
| Windows | amd64 | `ansibled-windows-amd64.exe` | Windows 服务器 |
| macOS | amd64 | `ansibled-darwin-amd64` | 开发测试 |
| macOS | arm64 | `ansibled-darwin-arm64` | Apple Silicon |

---

## 十、与现有方案对比

| 维度 | SSH (默认) | WinRM | **本方案 (HTTP/Go Agent)** |
|------|-----------|-------|---------------------------|
| 协议 | SSH | HTTP(S) | HTTP(S) |
| 目标端依赖 | sshd | WinRM Service | ansibled (单二进制，无运行时依赖) |
| 目标端语言 | C (OpenSSH) | C# / PowerShell | Go (静态编译) |
| 穿透 NAT | 需跳板机 | 需正向连接 | 原生支持 |
| 文件传输 | SFTP | HTTP | HTTP Chunked |
| TLS 支持 | 内置 | 内置 | 可选 (HTTP 默认 / HTTPS 按需) |
| 自签证书 | N/A | 支持 | 支持 (含一键生成工具) |
| mTLS | N/A | 不支持 | 支持 |
| 容器场景 | 需安装 sshd | 不适用 | 单二进制，原生适配 |
| Agent 资源 | sshd ~10MB | WinRM ~50MB | ~15MB 二进制, ~20MB 运行 |
| 交叉编译 | N/A | N/A | Go 交叉编译，6+ 平台 |

---

## 十一、风险与缓解

| 风险 | 影响 | 缓解措施 |
|------|------|----------|
| Agent 被利用执行恶意命令 | 高 | 命令过滤 + 路径限制 + 审计 + 最小权限 Token |
| HTTP 明文传输被嗅探 | 中 | 内网可接受；跨域网络强制 TLS |
| 自签证书遭遇中间人 | 中 | 内网风险低；可选 CA 验证或 mTLS |
| Agent 进程异常退出 | 中 | systemd 守护 + 自动重启 + 健康检查 |
| 大规模并发性能瓶颈 | 中 | Go goroutine 天然并发 + 连接池 |
| Ansible 版本兼容性变更 | 中 | 严格遵循 ConnectionBase 接口契约 |
| 目标端无 Python (Pipeline 依赖) | 低 | raw/shell/command 模块无需 Python；其他模块仍需 |

---

## 十二、附录：Agent 配置快速参考

```bash
# 最简启动
ansibled --listen :8443 --token "secret"

# 配置文件启动
ansibled --config /etc/ansibled/ansibled.yaml

# HTTPS + 自签证书
ansibled --listen :8443 \
  --tls-cert /etc/ansibled/cert.pem \
  --tls-key /etc/ansibled/key.pem \
  --token "secret"

# 开发模式 (自动生成自签证书)
ansibled --dev --listen :8443 --token "secret"

# 生成自签证书
ansibled --gen-cert \
  --host 10.0.1.100 \
  --host web-01.internal \
  --output /etc/ansibled/ \
  --days 3650

# 打印默认配置
ansibled --print-config

# 版本信息
ansibled --version
```
