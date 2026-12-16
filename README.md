# 端口扫描工具

批量探测目标 IP 的 `54321` 端口 `/login` 接口（默认凭据 `admin/admin`），收集登录成功的地址。

## 文件

| 文件 | 说明 |
|---|---|
| `main.py` | 核心模块：`load_ips()` 读取 IP 列表，`check_ip()` / `scan()` 并发探测 |
| `getSub.py` | 单个 IP 探测辅助函数（`probe` / `probe_sync` / `getUrl`） |
| `batchscan.py` | 大网段批量扫描：先 TCP 过滤 54321 开放端口，再 HTTP 探测；结果写入 `alive.txt`、`found_targets.txt` |
| `web.py` | 网页界面（Flask）：实时进度、结果表格、导出可用 IP，支持 CIDR / 区间输入 |
| `ipData.txt` | 待扫描 IP 列表（单个 IP 或 CIDR，`#` 为注释） |

## 使用

```bash
pip install aiohttp flask

# 命令行扫描
python main.py                    # 扫描 ipData.txt 中的裸 IP
python main.py 1.2.3.4 5.6.7.8
python batchscan.py 1.160.0.0/16  # 大网段批量扫描
python batchscan.py --all         # 扫描 ipData.txt 中全部 CIDR

# 网页界面
python web.py                     # 打开 http://127.0.0.1:8000
```

## 输出文件

- `alive.txt`：登录成功的目标，每行 `http://ip:54321`
- `found_targets.txt`：接口存在但凭据不匹配的目标，每行 `ip  # msg`
