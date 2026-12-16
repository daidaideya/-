"""端口扫描核心逻辑：读取 IP 列表，并发检测 54321 端口的登录接口。

用法（命令行）：
    python main.py                 # 扫描 ipData.txt
    python main.py 1.2.3.4 5.6.7.8 # 扫描指定 IP
"""
import asyncio
import ipaddress
import json
import os
import sys

import aiohttp

PORT = 54321
DEFAULT_SEMAPHORE = 50
TIMEOUT = 3.0
IP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ipData.txt")

HEADERS = {
    "Connection": "keep-alive",
    "Accept": "application/json, text/plain, */*",
    "DNT": "1",
    "X-Requested-With": "XMLHttpRequest",
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36"
    ),
    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    "Accept-Encoding": "gzip, deflate",
}
LOGIN_BODY = "username=admin&password=admin"


def valid_ip(value: str) -> str | None:
    """校验并返回合法 IPv4 字符串，非法返回 None。"""
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except (ipaddress.AddressValueError, ValueError):
        return None


def load_ips(path: str = IP_FILE) -> list[str]:
    """从文件读取 IP，忽略空行、# 注释行以及非法 IP。"""
    result = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ip = valid_ip(line)
            if ip and ip not in result:
                result.append(ip)
    return result


async def check_ip(session: aiohttp.ClientSession, ip: str, timeout: float = TIMEOUT) -> dict:
    """检测单个 IP。返回 {'ip', 'alive', 'detail'}。"""
    url = f"http://{ip}:{PORT}/login"
    try:
        async with session.post(url, data=LOGIN_BODY, headers=HEADERS, timeout=timeout) as resp:
            text = await resp.text()
            if "success" not in text:
                return {"ip": ip, "alive": False, "detail": f"HTTP {resp.status} 非目标响应"}
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                return {"ip": ip, "alive": False, "detail": "响应不是合法 JSON"}
            if isinstance(data, dict) and data.get("success") is True:
                return {"ip": ip, "alive": True, "detail": "登录成功"}
            return {"ip": ip, "alive": False, "detail": f"登录失败: {text[:120]}"}
    except asyncio.TimeoutError:
        return {"ip": ip, "alive": False, "detail": "超时"}
    except aiohttp.ClientError as e:
        return {"ip": ip, "alive": False, "detail": f"连接失败: {type(e).__name__}"}
    except Exception as e:  # 兜底，避免单个 IP 中断整个任务
        return {"ip": ip, "alive": False, "detail": f"错误: {e}"}


async def scan(ips, semaphore: int = DEFAULT_SEMAPHORE, timeout: float = TIMEOUT,
               on_result=None):
    """并发扫描一组 IP。on_result(ip, result, done, total) 为可选实时回调。"""
    total = len(ips)
    done = 0
    sem = asyncio.Semaphore(max(1, semaphore))
    results: list[dict] = []

    async def worker(session, ip):
        nonlocal done
        async with sem:
            res = await check_ip(session, ip, timeout)
        results.append(res)
        done += 1
        if on_result:
            on_result(ip, res, done, total)

    connector = aiohttp.TCPConnector(limit=semaphore * 2)
    async with aiohttp.ClientSession(connector=connector) as session:
        await asyncio.gather(*(worker(session, ip) for ip in ips))

    # 保持输入顺序
    order = {ip: i for i, ip in enumerate(ips)}
    results.sort(key=lambda r: order.get(r["ip"], 0))
    return results


def _cli():
    ips = sys.argv[1:] if len(sys.argv) > 1 else load_ips()
    if not ips:
        print("没有可扫描的 IP")
        return

    def printer(ip, res, done, total):
        flag = "OK  " if res["alive"] else "FAIL"
        print(f"[{done}/{total}] {flag} {ip} - {res['detail']}", flush=True)

    results = asyncio.run(scan(ips, on_result=printer))
    alive = [r["ip"] for r in results if r["alive"]]
    print("\n可用 IP:", alive)


if __name__ == "__main__":
    _cli()
