"""辅助探测逻辑：单个 IP 的登录探测（异步版本）。

原文件是 requests + async/await 的混写残缺代码，这里统一为 aiohttp 异步实现，
可供其他脚本复用。
"""
import asyncio

import aiohttp

from main import HEADERS, LOGIN_BODY, PORT, TIMEOUT, check_ip


async def probe(ip: str, timeout: float = TIMEOUT) -> dict:
    """探测单个 IP，返回 check_ip 的结果字典。"""
    connector = aiohttp.TCPConnector(limit=4)
    async with aiohttp.ClientSession(connector=connector) as session:
        return await check_ip(session, ip, timeout)


def probe_sync(ip: str, timeout: float = TIMEOUT) -> dict:
    return asyncio.run(probe(ip, timeout))


def getUrl(ip: str) -> str | None:
    """探测成功则返回 http://ip:port，否则 None。"""
    res = probe_sync(ip)
    return f"http://{ip}:{PORT}" if res["alive"] else None


__all__ = ["probe", "probe_sync", "getUrl", "HEADERS", "LOGIN_BODY"]
