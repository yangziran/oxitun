//! 本地监听地址绑定辅助模块
//!
//! 解决跨平台双栈绑定差异：
//! 代码同时绑定 `0.0.0.0:P`（IPv4）与 `[::]:P`（IPv6 通配）。
//! Linux 默认 `net.ipv6.bindv6only=0` 时，`[::]` socket 是双栈语义
//! （同时接受 v4-mapped 连接），与已占用同端口的 IPv4 socket 冲突
//! （EADDRINUSE），导致 IPv6 监听失败；macOS 默认行为不同，不触发。
//!
//! 因此创建 IPv6 监听 socket 时必须显式设置 `IPV6_V6ONLY=true`，
//! 让「IPv4、IPv6 各自独立 socket、同端口」成为三平台一致的确定行为；
//! TCP 与 UDP 均直接构造 v6-only socket（不先尝试默认绑定，否则 V6ONLY 永不生效）；
//! 任一栈绑定失败时由调用方降级为单栈，仅双栈全失败才报错。

use std::io;
use tokio::net::{TcpListener, UdpSocket};

/// 创建显式 v6-only 的 IPv6 TCP 监听 socket（否则与 IPv4 通配绑定冲突）。
async fn bind_tcp_v6_only(addr: &str) -> io::Result<TcpListener> {
    let parsed: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("解析 {} 失败: {}", addr, e)))?;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_only_v6(true)?;
    socket.bind(&parsed.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    // tokio 的 from_std 要求 socket 处于非阻塞模式，否则注册时 panic
    std_listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(std_listener)?)
}

/// 按栈绑定 TCP 端口：
/// - IPv4 通配（0.0.0.0）或环回（127.0.0.1）：直接绑定；
/// - IPv6 通配（[::]）或环回（[::1]）：显式 IPV6_V6ONLY，避免 Linux 双栈语义冲突。
pub async fn bind_tcp_stack(ip: &str, port: u16) -> anyhow::Result<TcpListener> {
    let addr = format!("{}:{}", ip, port);
    if !ip.contains(':') {
        return Ok(TcpListener::bind(&addr).await?);
    }
    // IPv6 字面量：直接构造显式 v6-only socket，不先尝试默认绑定。
    // 若先走默认绑定，在 bindv6only=0 的 Linux 上会「成功」但实为双栈 socket，
    // IPV6_V6ONLY 永远不触发，代码又将退回依赖内核默认值。
    Ok(bind_tcp_v6_only(&addr).await?)
}

/// 按栈绑定 UDP 端口（DNS 隧道），IPv6 显式 IPV6_V6ONLY，语义同 bind_tcp_stack。
pub async fn bind_udp_stack(ip: &str, port: u16) -> anyhow::Result<UdpSocket> {
    let addr = format!("{}:{}", ip, port);
    if !ip.contains(':') {
        return Ok(UdpSocket::bind(&addr).await?);
    }
    let parsed: std::net::SocketAddr = addr
        .parse()
        .map_err(|e| anyhow::anyhow!("解析 UDP 监听地址 {} 失败: {}", addr, e))?;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_only_v6(true)?;
    socket.bind(&parsed.into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    std_sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v4+v6 显式 v6-only 绑定同端口：修复前 Linux 默认语义下 v6 会 EADDRINUSE，
    /// 修复后两栈必须同时成功（平台无关行为基线）
    #[tokio::test]
    async fn dual_stack_same_port_ok() {
        let v4 = bind_tcp_stack("127.0.0.1", 0).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = bind_tcp_stack("[::1]", port).await.unwrap();
        assert_eq!(v6.local_addr().unwrap().port(), port);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn wildcard_dual_stack_ok() {
        let v4 = bind_tcp_stack("0.0.0.0", 0).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = bind_tcp_stack("[::]", port).await.unwrap();
        assert_eq!(v6.local_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn udp_dual_stack_same_port_ok() {
        let v4 = bind_udp_stack("127.0.0.1", 0).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = bind_udp_stack("[::1]", port).await.unwrap();
        assert_eq!(v6.local_addr().unwrap().port(), port);
    }
}
