use anyhow::{Result, anyhow};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 解析后提取出的代理目标地址抽象
pub enum TargetAddr {
    /// 目标为标准 IP (IPv4 或 IPv6) 与端口号
    Ip(std::net::IpAddr, u16),
    /// 目标为未经解析的域名与端口号
    Domain(String, u16),
}

/// 入站连接使用的代理协议（mixed 端口自动识别）。
/// HTTP 正向代理路径需要据此决定是否给上游请求注入 Host 头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundProtocol {
    /// SOCKS5（RFC 1928）CONNECT
    Socks5,
    /// HTTP CONNECT 隧道（TLS 等任意 TCP 流量）
    HttpConnect,
    /// HTTP 正向代理（绝对 URI 请求，如 `GET http://example.com/ HTTP/1.1`）
    HttpForward,
}

/// 握手结果：目标地址 + 入站协议 + 原始请求头。
/// `raw_head` 仅 HTTP 正向代理时非空（整个请求头含请求行），
/// 转发层据此改写（绝对 URI → origin 形式、注入 Host、剥离逐跳头）后原样上行；
/// SOCKS5 / HTTP CONNECT 时为空（隧道从应答后直接开始双向拷贝）。
pub struct HandshakeResult {
    pub target: TargetAddr,
    pub protocol: InboundProtocol,
    pub raw_head: Vec<u8>,
}

impl TargetAddr {
    pub fn host(&self) -> String {
        match self {
            TargetAddr::Ip(ip, _) => ip.to_string(),
            TargetAddr::Domain(domain, _) => domain.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(_, port) => *port,
            TargetAddr::Domain(_, port) => *port,
        }
    }
}

/// 执行与本地客户端的握手认证阶段及命令请求解析阶段（mixed 端口按首字节自动识别协议）：
/// - SOCKS5（RFC 1928）CONNECT：强制无认证；
/// - HTTP CONNECT 隧道：`CONNECT host:port HTTP/1.1`；
/// - HTTP 正向代理：绝对 URI 请求（`GET http://host/path HTTP/1.1`），
///   目标从绝对 URI 提取，原始请求头随 [`HandshakeResult::raw_head`] 交由转发层改写。
/// 成功后返回 [`HandshakeResult`]（目标 + 协议）。
pub async fn handle_socks5_handshake(stream: &mut TcpStream) -> Result<HandshakeResult> {
    // 对握手阶段的读取施加 30 秒超时，防止客户端连接后长期不发送数据而占用资源
    match tokio::time::timeout(std::time::Duration::from_secs(30), handshake_inner(stream)).await {
        Ok(result) => result,
        Err(_) => {
            Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "握手读取超时").into())
        }
    }
}

/// SOCKS5 / HTTP 握手认证与请求解析的具体实现（由公开入口统一包裹超时控制）
async fn handshake_inner(stream: &mut TcpStream) -> Result<HandshakeResult> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    // HTTP 代理请求首字节为方法名首字母（ASCII 字母）；SOCKS 版本号必然 ≤ 0x10。
    // 据此区分协议：把首字节交由对应解析器继续消费（无需 peek 缓冲）
    if first[0] >= b'A' && first[0] <= b'z' {
        return parse_http_request_with_first_byte(stream, first[0]).await;
    }

    let mut buf = [0u8; 2];
    buf[0] = first[0];
    stream.read_exact(&mut buf[1..]).await?;
    if buf[0] != 0x05 {
        return Err(anyhow!("无效的 SOCKS 版本: {}", buf[0]));
    }

    let n_methods = buf[1] as usize;
    let mut methods = vec![0u8; n_methods];
    stream.read_exact(&mut methods).await?;

    // 客户端声明的方法列表必须包含无认证 (0x00)，空列表同样视为不支持；
    // 否则回复 0xFF（无可接受的方法）并拒绝连接
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(anyhow!("客户端的认证方法列表不支持无认证 (0x00)"));
    }

    // SOCKS5 响应：无需认证
    stream.write_all(&[0x05, 0x00]).await?;

    // 读取 SOCKS5 客户端请求

    let mut req_header = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut req_header).await {
        return Err(anyhow!("读取 SOCKS5 请求头失败: {}", e));
    }

    if req_header[0] != 0x05 {
        return Err(anyhow!("请求中的 SOCKS 版本无效: {}", req_header[0]));
    }

    if req_header[1] != 0x01 {
        // 响应：不支持该命令
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(anyhow!(
            "不支持的 SOCKS 请求命令 (仅支持 CONNECT): {}",
            req_header[1]
        ));
    }

    // RSV 保留字节 (RFC 1928) 必须为 0x00，非零视为协议错误
    if req_header[2] != 0x00 {
        // 响应：general failure
        let _ = stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(anyhow!("SOCKS 请求 RSV 保留字节非零: {}", req_header[2]));
    }

    let target = match req_header[3] {
        0x01 => {
            // 处理 IPv4 目标
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            TargetAddr::Ip(
                Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).into(),
                u16::from_be_bytes(port),
            )
        }
        0x03 => {
            // 处理域名目标
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            TargetAddr::Domain(String::from_utf8(domain)?, u16::from_be_bytes(port))
        }
        0x04 => {
            // 处理 IPv6 目标
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            TargetAddr::Ip(Ipv6Addr::from(ip).into(), u16::from_be_bytes(port))
        }

        _ => {
            // 响应：不支持的地址类型
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(anyhow!("不支持的目标地址类型: {}", req_header[3]));
        }
    };

    Ok(HandshakeResult {
        target,
        protocol: InboundProtocol::Socks5,
        raw_head: Vec::new(),
    })
}

/// 已消费首字节的 HTTP 请求解析：
/// - `CONNECT authority HTTP/1.1` → 隧道，回 `200 Connection established`；
/// - `METHOD http://authority/path HTTP/1.1` → 正向代理，逐字节缓冲整个请求头
///   （含请求行，上限 32KB），供转发层按需改写（注入 Host、剥离逐跳头）后原样上行。
/// 返回 (握手结果, 原始请求头字节)。
async fn parse_http_request_with_first_byte(
    stream: &mut TcpStream,
    first: u8,
) -> Result<HandshakeResult> {
    let mut head = vec![first];
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        // 头部以 \r\n\r\n 结束；窗口内至少有 4 字节后才需要检查
        if head.len() >= 4 && head[head.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if head.len() > 32 * 1024 {
            return Err(anyhow!("HTTP 请求头超长（上限 32KB）"));
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method.is_empty() || uri.is_empty() {
        return Err(anyhow!("HTTP 请求行格式无效: {}", request_line));
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        // 隧道模式：uri 为 authority（host:port 或 [v6]:port）
        let (host, port_str) = uri
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("HTTP CONNECT 目标缺少端口: {}", uri))?;
        let host = host.trim_matches(|c| c == '[' || c == ']');
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow!("HTTP CONNECT 端口无效: {}", port_str))?;
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        return Ok(HandshakeResult {
            target: TargetAddr::Domain(host.to_string(), port),
            protocol: InboundProtocol::HttpConnect,
            raw_head: Vec::new(),
        });
    }

    // 正向代理模式：uri 必须是绝对 http URI（标准正向代理请求形式）
    let rest = uri
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("不支持的 HTTP 代理请求 (仅支持 CONNECT 或绝对 http:// URI): {}", request_line))?;
    // authority = host[:port]，path 从第一个 / 开始
    let (authority, _path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit_once('@').map(|x| x.1).unwrap_or(authority); // 丢弃 userinfo
    let (host, port) = split_host_port(authority)?;
    Ok(HandshakeResult {
        target: TargetAddr::Domain(host, port),
        protocol: InboundProtocol::HttpForward,
        raw_head: head,
    })
}

/// 解析代理请求 authority（host[:port]），无端口时按 HTTP 默认 80；
/// host 支持 [IPv6] 方括号形式。
fn split_host_port(authority: &str) -> Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| anyhow!("IPv6 authority 缺少右括号: {}", authority))?;
        let host = &rest[..close];
        let port = rest[close + 1..]
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|e| anyhow!("端口无效: {}", e))?
            .unwrap_or(80);
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| anyhow!("端口无效: {}", p))?;
            Ok((h.to_string(), port))
        }
        None => Ok((authority.to_string(), 80)),
    }
}

/// 根据底层连接的建立状态，向 SOCKS5 客户端返回标准代理应答。
/// BND.ADDR/BND.PORT 统一填 IPv4 全零 (0.0.0.0:0)：RFC 1928 并未强制要求
/// 服务端在 CONNECT 成功应答中回填真实的绑定地址，许多主流实现均返回全零，
/// 且入站连接的本地地址对客户端也没有实际意义。
pub async fn send_socks5_reply(stream: &mut TcpStream, success: bool) -> Result<()> {
    let rep = if success { 0x00 } else { 0x01 };

    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&reply).await?;
    Ok(())
}

/// 把正向代理请求头改写为可直接发给目标服务器的 origin 形式：
/// - 请求行绝对 URI `GET http://host:port/path` → `GET /path`（无 path 补 `/`）；
/// - 剥离逐跳头（Proxy-Connection / Proxy-Authenticate / Keep-Alive 等）；
/// - 无 Host 头时注入 `Host: authority`（HTTP/1.1 必需）。
/// 返回改写后的完整请求头字节（含结尾空行）。
pub fn rewrite_forward_request_head(raw_head: &[u8], authority: &str) -> Vec<u8> {
    let head = String::from_utf8_lossy(raw_head);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.splitn(3, ' ');
    let method = parts.next().unwrap_or("GET");
    let uri = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");
    // 绝对 URI → origin 形式
    let path = match uri.find("://") {
        Some(proto_end) => {
            let rest = &uri[proto_end + 3..];
            match rest.find('/') {
                Some(i) => &rest[i..],
                None => "/",
            }
        }
        None => uri, // 已经是 origin 形式
    };
    let mut out: Vec<String> = vec![format!("{} {} {}", method, path, version)];
    let mut has_host = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        // 剥离逐跳头（RFC 2616 13.5）与代理专用头
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("proxy-authenticate:")
            || lower.starts_with("proxy-authorization:")
            || lower.starts_with("keep-alive:")
            || lower.starts_with("te:")
            || lower.starts_with("trailer:")
            || lower.starts_with("upgrade:")
        {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        out.push(line.to_string());
    }
    if !has_host {
        out.push(format!("Host: {}", authority));
    }
    let mut bytes = out.join("\r\n").into_bytes();
    bytes.extend_from_slice(b"\r\n\r\n");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// 建立一对本地互联的 TCP 流：(客户端, 服务端)
    async fn stream_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// 构造一次标准握手前缀（无认证）
    async fn write_greeting(client: &mut TcpStream) {
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [0x05, 0x00]);
    }

    #[tokio::test]
    async fn handshake_ipv4_connect() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        // CONNECT 93.184.216.34:443
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
            .await
            .unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "93.184.216.34");
        assert_eq!(hs.target.port(), 443);
        assert_eq!(hs.protocol, InboundProtocol::Socks5);
    }

    /// HTTP CONNECT（首字节 'C'，修复前误报「无效的 SOCKS 版本: 67」）：
    /// 应解析出目标域名/端口并回 200 Connection established
    #[tokio::test]
    async fn handshake_http_connect_domain() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nUser-Agent: test\r\n\r\n")
            .await
            .unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "example.com");
        assert_eq!(hs.target.port(), 443);
        assert_eq!(hs.protocol, InboundProtocol::HttpConnect);
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200 Connection established"),
            "应回 HTTP 200 应答，实际: {}",
            String::from_utf8_lossy(&buf)
        );
    }

    /// IPv6 字面量目标（方括号形式）走 HTTP CONNECT
    #[tokio::test]
    async fn handshake_http_connect_ipv6() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client
            .write_all(b"CONNECT [2001:db8::1]:8080 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "2001:db8::1");
        assert_eq!(hs.target.port(), 8080);
        assert_eq!(hs.protocol, InboundProtocol::HttpConnect);
    }

    /// HTTP 正向代理：绝对 URI 请求应解析出目标并保留原始请求头
    #[tokio::test]
    async fn handshake_http_forward_absolute_uri() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client
            .write_all(b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\n\r\n")
            .await
            .unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "example.com");
        assert_eq!(hs.target.port(), 80);
        assert_eq!(hs.protocol, InboundProtocol::HttpForward);
        assert!(hs.raw_head.ends_with(b"\r\n\r\n"));
        assert!(String::from_utf8_lossy(&hs.raw_head).contains("GET http://example.com/path?q=1 HTTP/1.1"));
    }

    /// 正向代理带端口的绝对 URI 与无 Host 头的请求
    #[tokio::test]
    async fn handshake_http_forward_with_port_no_host() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client
            .write_all(b"GET http://example.com:8080/ HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "example.com");
        assert_eq!(hs.target.port(), 8080);
    }

    /// 相对 URI 的普通请求（非代理用法）必须被拒绝
    #[tokio::test]
    async fn handshake_http_relative_uri_rejected() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        assert!(task.await.unwrap().is_err());
    }

    /// 头改写：绝对 URI → origin 形式、剥离 Proxy-Connection、无 Host 补 Host
    #[test]
    fn rewrite_head_converts_absolute_uri() {
        let raw = b"GET http://example.com:8080/path HTTP/1.1\r\nProxy-Connection: keep-alive\r\nUser-Agent: t\r\n\r\n".to_vec();
        let out = String::from_utf8(rewrite_forward_request_head(&raw, "example.com:8080")).unwrap();
        assert!(out.starts_with("GET /path HTTP/1.1\r\n"), "请求行应为 origin 形式: {}", out);
        assert!(!out.contains("Proxy-Connection"), "应剥离 Proxy-Connection");
        assert!(out.contains("Host: example.com:8080"), "应注入 Host 头: {}", out);
        assert!(out.ends_with("\r\n\r\n"));
    }

    /// 已有 Host 头时不得重复注入
    #[test]
    fn rewrite_head_keeps_existing_host() {
        let raw = b"POST http://example.com/api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n".to_vec();
        let out = String::from_utf8(rewrite_forward_request_head(&raw, "example.com")).unwrap();
        assert_eq!(out.matches("Host:").count(), 1, "Host 头只能有一个: {}", out);
    }

    #[tokio::test]
    async fn handshake_domain_connect() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        let domain = b"example.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&80u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let hs = task.await.unwrap().unwrap();
        match hs.target {
            TargetAddr::Domain(d, p) => {
                assert_eq!(d, "example.com");
                assert_eq!(p, 80);
            }
            _ => panic!("应为域名目标"),
        }
    }

    #[tokio::test]
    async fn handshake_ipv6_connect() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        req.extend_from_slice(&8080u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let hs = task.await.unwrap().unwrap();
        assert_eq!(hs.target.host(), "2001:db8::1");
        assert_eq!(hs.target.port(), 8080);
    }

    #[tokio::test]
    async fn rejects_unsupported_command_with_reply() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        // UDP ASSOCIATE (0x03) 不支持
        client
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x07, "不支持命令应应答 0x07");
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_nonzero_rsv_with_reply() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        // CONNECT 请求但 RSV = 0x01（保留字节必须为 0x00）
        client
            .write_all(&[0x05, 0x01, 0x01, 0x01, 93, 184, 216, 34, 0x01, 0xBB])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x01, "RSV 非零应应答 0x01 (general failure)");
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_methods_without_no_auth() {
        // 方法列表仅包含用户名/密码认证 (0x02)，不含无认证 (0x00)
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0xFF], "不含 0x00 的方法列表应应答 0xFF");
        assert!(task.await.unwrap().is_err());

        // 空方法列表 (NMETHODS=0) 同样应被拒绝
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client.write_all(&[0x05, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0xFF], "空方法列表应应答 0xFF");
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_invalid_version() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        client.write_all(&[0x04, 0x01, 0x00]).await.unwrap();
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn rejects_unknown_address_type_with_reply() {
        let (mut client, mut server) = stream_pair().await;
        let task = tokio::spawn(async move { handle_socks5_handshake(&mut server).await });
        write_greeting(&mut client).await;
        client.write_all(&[0x05, 0x01, 0x00, 0x7f]).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x08, "未知地址类型应应答 0x08");
        assert!(task.await.unwrap().is_err());
    }
}
