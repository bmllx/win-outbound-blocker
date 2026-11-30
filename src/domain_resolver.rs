use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::str::FromStr;

#[derive(Clone, Debug)]
pub struct ResolvedDomainTarget {
    /// 整理后的干净域名展示文本，例如 `baidu.com` 或 `baidu.com, qq.com`
    pub display_domains: String,
    /// 防火墙 RemoteAddresses 格式的逗号分隔 IP 列表
    pub firewall_remote_addrs: String,
}

/// 将用户粘贴的网址、链接或域名（支持中文标点容错、多个网址分隔）提取并解析为全部 IPv4/IPv6 地址
pub fn parse_and_resolve_domains(raw_input: &str) -> Result<ResolvedDomainTarget, String> {
    let normalized = raw_input
        .replace('。', ".")
        .replace('，', ",")
        .replace('；', ",")
        .replace(';', ",")
        .replace('、', ",");

    let mut clean_domains = Vec::<String>::new();
    for part in normalized.split(|c: char| c == ',' || c.is_whitespace()) {
        if let Some(dom) = extract_clean_host(part) {
            if !clean_domains.iter().any(|d| d.eq_ignore_ascii_case(&dom)) {
                clean_domains.push(dom);
            }
        }
    }

    if clean_domains.is_empty() {
        return Err("请先输入想要屏蔽的网站网址（例如：baidu.com）。".to_string());
    }

    let mut ipv4_set = BTreeSet::<String>::new();
    let mut ipv6_set = BTreeSet::<String>::new();

    for dom in &clean_domains {
        // 如果用户直接填的是 IP 地址，直接采纳
        if let Ok(ip) = IpAddr::from_str(dom) {
            match ip {
                IpAddr::V4(v4) => {
                    if !v4.is_unspecified() {
                        ipv4_set.insert(v4.to_string());
                    }
                }
                IpAddr::V6(v6) => {
                    if !v6.is_unspecified() {
                        ipv6_set.insert(v6.to_string());
                    }
                }
            }
            continue;
        }

        // 同时查询主域名与 www 子域名，避免网站跳转到 www 后漏拦
        let mut candidates = vec![dom.clone()];
        if let Some(bare) = dom.strip_prefix("www.") {
            if bare.contains('.') {
                candidates.push(bare.to_string());
            }
        } else if dom.matches('.').count() == 1 {
            candidates.push(format!("www.{}", dom));
        }

        let mut resolved_this_domain = false;
        for host in candidates {
            if let Ok(addrs) = (host.as_str(), 443).to_socket_addrs() {
                for sock in addrs {
                    match sock.ip() {
                        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => {
                            ipv4_set.insert(v4.to_string());
                            resolved_this_domain = true;
                        }
                        IpAddr::V6(v6) if !v6.is_unspecified() && !v6.is_loopback() => {
                            ipv6_set.insert(v6.to_string());
                            resolved_this_domain = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        if !resolved_this_domain {
            return Err(format!(
                "没能找到网址「{}」对应的服务器地址，请检查网址是否拼写正确（如 baidu.com）且电脑已联网。",
                dom
            ));
        }
    }

    let mut all_ips: Vec<String> = ipv4_set.into_iter().collect();
    all_ips.extend(ipv6_set);

    if all_ips.is_empty() {
        return Err("未能解析出有效的网站服务器 IP 地址，请检查网址是否正确。".to_string());
    }

    Ok(ResolvedDomainTarget {
        display_domains: clean_domains.join(", "),
        firewall_remote_addrs: all_ips.join(","),
    })
}

fn extract_clean_host(raw_token: &str) -> Option<String> {
    let mut s = raw_token.trim().trim_matches('"').trim_matches('\'');
    if s.is_empty() {
        return None;
    }

    // 剥离常见协议头（支持用户直接从浏览器地址栏粘贴完整链接，兼容中文字符不越界）
    for prefix in [
        "https://", "http://", "wss://", "ws://", "ftp://", "//",
    ] {
        if s.get(..prefix.len())
            .map(|head| head.eq_ignore_ascii_case(prefix))
            .unwrap_or(false)
        {
            s = &s[prefix.len()..];
            break;
        }
    }

    // 剥离路径、查询参数与锚点
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }

    // 剥离用户信息 user:pass@
    if let Some(at_idx) = s.rfind('@') {
        s = &s[at_idx + 1..];
    }

    // 若不是 IPv6 字面量，剥离末尾 :port
    if s.starts_with('[') {
        if let Some(end_bracket) = s.find(']') {
            s = &s[1..end_bracket];
        }
    } else if s.matches(':').count() == 1 {
        if let Some((host_part, port_part)) = s.rsplit_once(':') {
            if port_part.chars().all(|c| c.is_ascii_digit()) {
                s = host_part;
            }
        }
    }

    // 剥离通配符前缀 `*.` 与首尾多余的点
    let mut host = s.trim().trim_start_matches("*.").trim_matches('.').to_lowercase();
    if host.is_empty() {
        return None;
    }

    // 基础合法性检查
    if IpAddr::from_str(&host).is_ok() {
        return Some(host);
    }

    if !host.contains('.') {
        return None;
    }

    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '<' | '>' | '|'))
    {
        return None;
    }

    host.shrink_to_fit();
    Some(host)
}
