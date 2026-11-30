use std::path::Path;
use windows::core::{IUnknown, Interface, BSTR, PCWSTR, VARIANT};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VT_DISPATCH, VT_UNKNOWN};

use crate::domain_resolver::parse_and_resolve_domains;

pub const GROUPING_TAG: &str = "WinOutboundBlocker";
const META_PREFIX: &str = "WOB2;";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockScope {
    /// 完全禁止该软件一切联网
    AllNetwork,
    /// 仅禁止该软件访问特定网站域名（保留人类可读域名文本）
    SpecificDomains(String),
}

impl BlockScope {
    pub fn summary_text(&self) -> String {
        match self {
            BlockScope::AllNetwork => "完全禁止联网".to_string(),
            BlockScope::SpecificDomains(doms) => format!("禁止访问网站：{}", doms),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ManagedRule {
    pub rule_name: String,
    pub app_title: String,
    pub scope: BlockScope,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub enum UpsertOutcome {
    Created { summary: String, rule_name: String },
    UpdatedExisting { summary: String, rule_name: String },
}

/// 清理路径格式：去引号、统一反斜杠、去除 `\\?\` 前缀
pub fn clean_win32_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').replace('/', "\\");
    if let Some(stripped) = trimmed.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        trimmed
    }
}

/// 展开环境变量并转为小写，用于比对程序路径
pub fn normalize_path_for_compare(path: &str) -> String {
    let cleaned = clean_win32_path(path);
    let wide: Vec<u16> = cleaned.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let needed = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), None);
        if needed > 0 {
            let mut buf = vec![0u16; needed as usize];
            let written = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf));
            if written > 0 {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                return String::from_utf16_lossy(&buf[..len]).to_lowercase();
            }
        }
    }
    cleaned.to_lowercase()
}

/// 从程序路径提取友好的默认软件名（不含 `.exe` 后缀）
pub fn friendly_name_from_path(exe_path: &str) -> String {
    let cleaned = clean_win32_path(exe_path);
    Path::new(&cleaned)
        .file_stem()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("未知软件")
        .to_string()
}

fn sanitize_fw_field(s: &str) -> String {
    s.replace('|', " ")
        .replace(';', ",")
        .replace('\r', " ")
        .replace('\n', " ")
        .trim()
        .to_string()
}

fn encode_rule_description(app_title: &str, scope: &BlockScope) -> String {
    let safe_app = sanitize_fw_field(app_title);
    match scope {
        BlockScope::AllNetwork => format!("{}mode:all;app:{};dom:", META_PREFIX, safe_app),
        BlockScope::SpecificDomains(doms) => {
            let safe_dom = sanitize_fw_field(doms);
            format!("{}mode:domain;app:{};dom:{}", META_PREFIX, safe_app, safe_dom)
        }
    }
}

fn decode_rule_description(desc: &str, app_path: &str, remote_addrs: &str) -> (String, BlockScope) {
    let fallback_title = friendly_name_from_path(app_path);
    if let Some(rest) = desc.strip_prefix(META_PREFIX) {
        let mut mode = "all";
        let mut app = String::new();
        let mut dom = String::new();
        for kv in rest.split(';') {
            if let Some(v) = kv.strip_prefix("mode:") {
                mode = v;
            } else if let Some(v) = kv.strip_prefix("app:") {
                app = v.trim().to_string();
            } else if let Some(v) = kv.strip_prefix("dom:") {
                dom = v.trim().to_string();
            }
        }
        let final_title = if app.is_empty() { fallback_title } else { app };
        let scope = if mode == "domain" && !dom.is_empty() {
            BlockScope::SpecificDomains(dom)
        } else {
            BlockScope::AllNetwork
        };
        return (final_title, scope);
    }

    // 兼容旧版本创建的规则
    let trimmed_remote = remote_addrs.trim();
    if !trimmed_remote.is_empty() && trimmed_remote != "*" {
        (
            fallback_title,
            BlockScope::SpecificDomains(trimmed_remote.to_string()),
        )
    } else {
        (fallback_title, BlockScope::AllNetwork)
    }
}

fn build_auto_rule_name(app_title: &str, scope: &BlockScope) -> String {
    let safe_app = sanitize_fw_field(app_title);
    match scope {
        BlockScope::AllNetwork => format!("断网小精灵 - 禁止联网 - {}", safe_app),
        BlockScope::SpecificDomains(doms) => {
            let safe_dom = sanitize_fw_field(doms);
            format!("断网小精灵 - 禁访问({}) - {}", safe_dom, safe_app)
        }
    }
}

fn get_fw_rules() -> Result<INetFwRules, String> {
    unsafe {
        let policy: INetFwPolicy2 =
            CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("无法连接系统防火墙服务: {}", e))?;
        policy
            .Rules()
            .map_err(|e| format!("无法读取防火墙规则列表: {}", e))
    }
}

fn for_each_fw_rule<F>(rules: &INetFwRules, mut callback: F) -> Result<(), String>
where
    F: FnMut(INetFwRule) -> Result<bool, String>,
{
    unsafe {
        let unk = rules
            ._NewEnum()
            .map_err(|e| format!("无法获取防火墙枚举接口: {}", e))?;
        let enum_var: IEnumVARIANT = unk
            .cast()
            .map_err(|e| format!("规则枚举接口转换失败: {}", e))?;

        loop {
            let mut rgelt: [VARIANT; 1] = [VARIANT::default()];
            let mut fetched = 0u32;
            let hr = enum_var.Next(&mut rgelt, &mut fetched);
            if hr.is_err() || fetched == 0 {
                break;
            }

            let maybe_rule: Option<INetFwRule> = extract_rule_from_variant(&rgelt[0]);

            if let Some(rule) = maybe_rule {
                let keep_going = callback(rule)?;
                if !keep_going {
                    break;
                }
            }
        }
    }
    Ok(())
}

unsafe fn extract_rule_from_variant(var: &VARIANT) -> Option<INetFwRule> {
    let raw = var.as_raw();
    let vt = raw.Anonymous.Anonymous.vt;
    if vt == VT_DISPATCH.0 && !raw.Anonymous.Anonymous.Anonymous.pdispVal.is_null() {
        let unk: &IUnknown = std::mem::transmute(&raw.Anonymous.Anonymous.Anonymous.pdispVal);
        return unk.cast::<INetFwRule>().ok();
    }
    if vt == VT_UNKNOWN.0 && !raw.Anonymous.Anonymous.Anonymous.punkVal.is_null() {
        let unk: &IUnknown = std::mem::transmute(&raw.Anonymous.Anonymous.Anonymous.punkVal);
        return unk.cast::<INetFwRule>().ok();
    }
    None
}

/// 列出由本工具管理的所有限制项
pub fn list_managed_rules() -> Result<Vec<ManagedRule>, String> {
    let rules = get_fw_rules()?;
    let mut list = Vec::new();

    for_each_fw_rule(&rules, |rule| unsafe {
        let dir = rule.Direction().unwrap_or_default();
        if dir != NET_FW_RULE_DIR_OUT {
            return Ok(true);
        }

        let grouping = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
        if grouping != GROUPING_TAG {
            return Ok(true);
        }

        let rule_name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
        if rule_name.is_empty() {
            return Ok(true);
        }

        let app_path = rule
            .ApplicationName()
            .map(|b| b.to_string())
            .unwrap_or_default();
        let desc = rule
            .Description()
            .map(|b| b.to_string())
            .unwrap_or_default();
        let remote_addrs = rule
            .RemoteAddresses()
            .map(|b| b.to_string())
            .unwrap_or_default();
        let enabled = rule.Enabled().unwrap_or(VARIANT_FALSE) == VARIANT_TRUE;

        let (app_title, scope) = decode_rule_description(&desc, &app_path, &remote_addrs);

        list.push(ManagedRule {
            rule_name,
            app_title,
            scope,
            enabled,
        });
        Ok(true)
    })?;

    list.sort_by(|a, b| {
        a.app_title
            .to_lowercase()
            .cmp(&b.app_title.to_lowercase())
            .then_with(|| a.rule_name.cmp(&b.rule_name))
    });
    Ok(list)
}

/// 模式一：完全禁止所选软件联网
pub fn block_app_all_network(
    app_title: &str,
    raw_exe_path: &str,
) -> Result<UpsertOutcome, String> {
    let clean_exe = validate_exe_path(raw_exe_path)?;
    let title = normalize_app_title(app_title, &clean_exe);
    let scope = BlockScope::AllNetwork;

    upsert_rule_internal(&title, &clean_exe, &scope, "*")
}

/// 模式二：仅禁止所选软件访问指定网站域名（不影响其他软件或浏览器）
pub fn block_app_specific_domains(
    app_title: &str,
    raw_exe_path: &str,
    raw_domains: &str,
) -> Result<UpsertOutcome, String> {
    let clean_exe = validate_exe_path(raw_exe_path)?;
    let title = normalize_app_title(app_title, &clean_exe);

    let resolved = parse_and_resolve_domains(raw_domains)?;
    let scope = BlockScope::SpecificDomains(resolved.display_domains.clone());

    upsert_rule_internal(&title, &clean_exe, &scope, &resolved.firewall_remote_addrs)
}

fn validate_exe_path(raw_exe_path: &str) -> Result<String, String> {
    let clean_exe = clean_win32_path(raw_exe_path);
    if clean_exe.is_empty() {
        return Err("请先选择需要限制的软件。".to_string());
    }
    if !Path::new(&clean_exe).is_file() {
        return Err("没有找到该软件文件，请重新从列表中选择软件。".to_string());
    }
    Ok(clean_exe)
}

fn normalize_app_title(app_title: &str, clean_exe: &str) -> String {
    let t = app_title.trim();
    if t.is_empty() {
        friendly_name_from_path(clean_exe)
    } else {
        t.to_string()
    }
}

fn upsert_rule_internal(
    app_title: &str,
    clean_exe: &str,
    scope: &BlockScope,
    remote_addresses: &str,
) -> Result<UpsertOutcome, String> {
    let target_norm = normalize_path_for_compare(clean_exe);
    let base_name = build_auto_rule_name(app_title, scope);
    let encoded_desc = encode_rule_description(app_title, scope);
    let rules = get_fw_rules()?;

    let mut existing_match: Option<INetFwRule> = None;
    let mut occupied_names = std::collections::HashSet::<String>::new();

    for_each_fw_rule(&rules, |rule| unsafe {
        let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
        if !name.is_empty() {
            occupied_names.insert(name.to_lowercase());
        }

        let dir = rule.Direction().unwrap_or_default();
        let grouping = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
        let app = rule
            .ApplicationName()
            .map(|b| b.to_string())
            .unwrap_or_default();

        if existing_match.is_none()
            && dir == NET_FW_RULE_DIR_OUT
            && grouping == GROUPING_TAG
            && !app.is_empty()
            && normalize_path_for_compare(&app) == target_norm
        {
            let desc = rule
                .Description()
                .map(|b| b.to_string())
                .unwrap_or_default();
            let rem = rule
                .RemoteAddresses()
                .map(|b| b.to_string())
                .unwrap_or_default();
            let (_, existing_scope) = decode_rule_description(&desc, &app, &rem);
            if &existing_scope == scope {
                existing_match = Some(rule);
            }
        }
        Ok(true)
    })?;

    let human_summary = match scope {
        BlockScope::AllNetwork => format!("已禁止「{}」联网", app_title),
        BlockScope::SpecificDomains(doms) => {
            format!("已禁止「{}」访问 {}", app_title, doms)
        }
    };

    unsafe {
        if let Some(existing_rule) = existing_match {
            let current_name = existing_rule
                .Name()
                .map(|b| b.to_string())
                .unwrap_or_else(|_| base_name.clone());

            existing_rule
                .SetApplicationName(&BSTR::from(clean_exe))
                .map_err(|e| format!("更新软件路径失败: {}", e))?;
            existing_rule
                .SetDirection(NET_FW_RULE_DIR_OUT)
                .map_err(|e| format!("设置方向失败: {}", e))?;
            existing_rule
                .SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("设置拦截动作失败: {}", e))?;
            existing_rule
                .SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("设置网络范围失败: {}", e))?;
            if remote_addresses != "*" {
                existing_rule
                    .SetRemoteAddresses(&BSTR::from(remote_addresses))
                    .map_err(|e| format!("更新网站服务器地址失败: {}", e))?;
            }
            existing_rule
                .SetGrouping(&BSTR::from(GROUPING_TAG))
                .ok();
            existing_rule
                .SetDescription(&BSTR::from(&encoded_desc))
                .ok();
            existing_rule
                .SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("启用限制失败: {}", e))?;

            return Ok(UpsertOutcome::UpdatedExisting {
                summary: human_summary,
                rule_name: current_name,
            });
        }

        let mut unique_name = base_name.clone();
        let mut suffix = 2usize;
        while occupied_names.contains(&unique_name.to_lowercase()) {
            unique_name = format!("{} ({})", base_name, suffix);
            suffix += 1;
        }

        let new_rule: INetFwRule =
            CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("创建系统限制项失败: {}", e))?;

        new_rule
            .SetName(&BSTR::from(&unique_name))
            .map_err(|e| format!("写入名称失败: {}", e))?;
        new_rule
            .SetDescription(&BSTR::from(&encoded_desc))
            .map_err(|e| format!("写入描述信息失败: {}", e))?;
        new_rule
            .SetApplicationName(&BSTR::from(clean_exe))
            .map_err(|e| format!("绑定目标软件失败: {}", e))?;
        new_rule
            .SetDirection(NET_FW_RULE_DIR_OUT)
            .map_err(|e| format!("设置拦截方向失败: {}", e))?;
        new_rule
            .SetAction(NET_FW_ACTION_BLOCK)
            .map_err(|e| format!("设置阻止动作失败: {}", e))?;
        new_rule
            .SetProfiles(NET_FW_PROFILE2_ALL.0)
            .map_err(|e| format!("设置网络环境失败: {}", e))?;
        if remote_addresses != "*" {
            new_rule
                .SetRemoteAddresses(&BSTR::from(remote_addresses))
                .map_err(|e| format!("写入屏蔽网站地址失败: {}", e))?;
        }
        new_rule
            .SetGrouping(&BSTR::from(GROUPING_TAG))
            .map_err(|e| format!("写入分组标记失败: {}", e))?;
        new_rule
            .SetEnabled(VARIANT_TRUE)
            .map_err(|e| format!("开启限制失败: {}", e))?;

        rules
            .Add(&new_rule)
            .map_err(|e| format!("保存设置失败（请确认已允许管理员权限）: {}", e))?;

        Ok(UpsertOutcome::Created {
            summary: human_summary,
            rule_name: unique_name,
        })
    }
}

/// 暂停或恢复某条限制
pub fn set_managed_rule_enabled(rule_name: &str, enabled: bool) -> Result<(), String> {
    let rules = get_fw_rules()?;
    let mut matched = false;
    let flag: VARIANT_BOOL = if enabled { VARIANT_TRUE } else { VARIANT_FALSE };

    for_each_fw_rule(&rules, |rule| unsafe {
        let grouping = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
        let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
        if grouping == GROUPING_TAG && name == rule_name {
            rule.SetEnabled(flag)
                .map_err(|e| format!("切换状态失败: {}", e))?;
            matched = true;
            return Ok(false);
        }
        Ok(true)
    })?;

    if !matched {
        return Err("该限制项不存在，列表已过期，请点击刷新。".to_string());
    }
    Ok(())
}

/// 解除限制（删除防火墙规则）
pub fn delete_managed_rule(rule_name: &str) -> Result<(), String> {
    let rules = get_fw_rules()?;
    unsafe {
        rules
            .Remove(&BSTR::from(rule_name))
            .map_err(|e| format!("解除限制失败: {}", e))
    }
}
